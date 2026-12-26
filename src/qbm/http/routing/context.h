/**
 * @file qbm/http/routing/context.h
 * @brief Defines the Context class, which encapsulates the state of an HTTP request's processing lifecycle.
 *
 * The `Context` object is a central piece of the qb-http routing system. It holds the
 * HTTP request and response objects, a reference to the client session, extracted path
 * parameters, and any custom data set by middleware or handlers. It manages the execution
 * of a chain of asynchronous tasks (middleware and the final route handler) and provides
 * mechanisms for tasks to signal their completion or cancellation. It also supports lifecycle
 * hooks for custom actions at various stages of request processing.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <any>          // For std::any (custom_data)
#include <charconv>     // For std::from_chars (typed path/query params)
#include <concepts>     // For std::same_as
#include <cstdint>      // For std::uint64_t
#include <functional>   // For std::function (LifecycleHook, _on_finalized_callback)
#include <limits>       // For the lifecycle hook dispatch nesting limit
#include <memory>       // For std::shared_ptr, std::weak_ptr, std::enable_shared_from_this
#include <optional>     // For std::optional
#include <stdexcept>    // For std::bad_any_cast, std::runtime_error (potentially from user code)
#include <string>       // For std::string
#include <system_error> // For std::errc (begin_stream reads a declared Content-Length, Huly QB-86)
#include <type_traits>  // For std::is_arithmetic_v, std::is_same_v (typed accessors)
#include <utility>      // For std::move
#include <vector>       // For std::vector (task_chain)

#include <qb/system/container/unordered_map.h> // For qb::unordered_map
#include <qb/system/time.h>                    // For qb::mono_time, qb::mono_now (observed contexts)
#include <qb/utility/branch_hints.h>           // For QB_NOINLINE, QB_GNU_ALWAYS_INLINE
#include "../detail/callable.h"                // For callable_list (lifecycle hooks)
#include "../logger.h"                         // For LOG_HTTP_ERROR (a response its session did not take)
#include "../request.h"                        // For qb::http::Request
#include "../response.h"                       // For qb::http::Response
#include "./async_task.h"                      // For IAsyncTask
#include "./path_parameters.h"                 // For qb::http::PathParameters
#include "./slot.h"                            // For qb::http::Slot<T> &mdash; typed compile-time keys
#include "./types.h"                           // For HookPoint, AsyncTaskResult, http_method_to_string, HTTP_STATUS_*
#include "./middleware.h"                      // For the selected child's cancellation interface
#include "./observer.h"                        // For IRequestObserver, RequestEnd, RequestOutcome
#include "./response_stream.h"                 // For ResponseStream, stream_framing, streaming_session (Huly QB-86)

// Forward declaration for RouterCore to break circular dependency if Context needs methods from it.
namespace qb::http {
template <typename SessionType>
class RouterCore;
template <typename SessionType>
class Router;
template <typename SessionType>
class IMiddleware;
template <typename SessionType>
class ConditionalMiddleware;
} // namespace qb::http

namespace qb::http {
/**
 * @brief Encapsulates all information and state for a single HTTP request throughout its processing lifecycle.
 *
 * A `Context` object is created for each incoming HTTP request and is passed through the chain of
 * middleware and to the final route handler. It provides access to:
 * - The `qb::http::Request` object (mutable).
 * - The `qb::http::Response` object (mutable, to be populated by handlers/middleware).
 * - A `std::shared_ptr` to the `SessionType` representing the client connection.
 * - Extracted `PathParameters` from the URL.
 * - A key-value store (`CustomDataMap`) for middleware and handlers to share custom data.
 * - Methods to manage the execution flow of a task chain (`complete`, `cancel`).
 * - A mechanism to add `LifecycleHook` functions to be called at specific points.
 * - Helper methods for commonly used response types (e.g. JSON, redirect, error statuses).
 *
 * The `Context` is responsible for orchestrating the execution of an `IAsyncTask` chain,
 * handling task results, managing error states, and ensuring proper finalization.
 *
 * @tparam SessionType The type of the session object associated with this request (e.g., a server connection class).
 *                     This session type must provide a `send_response(Response&&)` method if the default
 *                     `_on_finalized_callback` (which sends the response) is used by `RouterCore`.
 */
template <typename SessionType>
class Context : public std::enable_shared_from_this<Context<SessionType>> {
    friend class RouterCore<SessionType>;
    friend class Router<SessionType>; // its completion callback reads pre_response_send_ran() and runs hooks, the context held
    friend class ConditionalMiddleware<SessionType>;
    friend class ResponseStream<SessionType>;

public:
    /**
     * @brief Defines the current processing phase of the context within the router.
     * This helps in determining how to handle errors or subsequent task executions.
     */
    enum class ProcessingPhase {
        INITIAL,                  ///< Context created, before any primary task chain (normal, not_found, error) has started.
        NORMAL_CHAIN,             ///< Currently executing the main task chain for a matched route.
        NOT_FOUND_CHAIN,          ///< Currently executing the task chain for "404 Not Found" responses.
        METHOD_NOT_ALLOWED_CHAIN, ///< Currently executing the task chain for "405 Method Not Allowed" responses.
        ERROR_CHAIN               ///< Currently executing a user-defined error handling task chain.
    };

    /**
     * @brief High-level lifecycle state of the context.
     *
     * Consolidates the former `_is_completed_internally` / `_finalize_called` flags
     * into a single enum. Cancellation is tracked orthogonally via an sticky flag
     * because cancel happens *before* finalisation (the chain still needs to run its
     * finalise callback exactly once after a cancel).
     */
    enum class State : std::uint8_t {
        Ready,    ///< Context constructed, no task chain started yet.
        Running,  ///< A task chain is currently executing on this context.
        Finalised ///< Terminal state: `finalize_processing_internal()` has run.
    };

    /**
     * @brief Defines the signature for a lifecycle hook function.
     * @param context Reference to the current `Context` object.
     * @param point The `HookPoint` at which this hook is being invoked.
     */
    using LifecycleHook = std::function<void(Context<SessionType> &context, HookPoint point)>;
    /**
     * @brief Type alias for the map used to store custom data within the context.
     * Keys are strings, values are `std::any` to allow storing arbitrary types.
     */
    using CustomDataMap = qb::unordered_map<std::string, std::any>;

private:
    Request  _request;  ///< The HTTP request object associated with this context.
    Response _response; ///< The HTTP response object to be populated and sent.
    // Weak pointer to break the circular reference:
    //   HttpSession._context (shared_ptr<Context>) <-> Context._session (originally shared_ptr<Session>).
    // Using weak_ptr here prevents both objects from keeping each other alive indefinitely.
    std::weak_ptr<SessionType>             _session;         ///< Weak pointer to the client session object.
    PathParameters                         _path_parameters; ///< Path parameters extracted from the route match.
    detail::callable_copies<LifecycleHook> _routed_hooks;    ///< The router's lifecycle hooks, copied before anything runs; called first.
    detail::callable_list<LifecycleHook>   _lifecycle_hooks; ///< Those registered on this context.
    detail::callable_list<LifecycleHook>   _deferred_lifecycle_hooks;     ///< Those registered during a hook dispatch, until it returns.
    CustomDataMap                          _custom_data;                  ///< Map for storing arbitrary custom data.
    std::optional<std::string>             _cancellation_reason_internal; ///< The text a `cancel()` was given; see `Lifecycle::cause`.

    /// The current chain of tasks to be executed. Held by `shared_ptr<const ...>` so the immutable,
    /// shared compiled chain is referenced — not deep-copied — per request (a route's task list is
    /// built once at compile time and reused across requests). Null == no chain.
    std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>> _task_chain;
    size_t      _current_task_index          = 0; ///< Index of the next task to be executed in `_task_chain`.
    std::size_t _finalization_deferral_depth = 0;
    bool        _finalization_pending        = false;

    /** @brief Callback invoked when the context processing is fully finalized. Typically sends the response. */
    std::function<void(Context<SessionType> &)> _on_finalized_callback;
    /** @brief Weak pointer to the `RouterCore` that created this context. Used to access global error handlers. */
    std::weak_ptr<RouterCore<SessionType>> _router_core_wptr;
    /// The canonical pattern of the route that matched (`/users/:id`), viewing the compiled route names the task
    /// chain retains; empty for a 404 and for a request answered before matching (Huly QB-90).
    std::string_view _route_pattern;
    /// The observers of the router that created this context (`Router::add_observer`); null when it had none.
    std::shared_ptr<const detail::observer_list<SessionType>> _observers;
    /// When the router received the request; read only for an observed context.
    qb::mono_time _observed_since{};
    /// The incremental body of this response, once the handler began one (Huly QB-86). The handler owns the stream;
    /// the context keeps a weak reference, so the two make no cycle (a producer may: ResponseStream says how it is broken).
    std::weak_ptr<ResponseStream<SessionType>> _stream;
    std::size_t _streamed_bytes   = 0; ///< the producer's body bytes a streamed response took, coding and framing excluded (streamed_bytes())
    bool        _stream_begun     = false;          ///< begin_stream() ran or is running: a hook it runs gets nullptr, not a second stream
    bool        _stream_completes = false;          ///< a begun stream is open: only it, or a cancellation, completes this context
    bool        _pre_send_ran     = false;          ///< PRE_RESPONSE_SEND ran at begin_stream(): the completion does not run it again
    bool        _streamed         = false;          ///< the head left at begin_stream(): the response is on the wire, not in `_response`
    std::unique_ptr<stream_filter> _pending_filter; ///< a content coding a PRE_RESPONSE_SEND hook set while begin_stream() ran (Huly QB-1208)
    bool _stream_hooks_running = false;             ///< begin_stream() is running its PRE_RESPONSE_SEND hooks: `stream_beginning()`

    /**
     * @brief Consolidated lifecycle state.
     *
     * Packs the five orthogonal state fields previously scattered across
     * the class into a single cache-friendly POD:
     *
     *   - `state`: high-level 3-state machine (Ready / Running / Finalised).
     *   - `phase`: which task chain is being executed (Normal / NotFound / Error / Initial).
     *   - `last_result`: the `AsyncTaskResult` returned by the most recently
     *     completed task. Carried across `complete()` calls so `cancel()` /
     *     `finalize()` know how the chain exited.
     *   - `is_cancelled`: sticky cancellation flag. Orthogonal to `state`:
     *     cancellation can happen at any point while the chain is `Running`
     *     and must survive across finalisation so POST hooks can observe it.
     *   - `task_in_flight`: non-None between an `IAsyncTask::execute()` call
     *     and the matching `complete()`. Consulted exclusively by
     *     `cancel()` to decide whether to call `IAsyncTask::cancel()` on
     *     the in-flight task &mdash; replaces the per-task
     *     `_is_being_processed` flag, which was unsound because
     *     `IAsyncTask` instances are shared across pipelined/multiplexed
     *     requests.
     *
     * Invariants (asserted in debug builds where applicable):
     *   - `task_in_flight != None` => `state == Running`
     *   - `is_cancelled` is monotonic: once set, never cleared
     *   - `state` transitions only forward: Ready &rarr; Running &rarr; Finalised
     */
    enum class InFlightTask : std::uint8_t { None = 0, Task = 1, SelectedChild = 2 };

    struct Lifecycle {
        State                state               = State::Ready;
        ProcessingPhase      phase               = ProcessingPhase::INITIAL;
        AsyncTaskResult      last_result         = AsyncTaskResult::COMPLETE;
        std::uint64_t        completion_count    = 0;
        bool                 is_cancelled        = false;
        InFlightTask         task_in_flight      = InFlightTask::None;
        bool                 observers_told_end  = false; ///< `IRequestObserver::on_response` ran (exactly once)
        bool                 has_cause           = false; ///< cancelled for `cause`, whose text is built when it is read
        detail::cancel_cause cause               = detail::cancel_cause::application;
        bool                 has_hooks           = false; ///< A lifecycle hook was given to this context
        bool                 held_by_route       = false; ///< Under `RouterCore::route_request()`, which owns the context to its end
        std::uint32_t        hook_dispatch_depth = 0;
    };
    Lifecycle _lc;
    // The compiled task owns the conditional and its children transitively. This
    // borrowed target is consulted only while this Context has SelectedChild in
    // flight; the existing completion/finalization resets invalidate it before
    // another task is dispatched. Nested conditionals replace it with their leaf.
    IMiddleware<SessionType> *_selected_middleware = nullptr;

    void
    select_middleware(IMiddleware<SessionType> &middleware) noexcept {
        _selected_middleware = &middleware;
        _lc.task_in_flight   = InFlightTask::SelectedChild;
    }

    // --- Semantic queries (all `noexcept`) ---

    /// @return `true` when the context has entered its terminal
    /// `Finalised` state &mdash; no further tasks will run.
    [[nodiscard]] bool
    is_finalised_internal() const noexcept {
        return _lc.state == State::Finalised;
    }

    /// @return `true` when either the context has been cancelled or
    /// already reached its terminal state. This is the guard the
    /// task-dispatch loop uses to bail out of further work.
    [[nodiscard]] bool
    is_cancelled_or_done_internal() const noexcept {
        return _lc.is_cancelled || _lc.state == State::Finalised;
    }

    /**
     * @brief (Private) Executes all registered lifecycle hooks for a given `HookPoint`.
     * Exceptions thrown by hook functions are caught and suppressed.
     * Registrations during dispatch become visible after the outermost dispatch returns.
     * The caller holds the context across it: a hook may let go of its last owner (Huly QB-1284).
     * @param point The `HookPoint` for which to execute hooks.
     */
    void
    execute_hook_internal(HookPoint point) {
        if (_lc.has_hooks)
            run_hooks_internal(point);
    }

    /// (Private) Copies the hooks of the router, each into the place it stays in: one allocation, whatever their number (Huly QB-1284).
    void
    copy_hooks_internal(detail::callable_list<LifecycleHook> const &hooks) {
        _lc.has_hooks = true; // those copied before one that throws are told of the end
        _routed_hooks.copy(hooks);
    }

    /// (Private) An owner for a call that runs the program's code, which may let go of the last one. Null where none is needed:
    /// under route(), whose own outlives the call, and while the context is being destroyed.
    [[nodiscard]] std::shared_ptr<Context<SessionType>>
    hold_internal() noexcept {
        return _lc.held_by_route ? nullptr : this->weak_from_this().lock();
    }

    /// The hooks, of which there is one at least, called for @p point; the caller holds the context, or is its destructor.
    /// Out of line, as the two below: a request without hooks pays the test alone.
    QB_NOINLINE void
    run_hooks_internal(HookPoint point) {
        if (_lc.hook_dispatch_depth == std::numeric_limits<std::uint32_t>::max()) [[unlikely]]
            throw std::overflow_error("HTTP lifecycle hook dispatch nesting exhausted");
        ++_lc.hook_dispatch_depth;
        struct DispatchGuard {
            Context &context;
            ~DispatchGuard() noexcept {
                // Every active callable has returned now: those registered meanwhile join, where they stand. Nothing
                // is allocated, copied or ended.
                if (--context._lc.hook_dispatch_depth == 0)
                    context._lifecycle_hooks.splice_back(std::move(context._deferred_lifecycle_hooks));
            }
        } guard{*this};
        const auto call = [&](const LifecycleHook &hook) {
            if (hook) {
                try {
                    hook(*this, point);
                } catch (...) {
                    // Log: Context::execute_hook_internal: Exception in lifecycle hook for point [point].
                }
            }
        };
        for (const auto &hook : _routed_hooks)
            call(hook);
        _lifecycle_hooks.each(call);
    }

    /// The same for a caller that holds nothing: a hook may let go of the last owner of the context, which ends here then,
    /// once every hook has returned. Null while the context is being destroyed: its destructor reads it to the end.
    QB_NOINLINE void
    run_hooks_held_internal(HookPoint point) {
        const auto self = hold_internal();
        run_hooks_internal(point);
    }

    /**
     * @brief (Private) Attaches the router's observers to this context and tells them it started (Huly QB-90).
     *        Called by `RouterCore` only when its router has observers: out of line, off the unobserved path.
     */
    QB_NOINLINE void
    observe_internal(std::shared_ptr<const detail::observer_list<SessionType>> observers) noexcept {
        _observers      = std::move(observers);
        _observed_since = qb::mono_now();
        for (const auto &observer : *_observers)
            observer->on_request(*this);
    }

    /**
     * @brief (Private) Tells the observers the request ended. Called once: by the finalization (which runs once)
     *        or, for a context finalized without its callback, by the destructor, which checks the flag set here.
     * @param outcome How it ended.
     */
    void
    tell_observers_end_internal(RequestOutcome outcome) noexcept {
        _lc.observers_told_end = true;
        const RequestEnd end{outcome, qb::mono_now() - _observed_since};
        for (const auto &observer : *_observers)
            observer->on_response(*this, end);
    }

    /**
     * @brief (Private) The answer of a cancelled context whose stream was begun but whose head never left (Huly QB-101):
     *        a PRE_RESPONSE_SEND hook cancelled it inside `begin_stream()` -- `cancel()` or `complete(CANCELLED)` -- or
     *        the stream was buffered. It answers `503`, with nothing of the head the stream would have sent (detail::answer_afresh()).
     *        Applied at the first cancellation of a stream whose answer was not decided yet (a buffered stream that
     *        ended keeps the answer it decided), before any finalisation is held back.
     */
    void
    answer_unsent_stream_cancelled_internal() noexcept {
        detail::answer_afresh(_response, qb::http::status::SERVICE_UNAVAILABLE);
    }

    /**
     * @brief (Private) Finalizes the processing of the request context.
     * Ensures `POST_HANDLER_EXECUTION` hooks run and calls `_on_finalized_callback`.
     * Guards against multiple invocations.
     */
    void
    finalize_processing_internal() {
        if (_lc.state == State::Finalised) {
            return;
        }
        if (_finalization_deferral_depth > 0) {
            _finalization_pending = true;
            return;
        }
        _lc.state             = State::Finalised;
        _lc.task_in_flight    = InFlightTask::None;
        _finalization_pending = false;

        if (_lc.has_hooks || _observers) {
            answer_watched_internal();
            return;
        }
        answer_finalized_internal();
    }

    /// (Private) The same with hooks or observers: one that lets go of the last owner of the context has the others heard,
    /// and its request answered.
    QB_NOINLINE void
    answer_watched_internal() {
        const auto self = hold_internal(); // as run_hooks_held_internal(), to the last observer
        execute_hook_internal(HookPoint::POST_HANDLER_EXECUTION);
        if (!_observers) {
            answer_finalized_internal();
            return;
        }
        // What the observers see is the response the callback handed to the session, `PRE_RESPONSE_SEND` hooks applied. One
        // the session threw at was not taken: nothing was responded, whatever the request had decided (Huly QB-1284).
        const RequestOutcome outcome = _session.expired() ? RequestOutcome::SESSION_GONE : RequestOutcome::RESPONDED;
        tell_observers_end_internal(answer_finalized_internal() ? outcome : RequestOutcome::SUPPRESSED);
    }

    /// (Private) The callback that answers. @return `false` when it threw, which is logged: the session did not take the response.
    bool
    answer_finalized_internal() {
        if (_on_finalized_callback) {
            try {
                _on_finalized_callback(*this);
            } catch (std::exception const &e) {
                log_not_taken_internal(e.what());
                return false;
            } catch (...) {
                log_not_taken_internal("an exception of another type");
                return false;
            }
        }
        return true;
    }

    QB_NOINLINE void
    log_not_taken_internal([[maybe_unused]] char const *error) const noexcept {
        LOG_HTTP_ERROR("The response to " << static_cast<std::string_view>(_request.method()) << " " << _request.uri().path()
                                          << " was not taken by its session: " << error);
    }

    /**
     * @brief (Private) Executes the next task in the current `_task_chain`.
     * If the chain is exhausted or context is cancelled/finalized, it calls `finalize_processing_internal()`.
     * Handles exceptions from task execution by calling `complete(AsyncTaskResult::ERROR)`.
     */
    void
    proceed_to_next_task_internal() {
        if (is_cancelled_or_done_internal()) {
            if (!is_finalised_internal())
                finalize_processing_internal();
            return;
        }

        if (_task_chain && _current_task_index < _task_chain->size()) {
            // Pin the list alive across execute(): the error path may reseat `_task_chain`, which would
            // otherwise free the vector this task reference points into. One refcount bump, not a copy.
            const auto  chain_pin       = _task_chain;
            const auto &task_to_execute = (*chain_pin)[_current_task_index];
            if (task_to_execute) {
                _lc.task_in_flight = InFlightTask::Task;
                try {
                    task_to_execute->execute(this->shared_from_this());
                } catch (...) {
                    _lc.task_in_flight = InFlightTask::None;
                    // Only call complete() if context is not already finalized or cancelled
                    // This prevents double finalization and ensures robust error handling
                    if (!is_cancelled_or_done_internal()) {
                        if (!_stream_completes)
                            detail::answer_afresh(_response, qb::http::status::INTERNAL_SERVER_ERROR);
                        this->complete(AsyncTaskResult::ERROR);
                    }
                    // If already finalized/cancelled, the exception is ignored as the context
                    // is already in a terminal state
                }
            } else {
                _current_task_index++;
                proceed_to_next_task_internal();
            }
        } else {
            finalize_processing_internal();
        }
    }

    /** @brief Starts the already adopted chain unless a hook cancelled or finalized the context. */
    void
    start_adopted_task_chain() {
        if (is_cancelled_or_done_internal()) {
            return;
        }
        _current_task_index = 0;
        _lc.state           = State::Running;

        if (!_task_chain || _task_chain->empty()) {
            complete(AsyncTaskResult::COMPLETE);
            return;
        }
        proceed_to_next_task_internal();
    }

    // Ownership adoption precedes hooks without starting a task. On that
    // hook-only path, an idle cursor preserves PRE_HANDLER CONTINUE's former
    // terminal behaviour while names remain owned through finalisation.
    void
    adopt_task_chain_for_hooks(std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>> chain) noexcept {
        _task_chain         = std::move(chain);
        _current_task_index = _task_chain ? _task_chain->size() : 0;
    }

    /**
     * @brief Sets the current task chain for the context and starts its execution.
     *
     * If the context is already completed or cancelled, this method does nothing.
     * If the provided `chain` is empty, the context is immediately completed with `AsyncTaskResult::COMPLETE`.
     * Otherwise, the context's internal task chain is replaced with `chain`, the task index is reset,
     * and `proceed_to_next_task_internal()` is called to start processing the first task.
     *
     * @param chain A `shared_ptr` to the (immutable, shared) compiled task chain for this request.
     *              The pointer is moved in — the underlying vector is referenced, never copied.
     */
    void
    set_task_chain_and_start(std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>> chain) {
        if (is_cancelled_or_done_internal()) {
            return;
        }
        _task_chain         = std::move(chain);
        _current_task_index = 0;
        _lc.state           = State::Running;

        if (!_task_chain || _task_chain->empty()) {
            complete(AsyncTaskResult::COMPLETE);
            return;
        }
        proceed_to_next_task_internal();
    }

    /**
     * @brief Sets the current processing phase of the context.
     * This is typically managed by the `RouterCore` or by the context itself when transitioning
     * to an error handling chain.
     * @param new_phase The `ProcessingPhase` to set.
     */
    void
    set_processing_phase(ProcessingPhase new_phase) noexcept {
        _lc.phase = new_phase;
    }

    /**
     * @brief Sets the path parameters for this context.
     * This is typically called by the `RouterCore` after matching a route.
     * @param params A `PathParameters` object to be moved into the context.
     */
    void
    set_path_parameters(PathParameters params) noexcept {
        _path_parameters = std::move(params);
    }

    /**
     * @brief Sets the pattern of the route that matched; called by the `RouterCore` that matched it.
     * @param pattern A view of the compiled route names this context's task chain retains.
     */
    void
    set_route_pattern(std::string_view pattern) noexcept {
        _route_pattern = pattern;
    }

public:
    /**
     * @brief Internal RAII guard used by functional middleware that supports
     *        synchronous post-`next()` response mutation.
     *
     * While a guard is alive, terminal completion marks finalisation as
     * pending instead of sending immediately. When the outermost guard leaves
     * scope, pending finalisation is resumed. This keeps synchronous
     * middleware post-processing observable without changing the public
     * `next()` API or the normal async task contract.
     */
    class ScopedFinalizationDeferral {
    private:
        Context<SessionType> *_ctx = nullptr;

        explicit ScopedFinalizationDeferral(Context<SessionType> &ctx) noexcept
            : _ctx(&ctx) {
            ++_ctx->_finalization_deferral_depth;
        }

        friend class Context<SessionType>;

    public:
        ScopedFinalizationDeferral(const ScopedFinalizationDeferral &)            = delete;
        ScopedFinalizationDeferral &operator=(const ScopedFinalizationDeferral &) = delete;

        ScopedFinalizationDeferral(ScopedFinalizationDeferral &&other) noexcept
            : _ctx(std::exchange(other._ctx, nullptr)) {}

        ScopedFinalizationDeferral &
        operator=(ScopedFinalizationDeferral &&other) noexcept {
            if (this != &other) {
                release();
                _ctx = std::exchange(other._ctx, nullptr);
            }
            return *this;
        }

        ~ScopedFinalizationDeferral() noexcept {
            release();
        }

    private:
        void
        release() noexcept {
            if (!_ctx) {
                return;
            }
            auto *ctx = std::exchange(_ctx, nullptr);
            if (ctx->_finalization_deferral_depth > 0) {
                --ctx->_finalization_deferral_depth;
            }
            if (ctx->_finalization_deferral_depth == 0 && ctx->_finalization_pending) {
                ctx->finalize_processing_internal();
            }
        }
    };

    [[nodiscard]] ScopedFinalizationDeferral
    defer_finalization_scope() noexcept {
        return ScopedFinalizationDeferral(*this);
    }

    /**
     * @brief Constructs a `Context` object.
     * @param request The HTTP request object (moved into the context).
     * @param response_prototype A prototype `Response` object (moved).
     * @param session A `std::shared_ptr` to the client session object.
     * @param on_finalized_callback A function called when this context is fully finalized.
     * @param router_core_wptr A `std::weak_ptr` to the `RouterCore`.
     */
    Context(Request request, Response response_prototype, std::shared_ptr<SessionType> session,
            std::function<void(Context<SessionType> &)> on_finalized_callback, std::weak_ptr<RouterCore<SessionType>> router_core_wptr)
        : _request(std::move(request))
        , _response(std::move(response_prototype))
        , _session(std::move(session))
        , _on_finalized_callback(std::move(on_finalized_callback))
        , _router_core_wptr(std::move(router_core_wptr)) {}

    /**
     * @brief Destructor.
     *
     * Acts as a defensive safety net for misuse: callers are expected to drive
     * the context to `State::Finalised` via `complete()` / `cancel()` before
     * the last `shared_ptr` reference is dropped. If that invariant is broken
     * (e.g. the task chain throws and no one catches it), the destructor:
     *   1. Marks the context as `Finalised` to prevent further state changes.
     *   2. Invokes the finalisation callback inside a `try/catch` (never throws).
     *   3. Fires the `REQUEST_COMPLETE` hook chain, also inside `try/catch`.
     *
     * The destructor is `noexcept`: any exception from the hooks or the
     * finalisation callback is swallowed rather than propagated during stack
     * unwinding. Hooks invoked here MUST NOT call `shared_from_this()` on the
     * context – the control block is already in terminal release state.
     */
    ~Context() noexcept {
        try {
            if (!is_finalised_internal()) {
                finalize_processing_internal();
            }
            if (_observers && !_lc.observers_told_end) [[unlikely]] {
                tell_observers_end_internal(RequestOutcome::SUPPRESSED); // suppress_response(): no callback ran
            }
            execute_hook_internal(qb::http::HookPoint::REQUEST_COMPLETE);
        } catch (...) {
            // Intentionally swallow: a failing hook must never take down the process
            // during stack unwinding. See the contract described above.
        }
    }

    // --- Accessors ---
    /**
     * @brief Gets a mutable reference to the HTTP request object.
     * @return Reference to the `qb::http::Request` object.
     */
    [[nodiscard]] Request &
    request() noexcept {
        return _request;
    }
    /**
     * @brief Gets a constant reference to the HTTP request object.
     * @return Constant reference to the `qb::http::Request` object.
     */
    [[nodiscard]] const Request &
    request() const noexcept {
        return _request;
    }
    /**
     * @brief Gets a mutable reference to the HTTP response object.
     * @return Reference to the `qb::http::Response` object.
     */
    [[nodiscard]] Response &
    response() noexcept {
        return _response;
    }
    /**
     * @brief Gets a constant reference to the HTTP response object.
     * @return Constant reference to the `qb::http::Response` object.
     */
    [[nodiscard]] const Response &
    response() const noexcept {
        return _response;
    }
    /**
     * @brief Gets a shared pointer to the mutable client session object.
     * @return `std::shared_ptr<SessionType>` to the client session, or nullptr if the session
     *         has already been destroyed (e.g. after extraction or disconnection).
     */
    [[nodiscard]] std::shared_ptr<SessionType>
    session() noexcept {
        return _session.lock();
    }
    /**
     * @brief Gets a shared pointer to the constant client session object.
     * @return `std::shared_ptr<const SessionType>` to the client session, or nullptr if expired.
     */
    [[nodiscard]] std::shared_ptr<const SessionType>
    session() const noexcept {
        return _session.lock();
    }
    /**
     * @brief Gets a mutable reference to the path parameters extracted from the URL.
     * @return Reference to the `qb::http::PathParameters` object.
     */
    [[nodiscard]] PathParameters &
    path_parameters() noexcept {
        return _path_parameters;
    }
    /**
     * @brief Gets a constant reference to the path parameters extracted from the URL.
     * @return Constant reference to the `qb::http::PathParameters` object.
     */
    [[nodiscard]] const PathParameters &
    path_parameters() const noexcept {
        return _path_parameters;
    }

    /**
     * @brief Retrieves a specific path parameter by name (zero-copy).
     * @param name The name of the path parameter (e.g., "id" from "/users/:id").
     * @return A constant reference to the parameter's value if present, otherwise to a process-wide
     *         static empty string (always safe to keep). For a custom fallback use
     *         `path_param_or<std::string>(name, fallback)`; for a typed value use `path_param<T>(name)`.
     */
    [[nodiscard]] const std::string &
    path_param(std::string_view name) const {
        const auto it = _path_parameters.find(name);
        return it != _path_parameters.end() ? it->second : detail::empty_string_value;
    }

    /**
     * @brief The canonical pattern of the route that matched this request -- `/users/:id`, `/files/ *path` (no space), `/`:
     *        its segments joined by `/`, captures with their `:` or `*`, whatever slashes the registration used.
     * @return A view valid for the context's lifetime (the compiled route names its task chain retains); empty
     *         when no route matched (a 404) or the router answered before matching (a path over its length limit).
     *         A 405 names the route whose path matched.
     */
    [[nodiscard]] std::string_view
    route_pattern() const noexcept {
        return _route_pattern;
    }

    // --- Typed accessors (C++20) ----------------------------------------------
    // Parse a captured value into T without exceptions: integral/floating via
    // std::from_chars (whole-string match required), bool from true/false/1/0,
    // string/string_view pass through. Returns nullopt on absence OR parse error.

    /**
     * @brief Parse a raw captured value into `T` (no throw). Used by the typed
     *        `path_param<T>` / `query_param<T>` accessors. A `std::string` is a copy: memory refused is thrown.
     */
    template <typename T>
    [[nodiscard]] static std::optional<T>
    parse_value(std::string_view sv) noexcept(!std::is_same_v<T, std::string>) {
        if constexpr (std::is_same_v<T, std::string>) {
            return std::string(sv);
        } else if constexpr (std::is_same_v<T, std::string_view>) {
            return sv;
        } else if constexpr (std::is_same_v<T, bool>) {
            if (sv == "true" || sv == "1")
                return true;
            if (sv == "false" || sv == "0")
                return false;
            return std::nullopt;
        } else if constexpr (std::is_arithmetic_v<T>) {
            T          out{};
            const auto first = sv.data();
            const auto last  = sv.data() + sv.size();
            auto [ptr, ec]   = std::from_chars(first, last, out);
            if (ec == std::errc{} && ptr == last)
                return out;
            return std::nullopt;
        } else {
            static_assert(sizeof(T) == 0, "path_param<T>/query_param<T>: T must be string, string_view, bool, "
                                          "or an arithmetic type");
            return std::nullopt;
        }
    }

    /**
     * @brief Typed path parameter: `ctx->path_param<int>("id")` → `std::optional<int>`.
     * @return The parsed value, or `std::nullopt` if the parameter is absent or unparseable.
     */
    template <typename T>
    [[nodiscard]] std::optional<T>
    path_param(std::string_view name) const {
        auto v = _path_parameters.get(name);
        return v ? parse_value<T>(*v) : std::nullopt;
    }

    /** @brief Typed path parameter with a fallback: never fails, returns `fallback` on absence/parse error. */
    template <typename T>
    [[nodiscard]] T
    path_param_or(std::string_view name, T fallback) const {
        return path_param<T>(name).value_or(std::move(fallback));
    }

    /**
     * @brief Typed query parameter: `ctx->query_param<int>("page")` → `std::optional<int>`.
     * @return The parsed value, or `std::nullopt` if absent/empty or unparseable.
     */
    template <typename T = std::string>
    [[nodiscard]] std::optional<T>
    query_param(std::string_view name) const {
        // Zero-copy: Request::query() returns a stable reference (the stored value, or a static empty
        // string on a miss), so binding a const-ref here is safe.
        const std::string &raw = _request.query(name);
        if (raw.empty())
            return std::nullopt;
        return parse_value<T>(raw);
    }

    /** @brief Typed query parameter with a fallback. */
    template <typename T>
    [[nodiscard]] T
    query_param_or(std::string_view name, T fallback) const {
        return query_param<T>(name).value_or(std::move(fallback));
    }

    /**
     * @brief Deserialize the request body into `T` (no throw).
     * @details `bind<qb::json>()` parses JSON; `bind<std::string>()` returns the raw body; any other
     *          `T` is parsed as JSON then converted via `qb::json::get<T>()` (e.g. a
     *          `NLOHMANN_DEFINE_TYPE` model). Returns `std::nullopt` on any parse/convert failure.
     * @code
     * auto dto = ctx->bind<CreateTask>();
     * if (!dto) { ctx->bad_request("invalid body"); return; }
     * use(*dto);
     * @endcode
     */
    template <typename T>
    [[nodiscard]] std::optional<T>
    bind() const {
        static_assert(!std::is_same_v<T, std::string_view>, "bind<std::string_view> would dangle (view into a temporary qb::json); "
                                                            "use bind<std::string>()");
        try {
            if constexpr (std::is_same_v<T, std::string>) {
                return _request.body().template as<std::string>();
            } else if constexpr (std::is_same_v<T, qb::json>) {
                return _request.body().template as<qb::json>();
            } else {
                return _request.body().template as<qb::json>().template get<T>();
            }
        } catch (...) {
            return std::nullopt;
        }
    }

    // --- Lifecycle Hooks ---
    /**
     * @brief Adds a lifecycle hook function to be called at specific points during request processing.
     * Hooks are executed in the order they are added for a given `HookPoint`.
     * A hook added by a running hook joins the list after the outermost hook dispatch
     * returns; nested dispatches still use the original list.
     * A hook, or an observer, may let go of the last owner of the context it is called with: whichever call of the
     * program runs it, `execute_hook()`, `complete()`, `cancel()`, `begin_stream()` or the end of a finalization held
     * back, those behind it are heard, what that call does for the request is done, and the context ends before that
     * call returns, `REQUEST_COMPLETE` heard once (Huly QB-1284). At `REQUEST_COMPLETE` no owner is left: the context
     * is ending.
     * @param hook_fn A `LifecycleHook` function (std::function) to be added. If `hook_fn` is null, it's ignored.
     */
    void
    add_lifecycle_hook(LifecycleHook hook_fn) {
        if (hook_fn) {
            const auto self = hold_internal(); // the move of the hook is the program's: it may let go of the last owner
            (_lc.hook_dispatch_depth != 0 ? _deferred_lifecycle_hooks : _lifecycle_hooks).push_back(std::move(hook_fn));
            _lc.has_hooks = true;
        }
    }

    /**
     * @brief Manually executes all registered lifecycle hooks for a given `HookPoint`.
     * This is generally called internally by the `Context` or `RouterCore` at appropriate times.
     * Exceptions thrown by hook functions are caught and suppressed to prevent them from disrupting
     * the main processing flow. Consider logging such exceptions if a logging mechanism is available.
     * @param point The `HookPoint` for which to execute hooks.
     */
    void
    execute_hook(HookPoint point) {
        if (_lc.has_hooks)
            run_hooks_held_internal(point);
    }

    // --- Custom Data Management ---
    /**
     * @brief Stores a custom key-value pair in the context. Useful for sharing data between middleware and handlers.
     * The value is stored as `std::any`, allowing for arbitrary types.
     * If the key already exists, its value is overwritten.
     * @tparam T The (deduced) type of the value to store. May be specified explicitly (e.g.
     *            `ctx->set<qb::json>("key", payload)`) to guarantee a specific `std::any` tag.
     * @param key The string key for the custom data.
     * @param value The value to store. Accepted by value so that rvalues are moved into the
     *              `std::any` and lvalues incur a single copy – on par with perfect forwarding
     *              for practical payload sizes while remaining robust against explicit
     *              template-parameter specification.
     */
    template <typename T>
    void
    set(const std::string &key, T value) {
        _custom_data[key] = std::move(value);
    }

    /**
     * @brief Retrieves a custom data value by key, attempting to cast it to type `T`.
     * @tparam T The expected type of the data.
     * @param key The string key of the custom data to retrieve.
     * @return An `std::optional<T>` containing the value if the key exists and the type cast is successful.
     *         Returns `std::nullopt` if the key is not found or if the stored type cannot be cast to `T`.
     *         Catches `std::bad_any_cast` internally and returns `std::nullopt` in case of a type mismatch.
     */
    template <typename T>
    [[nodiscard]] std::optional<T>
    get(const std::string &key) const {
        auto it = _custom_data.find(key);
        if (it != _custom_data.end()) {
            try {
                return std::any_cast<T>(it->second);
            } catch (const std::bad_any_cast & /*e*/) {
                // Log: Context::get: Bad any_cast for key 'key'.
            }
        }
        return std::nullopt;
    }

    /**
     * @brief Retrieves a pointer to a custom data value by key, attempting to cast it to `T*`.
     * This method provides direct (mutable) access to the stored `std::any` if the type matches.
     * @tparam T The expected type of the data.
     * @param key The string key of the custom data to retrieve.
     * @return A pointer `T*` to the value if the key exists and the type matches. Returns `nullptr` otherwise.
     *         Returns `nullptr` if `std::any_cast` to `T*` fails (e.g. type mismatch).
     */
    template <typename T>
    [[nodiscard]] T *
    get_if(const std::string &key) noexcept {
        auto it = _custom_data.find(key);
        if (it != _custom_data.end()) {
            return std::any_cast<T>(&(it->second));
        }
        return nullptr;
    }

    /**
     * @brief Retrieves a constant pointer to a custom data value by key, attempting to cast it to `const T*`.
     * This method provides direct (read-only) access to the stored `std::any` if the type matches.
     * @tparam T The expected type of the data.
     * @param key The string key of the custom data to retrieve.
     * @return A pointer `const T*` to the value if the key exists and the type matches. Returns `nullptr` otherwise.
     *         Returns `nullptr` if `std::any_cast` to `const T*` fails (e.g. type mismatch).
     */
    template <typename T>
    [[nodiscard]] const T *
    get_if(const std::string &key) const noexcept {
        auto it = _custom_data.find(key);
        if (it != _custom_data.end()) {
            return std::any_cast<const T>(&(it->second));
        }
        return nullptr;
    }

    /**
     * @brief Checks if custom data with the given key exists in the context.
     * @param key The string key to check.
     * @return `true` if data with the specified key exists, `false` otherwise.
     */
    [[nodiscard]] bool
    has(const std::string &key) const noexcept {
        return _custom_data.find(key) != _custom_data.end();
    }

    /**
     * @brief Alias of `has()`; provided for STL alignment.
     */
    [[nodiscard]] bool
    contains(const std::string &key) const noexcept {
        return has(key);
    }

    /**
     * @brief Removes custom data associated with the given key from the context.
     * @param key The string key of the custom data to remove.
     * @return `true` if an element was removed, `false` otherwise (e.g., if the key was not found).
     * @note The return value is informational — callers legitimately ignore it when performing
     *       best-effort cleanup; we therefore deliberately do NOT annotate this with `[[nodiscard]]`.
     */
    bool
    remove(const std::string &key) noexcept {
        return _custom_data.erase(key) > 0;
    }

private:
    /// The entry of a slot's name, looked for one entry after the other: it takes no memory.
    template <typename Map>
    [[nodiscard]] QB_NOINLINE static auto
    walk_to_slot_internal(Map &data, std::string_view name) noexcept {
        auto it = data.begin();
        while (it != data.end() && it->first != name)
            ++it;
        return it;
    }

    /// The entry of a slot's name. The accessors that ask are `noexcept`, and the key a long name needs is an allocation:
    /// refused, the entry is walked to (Huly QB-1284). In line: a middleware asks for a slot at every request.
    template <typename Map>
    [[nodiscard]] QB_GNU_ALWAYS_INLINE static auto
    find_slot_internal(Map &data, std::string_view name) noexcept {
        try {
            return data.find(detail::slot_key_to_string(name));
        } catch (...) {
            return walk_to_slot_internal(data, name);
        }
    }

public:
    // --- Typed slot API -------------------------------------------------
    //
    // Overloads of the string-keyed API that accept a strongly-typed `Slot<T>`
    // instead of a raw string. They share the same underlying `CustomDataMap`
    // so they interoperate transparently with the legacy API:
    //
    //   inline constexpr qb::http::Slot<User> kUser{"auth.user"};
    //   ctx->set(kUser, user);                    // typed
    //   const User* u = ctx->get_if(kUser);       // typed, no any_cast cost footgun
    //   std::optional<User> copy = ctx->get(kUser);
    //   if (ctx->contains(kUser)) { ... }
    //   ctx->remove(kUser);
    //
    // The compile-time type check fires at `set` / `get` sites. Reads stay as
    // fast as the string-keyed `get_if<T>(key)` since `any_cast<T>(&any)` is the
    // same operation &mdash; what you gain is the impossibility of writing
    // `int` and reading `std::size_t` into a silent `nullopt`.

    /**
     * @brief Stores a value under a strongly-typed slot.
     *
     * Equivalent to `set<Slot<T>::value_type>(slot.name, value)` but the
     * declared value type of the slot must match `T` &mdash; passing the
     * wrong type is a compile error.
     *
     * @tparam T Deduced; must be the slot's `value_type`.
     * @param slot  The strongly-typed slot (usually a `constexpr` global).
     * @param value The value to store (moved into the map's `std::any`).
     */
    template <typename T>
    void
    set(const Slot<T> &slot, T value) {
        _custom_data[detail::slot_key_to_string(slot.name)] = std::move(value);
    }

    /**
     * @brief Constructs a value in-place under a strongly-typed slot.
     *
     * Avoids the move that `set()` performs. Useful for non-movable types or
     * to save one relocation for large payloads.
     *
     * @tparam T The slot's `value_type`.
     * @tparam Args The argument types forwarded to `T`'s constructor.
     * @param slot The strongly-typed slot.
     * @param args Constructor arguments for `T`.
     * @return Reference to the newly-constructed value.
     */
    template <typename T, typename... Args>
    T &
    emplace(const Slot<T> &slot, Args &&...args) {
        auto &any_ref = _custom_data[detail::slot_key_to_string(slot.name)];
        any_ref.template emplace<T>(std::forward<Args>(args)...);
        return *std::any_cast<T>(&any_ref);
    }

    /**
     * @brief Retrieves a copy of the value under a strongly-typed slot.
     * @return `std::optional<T>` containing the value if present and
     *         type-compatible; `std::nullopt` otherwise. With typed slots
     *         a `nullopt` return strictly means "slot not set yet" &mdash;
     *         there is no runtime type mismatch path unless the slot key
     *         was also written to via the legacy string API with a
     *         different `T`.
     */
    template <typename T>
    [[nodiscard]] std::optional<T>
    get(const Slot<T> &slot) const {
        const auto it = find_slot_internal(_custom_data, slot.name);
        if (it != _custom_data.end()) {
            if (const T *ptr = std::any_cast<T>(&(it->second))) {
                return *ptr;
            }
        }
        return std::nullopt;
    }

    /**
     * @brief Returns a mutable pointer to the value under a typed slot, or
     *        `nullptr` if absent.
     *
     * Preferred over `get()` in the hot path: no copy, no `std::optional`
     * wrapping. Mirrors `std::get_if` semantics.
     */
    template <typename T>
    [[nodiscard]] T *
    get_if(const Slot<T> &slot) noexcept {
        const auto it = find_slot_internal(_custom_data, slot.name);
        if (it != _custom_data.end()) {
            return std::any_cast<T>(&(it->second));
        }
        return nullptr;
    }

    /**
     * @brief `get_if` overload returning `const T*`.
     */
    template <typename T>
    [[nodiscard]] const T *
    get_if(const Slot<T> &slot) const noexcept {
        const auto it = find_slot_internal(_custom_data, slot.name);
        if (it != _custom_data.end()) {
            return std::any_cast<const T>(&(it->second));
        }
        return nullptr;
    }

    /**
     * @brief Returns the value under the slot, or `fallback` if the slot
     *        is not set (or holds an incompatible type).
     *
     * @tparam T The slot's `value_type`.
     * @tparam U A type convertible to `T` used to produce the fallback.
     *           Defaults to `T` to allow `ctx->get_or(kUser, User{})`.
     */
    template <typename T, typename U = T>
    [[nodiscard]] T
    get_or(const Slot<T> &slot, U &&fallback) const {
        if (const T *ptr = get_if(slot)) {
            return *ptr;
        }
        return static_cast<T>(std::forward<U>(fallback));
    }

    /**
     * @brief Returns whether a value has been stored under the typed slot.
     *
     * Mirrors the semantics of the string-keyed `contains()` but with
     * compile-time checking of the slot name / value type pair. Does not
     * verify the stored type &mdash; it only checks key presence &mdash;
     * so this remains a cheap map lookup.
     */
    template <typename T>
    [[nodiscard]] QB_GNU_ALWAYS_INLINE bool
    contains(const Slot<T> &slot) const noexcept {
        return find_slot_internal(_custom_data, slot.name) != _custom_data.end();
    }

    /**
     * @brief Removes the value stored under the typed slot.
     * @return `true` if an element was removed.
     */
    template <typename T>
    bool
    remove(const Slot<T> &slot) noexcept {
        const auto it = find_slot_internal(_custom_data, slot.name);
        if (it == _custom_data.end())
            return false;
        _custom_data.erase(it);
        return true;
    }

    // --- Response Helpers ---

    /**
     * @brief Sets the response for a redirect and finalises the context.
     *
     * Sets the status and `Location` header. Does not force `Content-Length`; if you attach
     * an HTML body for clients that ignore the status, set `_response.body()` (and headers)
     * **before** calling this method. Always calls `complete(AsyncTaskResult::COMPLETE)` —
     * no further headers or body changes apply after this returns.
     *
     * @param url The URL to redirect to.
     * @param status_code The HTTP status code for the redirect (e.g., `qb::http::status::FOUND` (302),
     *                    `qb::http::status::MOVED_PERMANENTLY` (301)). Defaults to `qb::http::status::FOUND`.
     */
    void
    redirect(const std::string &url, qb::http::status status_code = qb::http::status::FOUND) {
        _response.status() = status_code;
        _response.set_header("Location", url);
        complete(AsyncTaskResult::COMPLETE);
    }

    /**
     * @brief Sets the response body to a JSON object and finalises the context.
     *
     * Sets Content-Type to "application/json; charset=utf-8", then calls
     * `complete(AsyncTaskResult::COMPLETE)`. Set all headers first if you need custom fields.
     *
     * @param json_data The qb::json object to send (by-value sink: moved into the body, so a
     *                  temporary is consumed without a copy; an lvalue is copied once as before).
     * @param status_code The HTTP status code. Defaults to 200 OK (`qb::http::status::OK`).
     */
    void
    json(qb::json json_data, qb::http::status status_code = qb::http::status::OK) {
        _response.status() = status_code;
        _response.set_content_type("application/json; charset=utf-8");
        _response.body() = std::move(json_data);
        complete(AsyncTaskResult::COMPLETE);
    }

    /**
     * @brief Sets the response body to a plain text string and finalises the context.
     *
     * Ends with `complete(AsyncTaskResult::COMPLETE)`; add headers before calling.
     *
     * @param text_data The string to send (by-value sink: moved into the body).
     * @param status_code The HTTP status code. Defaults to 200 OK (`qb::http::status::OK`).
     * @param content_type The Content-Type header value. Defaults to "text/plain; charset=utf-8".
     */
    void
    text(std::string text_data, qb::http::status status_code = qb::http::status::OK,
         const std::string &content_type = "text/plain; charset=utf-8") {
        _response.status() = status_code;
        _response.set_content_type(content_type);
        _response.body() = std::move(text_data);
        complete(AsyncTaskResult::COMPLETE);
    }

    /**
     * @brief Sets the response body to an HTML string and finalises the context.
     *
     * Sets Content-Type to "text/html; charset=utf-8", then `complete(AsyncTaskResult::COMPLETE)`.
     *
     * @param html_data The HTML string to send (by-value sink: moved into the body).
     * @param status_code The HTTP status code. Defaults to 200 OK (`qb::http::status::OK`).
     */
    void
    html(std::string html_data, qb::http::status status_code = qb::http::status::OK) {
        _response.status() = status_code;
        _response.set_content_type("text/html; charset=utf-8");
        _response.body() = std::move(html_data);
        complete(AsyncTaskResult::COMPLETE);
    }

    /**
     * @brief Sets the response status to 204 No Content and clears the body.
     * This also removes "Content-Type" and "Content-Length" headers, as they are
     * typically omitted for 204 No Content responses.
     */
    void
    no_content() {
        _response.status() = qb::http::status::NO_CONTENT;
        _response.body().clear();
        _response.remove_header("Content-Type");
        _response.remove_header("Content-Length");
        complete(AsyncTaskResult::COMPLETE);
    }

    /**
     * @brief Sets the response status code.
     * @param status_code The HTTP status code to set (e.g., `qb::http::status::OK`, `qb::http::status::NOT_FOUND`).
     */
    Context<SessionType> &
    status(qb::http::status status_code) {
        _response.status() = status_code;
        return *this;
    }

    /**
     * @brief Sets a 400 Bad Request response.
     * The response body will be plain text.
     * @param error_message The error message for the response body. Defaults to "Bad Request".
     */
    void
    bad_request(const std::string &error_message = "Bad Request") {
        text(error_message, qb::http::status::BAD_REQUEST);
    }

    /**
     * @brief Sets a 401 Unauthorized response.
     * The response body will be plain text.
     * @param error_message The error message for the response body. Defaults to "Unauthorized".
     */
    void
    unauthorized(const std::string &error_message = "Unauthorized") {
        text(error_message, qb::http::status::UNAUTHORIZED);
    }

    /**
     * @brief Sets a 403 Forbidden response.
     * The response body will be plain text.
     * @param error_message The error message for the response body. Defaults to "Forbidden".
     */
    void
    forbidden(const std::string &error_message = "Forbidden") {
        text(error_message, qb::http::status::FORBIDDEN);
    }

    /**
     * @brief Sets a 404 Not Found response.
     * The response body will be plain text.
     * @param error_message The error message for the response body. Defaults to "Not Found".
     */
    void
    not_found(const std::string &error_message = "Not Found") {
        text(error_message, qb::http::status::NOT_FOUND);
    }

    /**
     * @brief Sets a 500 Internal Server Error response.
     * The response body will be plain text.
     * @param error_message The error message for the response body. Defaults to "Internal Server Error".
     */
    void
    internal_server_error(const std::string &error_message = "Internal Server Error") {
        text(error_message, qb::http::status::INTERNAL_SERVER_ERROR);
    }

    /**
     * @brief Signals the completion of the current task in the processing chain.
     *
     * This method is crucial for the progression of the HTTP request lifecycle. Each `IAsyncTask` (middleware or handler)
     * must call `complete()` on its `Context` when it has finished its processing to indicate its outcome.
     * The `result` parameter dictates how the `Context` should proceed:
     * - `AsyncTaskResult::CONTINUE`: Proceeds to the next task in the current chain.
     * - `AsyncTaskResult::COMPLETE`: Finalizes processing for this request. No further tasks in the current chain are run.
     * - `AsyncTaskResult::CANCELLED`: Marks the context as cancelled and finalizes processing. The first cancellation
     *   tells a stream still open, as `cancel()` does: a streamed head on the wire closes the connection (Huly QB-101).
     * - `AsyncTaskResult::ERROR`: Attempts to switch to a configured error handling chain. If no error chain is set, or if
     *   the context is already in an error chain, it sets a 500 Internal Server Error and finalizes.
     * - `AsyncTaskResult::FATAL_SPECIAL_HANDLER_ERROR`: Indicates a critical error in a special handler (like 404 or error chain).
     *   Sets a 500 error and finalizes immediately, bypassing further error chain logic.
     *
     * If the context is already finalized (`_lc.state == State::Finalised`) or cancelled (`_lc.is_cancelled` is true),
     * most calls to `complete()` (except with `AsyncTaskResult::CANCELLED`) will be ignored to prevent conflicts.
     * So are they while a stream `begin_stream()` returned is open: the stream completes the context itself, at its
     * `end()`, its `abort()` or its destruction (Huly QB-86). The method also clears the in-flight flag of the
     * current task.
     *
     * ### Caller contract: exactly one terminal `complete()` per task invocation
     *
     * A task body (middleware / handler / error-chain task) MUST signal its outcome with exactly one
     * terminal `complete()` — `COMPLETE`, `ERROR`, `CANCELLED`, or `FATAL_SPECIAL_HANDLER_ERROR` — per
     * invocation (any number of `CONTINUE`-then-terminal is one logical outcome). The framework's own
     * adapters honor this and are the pattern to copy when writing raw tasks:
     *   - Coroutine routes (@ref coro_task.h) snapshot `completion_count()` and only auto-complete when
     *     the user did not already signal an outcome.
     *   - `IMiddleware` / `RouteHandler` adapters guard their fallback completion with
     *     `!is_completed() && !is_cancelled()`.
     *   - `FunctionalMiddleware`'s `next` is a one-shot: the SECOND call is ignored. The guard lives in the
     *     per-invocation closure (`next_called`), which is what carries "this invocation already completed"
     *     across an async deferral.
     *
     * ### Why `complete()` cannot self-defend against a double terminal call
     *
     * `complete()` receives only a `result` — never the identity of the calling task — so it cannot reject
     * a *second* terminal call from a body that already completed. This is benign for the cases the lifecycle
     * guards above already cover (post-finalisation / post-cancellation): the first call wins, the trailing
     * one is a silent no-op. It is NOT recoverable in one specific window: a task that calls
     * `complete(ERROR)` and then a stray `complete(COMPLETE)`. `complete(ERROR)` reseats the chain to a
     * configured error chain and dispatches its first task; if that task is asynchronous, `complete(ERROR)`
     * returns WITHOUT finalising, leaving the context `Running` in `ProcessingPhase::ERROR_CHAIN` with
     * `task_in_flight != None`. The stray `complete(COMPLETE)` then finalises first and clobbers the error
     * chain (whose own later `complete()` becomes the no-op).
     *
     * This window cannot be closed inside `complete()`. At entry, the stray and the *legitimate* in-flight
     * error-chain task's completion are byte-for-byte identical in every observable dimension — `state`,
     * `phase`, `task_in_flight`, `completion_count`, `_current_task_index`, `last_result`, re-entrancy
     * depth. They differ ONLY by which event-loop turn they fire in (the stray is synchronous with
     * `complete(ERROR)`; the legit completion is a later turn), a boundary the `Context` cannot observe.
     * Any phase/counter guard added here drops the legit completion too — which in production never
     * finalises the request (the session holds the only `shared_ptr<Context>`) and hangs the connection.
     * Do NOT add a `phase == ERROR_CHAIN` guard here; see the anti-regression test
     * `RouterErrorHandlingTest.CompleteAfterAsyncErrorChainLetsTheStrayCompleteWin`. The correct fix lives
     * in the caller: issue exactly one terminal `complete()`, guarding with `completion_count()` /
     * `is_completed()` exactly as the adapters above do.
     *
     * @param result The outcome of the current task. Defaults to `AsyncTaskResult::COMPLETE`.
     * @throws Can indirectly lead to exceptions if `finalize_processing_internal()` or subsequent task executions throw,
     *         though this method itself tries to catch exceptions during its switch statement logic and set a 500 error.
     */
    void
    complete(AsyncTaskResult result = AsyncTaskResult::COMPLETE) {
        if (is_finalised_internal() && result != AsyncTaskResult::CANCELLED) {
            return;
        }
        if (_stream_completes && result != AsyncTaskResult::CANCELLED) [[unlikely]] {
            return; // a begun stream owns the completion (Huly QB-86): a handler may hand it on and return
        }
        if (_lc.is_cancelled && result != AsyncTaskResult::CANCELLED) {
            if (!is_finalised_internal()) {
                finalize_processing_internal();
            }
            return;
        }

        _lc.task_in_flight = InFlightTask::None;
        _lc.last_result    = result;
        ++_lc.completion_count;

        try {
            switch (result) {
                case AsyncTaskResult::CONTINUE:
                    if (_lc.is_cancelled) {
                        finalize_processing_internal();
                        return;
                    }
                    _current_task_index++;
                    proceed_to_next_task_internal();
                    break;

                case AsyncTaskResult::COMPLETE:
                    finalize_processing_internal();
                    break;

                case AsyncTaskResult::CANCELLED: {
                    // The first cancellation of a live context tells its stream, as cancel() does -- which arrives here
                    // cancelled already, its stream told (Huly QB-101).
                    const bool first = !_lc.is_cancelled && !is_finalised_internal();
                    const auto self  = _stream_begun ? hold_internal() : nullptr; // as cancel_internal()
                    _lc.is_cancelled = true;
                    if (_stream_begun) [[unlikely]] {
                        if (first)
                            tell_stream_cancelled_internal();
                        // At the first cancellation, not at the finalisation a middleware's deferral scope may hold back,
                        // nor again at a later one: what the middleware writes after next() on the cancelled request
                        // stays its own (Huly QB-101).
                        if (!_streamed && !is_finalised_internal() && !_finalization_pending)
                            answer_unsent_stream_cancelled_internal();
                    }
                    finalize_processing_internal();
                    break;
                }

                case AsyncTaskResult::FATAL_SPECIAL_HANDLER_ERROR:
                    _response.status() = qb::http::status::INTERNAL_SERVER_ERROR;
                    finalize_processing_internal();
                    break;

                case AsyncTaskResult::ERROR:
                    if (_lc.is_cancelled) {
                        finalize_processing_internal();
                        return;
                    }
                    if (_lc.phase == ProcessingPhase::ERROR_CHAIN) {
                        _response.status() = qb::http::status::INTERNAL_SERVER_ERROR;
                        finalize_processing_internal();
                    } else {
                        auto router_core_shared = _router_core_wptr.lock();
                        if (router_core_shared && router_core_shared->is_error_chain_set()) {
                            auto error_chain_tasks = router_core_shared->get_retained_error_tasks(_task_chain);
                            if (error_chain_tasks && !error_chain_tasks->empty()) {
                                set_processing_phase(ProcessingPhase::ERROR_CHAIN);
                                _task_chain         = std::move(error_chain_tasks);
                                _current_task_index = 0;
                                _lc.state           = State::Running;
                                proceed_to_next_task_internal();
                            } else {
                                _response.status() = qb::http::status::INTERNAL_SERVER_ERROR;
                                finalize_processing_internal();
                            }
                        } else {
                            _response.status() = qb::http::status::INTERNAL_SERVER_ERROR;
                            finalize_processing_internal();
                        }
                    }
                    break;
            }
        } catch (...) {
            _response.status() = qb::http::status::INTERNAL_SERVER_ERROR;
            finalize_processing_internal();
        }
    }

    /**
     * @brief Cancels the current request processing.
     *
     * This method is used to manually cancel the request processing. It sets the context's cancellation flag,
     * records the cancellation reason, and attempts to cancel the currently executing task. The answer is `503
     * Service Unavailable`, unless a streamed head already left with its own status (Huly QB-86). A context whose stream
     * was begun but whose head never left -- buffered, or cancelled by a `PRE_RESPONSE_SEND` hook inside
     * `begin_stream()` -- answers its 503 with no body and without the head's representation headers (type, framing,
     * coding, range, validators, caching...), through this call or `complete(AsyncTaskResult::CANCELLED)` alike, once,
     * unless its answer was already decided (a buffered stream that ended): what a middleware writes after it on the
     * cancelled request is kept (Huly QB-101).
     *
     * Memory refused stops none of it (Huly QB-1284): a reason that cannot be copied is told as an empty one. Without a
     * reason nothing is allocated, and `cancellation_reason()` answers "Cancelled by application".
     */
    void
    cancel() noexcept {
        cancel(detail::cancel_cause::application);
    }

    /// The library's own cancellations: `cancel()` for @p cause, whose text `cancellation_reason()` answers. No memory asked.
    /// A template, which a braced list does not reach: `cancel({})` is an empty text, as in 3.3.0.
    template <std::same_as<detail::cancel_cause> Cause>
    void
    cancel(Cause const cause) noexcept {
        if (is_cancelled_or_done_internal())
            return;
        name_cause_internal(cause);
        cancel_internal();
    }

    /**
     * @brief Cancels the current request processing for the reason given; the rest is `cancel()`'s.
     * @param reason The reason for cancellation, copied.
     */
    void
    cancel(const std::string &reason) noexcept {
        if (is_cancelled_or_done_internal())
            return;
        keep_reason_internal(reason);
        cancel_internal();
    }

    /**
     * @brief Cancels the current request processing for the reason given, a literal or a C string.
     * @param reason The reason for cancellation, copied. No `std::string` is built of it in the caller: memory refused
     *               there would leave the request running -- or, in a `noexcept` caller, end the process. In line, for the
     *               compiler to count a literal's length, as it did for the string built in the caller.
     */
    template <typename Text>
    requires(std::is_pointer_v<std::decay_t<Text>> && std::is_convertible_v<const Text &, const char *>)
    QB_GNU_ALWAYS_INLINE void
    cancel(const Text &reason) noexcept {
        if (is_cancelled_or_done_internal())
            return;
        keep_reason_internal(static_cast<const char *>(reason));
        cancel_internal();
    }

private:
    /// The first event named is the reason: the abort of a stream resets it, and the reset cancels the request in its own words.
    void
    name_cause_internal(detail::cancel_cause const cause) noexcept {
        if (!_lc.has_cause && !is_cancelled_or_done_internal()) {
            _lc.has_cause = true;
            _lc.cause     = cause;
        }
    }

    /// Copies the reason of a cancellation. Memory refused leaves an empty one: the request is cancelled all the same.
    template <typename Text>
    QB_GNU_ALWAYS_INLINE void
    keep_reason_internal(const Text &reason) noexcept {
        if (_lc.has_cause) [[unlikely]]
            return;
        try {
            _cancellation_reason_internal.emplace(reason);
        } catch (std::exception const &) {
            _cancellation_reason_internal.emplace();
        }
    }

    /// What every `cancel()` of a live context does, its reason told.
    void
    cancel_internal() noexcept {
        _lc.is_cancelled        = true;
        const bool under_a_task = _lc.task_in_flight != InFlightTask::None && _task_chain && _current_task_index < _task_chain->size();
        // Either call below may let go of the last owner: the reset of the stream takes the context out of its session's table,
        // and the task's cancel() is the program's.
        const auto self = _stream_begun || under_a_task ? hold_internal() : nullptr;
        if (_stream_begun)
            tell_stream_cancelled_internal(); // a producer is told; a streamed head on the wire closes the connection

        if (under_a_task) {
            const auto in_flight = std::exchange(_lc.task_in_flight, InFlightTask::None);
            if (in_flight == InFlightTask::SelectedChild) {
                try {
                    _selected_middleware->cancel();
                } catch (...) {
                    // Cancellation remains final even if the selected child throws.
                }
            } else {
                // Its chain stays while the context does: nothing gives a cancelled context another.
                if (const auto &task = (*_task_chain)[_current_task_index]) {
                    try {
                        task->cancel();
                    } catch (...) {
                        // Log: Context::cancel: Exception during task's cancel() method.
                    }
                }
            }
            answer_cancelled_internal();
            return;
        }
        answer_cancelled_internal();
    }

private:
    /// The end of cancel(), the task in flight told.
    void
    answer_cancelled_internal() {
        // Service Unavailable on cancellation, whatever the status was -- unless the head already left with its own
        // (a streamed response, Huly QB-86): the peer received that one, and observers read what the peer received.
        if (!_streamed)
            _response.status() = qb::http::status::SERVICE_UNAVAILABLE;

        AsyncTaskResult cancel_result = AsyncTaskResult::CANCELLED;
        this->complete(cancel_result);
    }

public:
    /**
     * @brief Checks if the request processing has been cancelled.
     * @return `true` if `cancel()` has been called on this context, `false` otherwise.
     */
    [[nodiscard]] bool
    is_cancelled() const noexcept {
        return _lc.is_cancelled;
    }

    /**
     * @brief Checks if the request processing has been fully completed and finalized.
     * @return `true` if the finalization logic has been run (i.e., the context is in
     *         `State::Finalised`), `false` otherwise.
     */
    [[nodiscard]] bool
    is_completed() const noexcept {
        return is_finalised_internal();
    }

    /**
     * @brief Returns the current lifecycle state of the context.
     */
    [[nodiscard]] State
    state() const noexcept {
        return _lc.state;
    }

    /**
     * @brief Marks this context as finalized without invoking the response-sending callback.
     *
     * Use when ownership of the request and/or response has been transferred elsewhere
     * (e.g., during a WebSocket protocol upgrade) so that the Context destructor does not
     * attempt to send a stale or moved-from HTTP response over the original transport.
     *
     * After this call `is_completed()` returns `true` and neither the finalisation
     * callback nor any POST_HANDLER_EXECUTION hooks will be executed.
     */
    void
    suppress_response() noexcept {
        _on_finalized_callback = nullptr;
        _lc.state              = State::Finalised;
        _lc.task_in_flight     = InFlightTask::None;
    }

    /**
     * @brief Begin writing the body of this response piece by piece (Huly QB-86).
     * @return The stream the handler writes through. The handler OWNS it: the context and the session keep weak
     *         references, and a stream dropped before `end()` is aborted. `nullptr` once the context is finalised,
     *         cancelled or about to be (a completion a middleware holds back), or from a PRE_RESPONSE_SEND hook this
     *         very call runs. A second call returns the same stream while the handler holds it.
     * @details From this call the stream owns the completion: `complete()` is ignored until the stream ends, so the
     *          handler may hand the stream to a producer and return. Then, in order:
     *          1. Whether the response can go to the wire as it is produced, as the handler left it: the session
     *             offers the streaming hooks (the HTTP/1.1, HTTP/2 and HTTP/3 server sessions do) and answers this
     *             context, the status carries a body (not 1xx, 204, 304), and the head frames it -- a valid
     *             `Content-Length`, or a `Transfer-Encoding` whose only coding is `chunked`, or neither and a
     *             request that is not HTTP/1.0. If not, the stream is BUFFERED: the pieces gather in
     *             `response().body()` after what is there and leave whole at `end()` through the ordinary
     *             completion, its hooks included.
     *          2. The PRE_RESPONSE_SEND hooks run, the head's last chance: they see the head that will leave and an
     *             empty body -- a body already in the response is moved aside, to be the stream's first piece.
     *          3. The framing is decided from the head as the hooks left it: a valid `Content-Length` is honoured and
     *             enforced, the first piece included; a `Transfer-Encoding` whose only coding is `chunked` is chunked
     *             framing as it stands; neither is `Transfer-Encoding: chunked`, added -- on a session that delimits
     *             its messages (HTTP/2 END_STREAM, HTTP/3 FIN) it is `end_of_stream` framing instead, with no coding
     *             header, which is hop-by-hop there. A head the hooks turned into something a stream cannot carry -- a
     *             status without a body, another coding, a malformed or a second framing header -- is BUFFERED, the
     *             first piece back in the body and the hooks marked as run, so the completion does not run them again.
     *          4. The head leaves now, then the first piece. The response to a HEAD request is complete at its head:
     *             the context completes here, and the stream only counts what it is given.
     *          Set the status and the headers before calling it: on the streaming path they are sent. What its own
     *          preparation throws before the head left -- an allocation -- cancels the request (its 503) before it goes
     *          on: from the call only the stream or a cancellation completes the context, and nothing else would have
     *          answered it (Huly QB-1283). What the head's sends throw is the session's to settle: see below.
     */
    [[nodiscard]] std::shared_ptr<ResponseStream<SessionType>>
    begin_stream() {
        if (_stream_begun)
            return _stream.lock();
        if (is_finalised_internal() || _lc.is_cancelled || _finalization_pending)
            return nullptr;
        _stream_begun     = true;
        _stream_completes = true; // from here only the stream, or a cancellation, completes this context
        if (!_lc.has_hooks && !_observers)
            return begin_stream_settled_internal();
        const auto self = hold_internal(); // as run_hooks_held_internal(), until the stream is begun
        return begin_stream_settled_internal();
    }

private:
    /// begin_stream(), the context held where a hook could end it: what it throws before the head left cancels the request.
    [[nodiscard]] std::shared_ptr<ResponseStream<SessionType>>
    begin_stream_settled_internal() {
        try {
            return begin_stream_internal();
        } catch (...) {
            if (!_streamed) [[unlikely]] {
                // Nothing of the response is on the wire: the request is cancelled, as nothing else would end it -- the
                // peer waited for ever (found by the HTTP/2 head's allocation sweep).
                _stream_hooks_running = false;
                _pending_filter.reset();
                _stream_completes = false;
                if (!is_cancelled())
                    cancel(detail::cancel_cause::head_unsent);
            }
            throw;
        }
    }

    /// The body of begin_stream(), from its decision on: what it throws before the head left is settled above.
    [[nodiscard]] std::shared_ptr<ResponseStream<SessionType>>
    begin_stream_internal() {
        auto           session   = _session.lock();
        stream_framing framing   = stream_framing::buffered;
        std::size_t    declared  = 0;
        std::size_t    high      = 0;
        std::size_t    cap       = static_cast<std::size_t>(-1);
        bool           head_only = false;
        Body           preamble;
        if constexpr (streaming_session<SessionType>) {
            if (session && !detail::status_carries_no_body(static_cast<int>(_response.status().code()))
                && stream_framing_of_head_internal(declared) != stream_framing::buffered && session->stream_can_answer(*this)) {
                if (!_response.body().empty()) {
                    preamble = std::move(_response.body());
                    _response.body().clear();
                }
                _pre_send_ran         = true;
                _stream_hooks_running = true;
                execute_hook_internal(HookPoint::PRE_RESPONSE_SEND); // the head leaves now: the hooks' last chance at it
                _stream_hooks_running = false;
                if (is_finalised_internal() || _lc.is_cancelled) {
                    _pending_filter.reset();
                    _stream_completes = false;
                    return nullptr; // a hook ended the request
                }
                declared = 0;
                framing  = detail::status_carries_no_body(static_cast<int>(_response.status().code()))
                               ? stream_framing::buffered
                               : stream_framing_of_head_internal(declared);
                if (_pending_filter && framing != stream_framing::buffered)
                    apply_stream_coding_internal(framing, declared); // the head set for the coding, the framing read again (Huly QB-1208)
                if (framing == stream_framing::buffered) {
                    _pending_filter.reset();                // no stream to code: the body leaves whole, as it is, under its own head
                    _response.body() = std::move(preamble); // buffered after all: the first piece is the body's start again
                } else {
                    if (framing == stream_framing::chunked) {
                        if (session->stream_delimits_messages()) {
                            // DATA frames, END_STREAM: no chunked coding on HTTP/2 and HTTP/3. The `Transfer-Encoding:
                            // chunked` a handler written for HTTP/1.1 said (the only coding this framing admits) goes
                            // with it: the field is forbidden there, and the head would be refused.
                            framing = stream_framing::end_of_stream;
                            _response.remove_header("Transfer-Encoding");
                        } else if (!_response.has_header("Transfer-Encoding")) {
                            _response.set_header("Transfer-Encoding", "chunked");
                        }
                    }
                    head_only = session->stream_request_is_head(*this);
                    high      = session->stream_high_watermark();
                    cap       = session->stream_write_cap();
                }
            }
        }
        auto stream = std::make_shared<ResponseStream<SessionType>>(this->weak_from_this(), _session, framing, declared, head_only, high, cap,
                                                                    _request.stream_id);
        _stream     = stream;
        if (_pending_filter && framing != stream_framing::buffered && !head_only)
            stream->install_filter(std::move(_pending_filter)); // the coding the hook set: the pieces leave coded (Huly QB-1208)
        _pending_filter.reset();
        if (framing == stream_framing::buffered) {
            stream->_written = _response.body().size(); // a body already there is the stream's first piece
            return stream;
        }
        if constexpr (streaming_session<SessionType>) {
            // From here the response belongs to the wire: the ordinary completion neither runs the hooks again nor
            // sends `_response`.
            _streamed      = true;
            bool head_sent = false;
            try {
                head_sent = session->stream_head(*this, stream);
            } catch (...) {
                // The head's sends threw. The session's own work -- an allocation, a send the backend refused -- ended
                // the stream and the request there (Huly QB-1283). Otherwise what threw is a handler's under
                // the head's sends, which HTTP/3 lets go on once its work is done (one call of its endpoint): the head
                // left. A HEAD's response is whole at its head: completed, as below; another's request is cancelled,
                // which aborts its live stream -- reset, the peer never waits for the rest.
                _stream_completes = false;
                if (!is_cancelled()) {
                    if (head_only) {
                        stream->_written = preamble.size();
                        complete(AsyncTaskResult::COMPLETE);
                    } else
                        cancel(detail::cancel_cause::head_unsent);
                }
                throw;
            }
            if (!head_sent) {
                // The head could not be written (the session closed the connection): the request is over.
                stream->cancel();
                _stream_completes = false;
                cancel(detail::cancel_cause::head_unsent);
                return stream;
            }
            if (head_only) {
                // The response to HEAD is whole at its head, and the session ended the exchange there: the context
                // completes now; the stream counts what it is given and never touches the session again.
                stream->_written  = preamble.size();
                _stream_completes = false;
                complete(AsyncTaskResult::COMPLETE);
                return stream;
            }
            if (!preamble.empty()
                && stream->write(std::string_view(preamble.raw().begin(), preamble.size())) != ResponseStream<SessionType>::write_result::taken)
                stream->abort(); // a first piece the stream cannot take: past the declared length, or past the hard cap
        }
        return stream;
    }

public:
    /// The head of this response went to the wire at `begin_stream()`: the body follows through the stream, and the
    /// ordinary completion sends nothing more (Huly QB-86).
    [[nodiscard]] bool
    is_streaming() const noexcept {
        return _streamed;
    }

    /// `begin_stream()` is running its `PRE_RESPONSE_SEND` hooks and the head has not left yet: what such a hook sees
    /// when the body will come through a stream rather than whole (Huly QB-1208) -- the moment to set a content
    /// coding on it. False at the ordinary completion, a buffered stream's included.
    [[nodiscard]] bool
    stream_beginning() const noexcept {
        return _stream_hooks_running;
    }

    /**
     * @brief Set the content coding the stream `begin_stream()` is creating will apply to its pieces (Huly QB-1208).
     * @details For a `PRE_RESPONSE_SEND` hook, while `stream_beginning()`: the hook hands the filter here and touches
     *          no header; once the hooks ran and the framing is known not buffered, the context sets the head for the
     *          coding -- `Content-Length` dropped (the coded length is unknown: chunked on HTTP/1.1, END_STREAM or FIN
     *          on HTTP/2 and HTTP/3, whatever a later hook declared), `Content-Encoding` the filter's `name()`,
     *          `Accept-Encoding` listed in `Vary` once, a strong `ETag` made weak, `Accept-Ranges` dropped -- and the
     *          stream takes the filter: the pieces leave coded, the tail at `end()`. A request that reads no chunked
     *          body (HTTP/1.0) keeps its length and gets no coding, as does a response that turns out buffered after
     *          all, or one a later hook made a range or coded itself; a HEAD's head carries the coded description its
     *          GET would, its stream nothing to code. A second call replaces the first; outside
     *          `stream_beginning()` the filter is ignored.
     */
    void
    set_stream_coding(std::unique_ptr<stream_filter> filter) noexcept {
        if (_stream_hooks_running && filter)
            _pending_filter = std::move(filter);
    }

    /// Begin a Server-Sent Events response (Huly QB-86): `qb::http::sse::begin(ctx)`, defined in `sse.h` -- the head
    /// of a `text/event-stream`, then `begin_stream()`, wrapped in an `sse::Stream` that writes events.
    [[nodiscard]] std::shared_ptr<sse::Stream<SessionType>> begin_sse();
    [[nodiscard]] std::shared_ptr<sse::Stream<SessionType>> begin_sse(sse::Options const &options);

    /// The stream `begin_stream()` returned, while its producer holds it; `nullptr` otherwise (Huly QB-86).
    [[nodiscard]] std::shared_ptr<ResponseStream<SessionType>>
    stream() const noexcept {
        return _stream.lock();
    }

    /// The producer's body bytes a streamed response took, framing excluded and, under a content coding, the coded
    /// form's size excluded too (Huly QB-86, QB-1208): set when its stream ends, is aborted or is cancelled, so an
    /// observer of a streamed response reads it where `response().body()` is empty. 0 for a response that did not
    /// stream, and for the response to a HEAD request.
    [[nodiscard]] std::size_t
    streamed_bytes() const noexcept {
        return _streamed_bytes;
    }

private:
    /// The PRE_RESPONSE_SEND hooks already ran for this response, at `begin_stream()` (Huly QB-86): the router's
    /// completion callback must not run them again.
    [[nodiscard]] bool
    pre_response_send_ran() const noexcept {
        return _pre_send_ran;
    }

    /// The framing the head as it stands gives a stream (Huly QB-86): one valid `Content-Length` and no
    /// `Transfer-Encoding` is identity (`declared` set); a `Transfer-Encoding` whose only coding is `chunked`, or no
    /// framing header at all to a request that is not HTTP/1.0, is chunked; anything else is buffered, and the
    /// ordinary serializer judges it at completion.
    [[nodiscard]] stream_framing
    stream_framing_of_head_internal(std::size_t &declared) const noexcept {
        const auto &fields = _response.headers();
        const auto  length = fields.find("Content-Length");
        const auto  coding = fields.find("Transfer-Encoding");
        if (length != fields.end() && coding != fields.end())
            return stream_framing::buffered; // two framings: the serializer refuses the pair
        if (length != fields.end()) {
            if (length->second.size() != 1)
                return stream_framing::buffered;
            const auto &value     = length->second.front();
            std::size_t n         = 0;
            const auto [last, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
            if (ec != std::errc{} || last != value.data() + value.size())
                return stream_framing::buffered; // a malformed length: the serializer refuses it loudly
            declared = n;
            return stream_framing::content_length;
        }
        if (_request.major_version == 1 && _request.minor_version == 0)
            return stream_framing::buffered; // HTTP/1.0 reads no chunked body
        if (coding == fields.end())
            return stream_framing::chunked;
        std::size_t codings = 0;
        bool        chunked = false;
        for (const auto &value : coding->second) {
            std::string_view rest(value);
            while (true) {
                const auto comma = rest.find(',');
                const auto token = utility::trim_http_whitespace(rest.substr(0, comma));
                if (!token.empty()) {
                    ++codings;
                    chunked = utility::iequals(token, "chunked");
                }
                if (comma == std::string_view::npos)
                    break;
                rest.remove_prefix(comma + 1);
            }
        }
        return codings == 1 && chunked ? stream_framing::chunked : stream_framing::buffered;
    }

    /// The coding a hook set, applied once the hooks ran and the head is known to stream (Huly QB-1208): the head loses
    /// its `Content-Length` and the framing is read again -- chunked, END_STREAM or FIN -- unless the head without a
    /// length would not stream (HTTP/1.0 reads no chunked body): then the length stays and the coding is dropped, the
    /// body leaving as it is. A later hook that made the answer a range, or coded it itself, drops the coding too: that
    /// head is not this coding's. Coded, the head says `Content-Encoding`, lists `Accept-Encoding` in `Vary` (once), a
    /// strong `ETag` turns weak (the coded representation is not byte-equal) and `Accept-Ranges` goes: a client that
    /// resumed a coded 200 under a `Range` without `If-Range` would splice identity octets into a coded body.
    void
    apply_stream_coding_internal(stream_framing &framing, std::size_t &declared) {
        if (_response.status() == qb::http::status::PARTIAL_CONTENT || _response.has_header("Content-Range")
            || _response.has_header("Content-Encoding")) {
            _pending_filter.reset();
            return;
        }
        std::string length;
        const bool  had_length = _response.has_header("Content-Length");
        if (had_length) {
            length = _response.header("Content-Length");
            _response.remove_header("Content-Length");
        }
        std::size_t without  = 0;
        const auto  reframed = stream_framing_of_head_internal(without);
        if (reframed != stream_framing::chunked) {
            if (had_length)
                _response.set_header("Content-Length", length);
            _pending_filter.reset();
            return;
        }
        framing  = reframed;
        declared = 0;
        _response.set_header("Content-Encoding", std::string(_pending_filter->name()));
        if (!header_lists_internal("Vary", "Accept-Encoding"))
            _response.add_header("Vary", "Accept-Encoding");
        _response.remove_header("Accept-Ranges");
        if (_response.has_header("ETag")) {
            const std::string &tag = _response.header("ETag");
            if (tag.size() < 2 || tag[0] != 'W' || tag[1] != '/')
                _response.set_header("ETag", "W/" + tag);
        }
    }

    /// Whether a value of the response header `name` lists `token` (comma-separated, case-insensitive) or `*`.
    [[nodiscard]] bool
    header_lists_internal(const char *name, std::string_view token) const {
        const auto it = _response.headers().find(name);
        if (it == _response.headers().end())
            return false;
        for (const std::string &line : it->second)
            if (utility::list_names(line, token))
                return true;
        return false;
    }

    /// A begun stream ended (Huly QB-86) -- its `end()`, or a buffered `abort()`: the completion it held returns to
    /// the context, which completes now. `written` is what the stream took: for a streamed head, the bytes streamed.
    void
    stream_finished_internal(std::size_t written) {
        _stream_completes = false;
        if (_streamed)
            _streamed_bytes = written;
        complete(AsyncTaskResult::COMPLETE);
    }

    /// The context is cancelled while its stream is open (Huly QB-86): the producer is told -- every wait ends, every
    /// later write is refused -- and a streamed head on the wire closes the connection, the bytes that left recorded
    /// first for the observers. Run at the first cancellation, by `cancel()` and `complete(AsyncTaskResult::CANCELLED)`
    /// alike: the second finalised the context alone, and its stream ran on to its end on a connection that served
    /// on (Huly QB-101).
    void
    tell_stream_cancelled_internal() noexcept {
        if (auto stream = _stream.lock()) {
            if (_streamed)
                _streamed_bytes = stream->written();
            stream->context_cancelled();
        }
    }

public:
    /**
     * @brief Retrieves the reason for cancellation, if the context was cancelled.
     * @return An `std::optional<std::string>` containing the cancellation reason if `cancel()` was called: the text it was
     *         given, "Cancelled by application" when it was given none, and an empty one where memory for a copy is refused.
     *         A request the library cancels tells what ended it, in the same words for the three versions of HTTP: "Session
     *         disconnected", "Session extracted", "Streamed response aborted"...
     *         Returns `std::nullopt` if the context has not been cancelled, or was by `complete(AsyncTaskResult::CANCELLED)`.
     */
    [[nodiscard]] std::optional<std::string>
    cancellation_reason() const noexcept {
        try {
            if (_lc.has_cause)
                return std::optional<std::string>(std::in_place, detail::text_of(_lc.cause));
            return _cancellation_reason_internal;
        } catch (...) {
            return std::optional<std::string>(std::in_place);
        }
    }

    /**
     * @brief Gets the current processing phase of the context.
     * @return The current `ProcessingPhase` (e.g., `NORMAL_CHAIN`, `ERROR_CHAIN`).
     */
    [[nodiscard]] ProcessingPhase
    get_processing_phase() const noexcept {
        return _lc.phase;
    }

    /**
     * @brief Returns the `AsyncTaskResult` reported by the most recently
     *        completed task in the chain.
     *
     * Exposed for instrumentation / testing &mdash; the normal request
     * lifecycle does not need to inspect this value.
     */
    [[nodiscard]] AsyncTaskResult
    last_task_result() const noexcept {
        return _lc.last_result;
    }

    /**
     * @brief Returns how many times `complete()` has been invoked on this context.
     *
     * Intended for advanced adapters (e.g., coroutine wrappers) that need to know
     * whether user code already signaled a completion outcome.
     */
    [[nodiscard]] std::uint64_t
    completion_count() const noexcept {
        return _lc.completion_count;
    }
};
} // namespace qb::http
