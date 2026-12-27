/**
 * @file qbm/http/routing/types.h
 * @brief Core enumerations and type aliases for the HTTP routing system.
 *
 * @note Windows headers (`windows.h`) often define a preprocessor macro `ERROR`.
 *       `AsyncTaskResult` therefore uses `#undef ERROR` immediately before the
 *       enumerator `ERROR` so the enum compiles. If you include both this header
 *       and `windows.h`, expect the Win32 `ERROR` macro to be absent after the
 *       enum definition.
 *
 * This file defines fundamental types used throughout the qb-http routing module,
 * including lifecycle hook points (`HookPoint`), asynchronous task outcomes (`AsyncTaskResult`),
 * function signatures for route and middleware handlers (`RouteHandlerFn`, `MiddlewareHandlerFn`),
 * and the `DerivedFrom` concept used to constrain custom route and middleware types.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <concepts> // C++20 concepts for modern template constraints
#include <cstdint>
#include <functional>
#include <memory> // Required for std::shared_ptr
#include <string> // For std::string
#include <string_view>
#include "../types.h" // For qb::http::method, qb::http::status

namespace qb::http {
// Forward declarations
template <typename SessionType>
class Context;

/**
 * @brief Defines specific points in the HTTP request processing lifecycle where custom
 *        logic (hooks) can be attached via `Context::add_lifecycle_hook()`.
 */
enum class HookPoint {
    PRE_ROUTING,           ///< Called before the router attempts to match the request to a route.
    PRE_HANDLER_EXECUTION, ///< Called just before the main route handler (or first task in its chain) is executed.
    POST_HANDLER_EXECUTION,
    ///< Called after the main route handler chain has completed (successfully or with an error, before error chain).
    PRE_RESPONSE_SEND,  ///< Called just before the HTTP response is serialized and sent to the client.
    POST_RESPONSE_SEND, ///< Called after the HTTP response has been (or attempted to be) sent.
    REQUEST_COMPLETE
    ///< Called when all processing for the request is finished and the context is about to be destroyed.
};

namespace detail {
/// Why the library, or a `cancel()` given no reason, cancels a request. One event has one cause, and one text, whatever the
/// version of the protocol: a route serves the three. A context keeps the octet, so that a cancellation asks for no memory
/// (Huly QB-1284). An end a protocol explains -- the reset of an HTTP/2 stream -- is told in that protocol's words instead.
enum class cancel_cause : std::uint8_t {
    application,          ///< `Context::cancel()`
    session_disconnected, ///< the connection ended
    session_extracted,    ///< the transport left for another handler
    request_replaced,     ///< the HTTP/1.1 fallback of an HTTP/2 session took another request
    stream_closed,        ///< the HTTP/3 stream closed under its request
    request_stopped,      ///< the HTTP/3 client gave its request up: STOP_SENDING, or the reset of its half
    response_aborted,     ///< the streamed response was aborted, or dropped before its end
    head_unsent,          ///< the head of a streamed response did not leave
    end_unsent            ///< the end of a streamed response did not leave
};

/// The text `Context::cancellation_reason()` answers for @p cause.
[[nodiscard]] constexpr std::string_view
text_of(cancel_cause const cause) noexcept {
    switch (cause) {
        case cancel_cause::application:
            return "Cancelled by application";
        case cancel_cause::session_disconnected:
            return "Session disconnected";
        case cancel_cause::session_extracted:
            return "Session extracted";
        case cancel_cause::request_replaced:
            return "New HTTP/1.1 request replacing previous context";
        case cancel_cause::stream_closed:
            return "HTTP/3 stream closed";
        case cancel_cause::request_stopped:
            return "HTTP/3 request stopped by the client";
        case cancel_cause::response_aborted:
            return "Streamed response aborted";
        case cancel_cause::head_unsent:
            return "Response head not sent";
        case cancel_cause::end_unsent:
            return "Response end not sent";
    }
    return {};
}
} // namespace detail

/**
 * @brief Represents the outcome of an asynchronous task (e.g., a middleware or route handler)
 *        within the request processing chain, guiding the `Context` on how to proceed.
 */
enum class AsyncTaskResult {
#undef ERROR
    CONTINUE,  ///< The current task completed successfully; proceed to the next task in the chain.
    COMPLETE,  ///< The current task has fully handled the request and generated a response; finalize processing.
    CANCELLED, ///< Request processing was cancelled (e.g., by client disconnect, timeout, or explicit call).
    ERROR,     ///< An error occurred in the current task; attempt to invoke the configured error handling chain.
    FATAL_SPECIAL_HANDLER_ERROR
    ///< A critical error occurred within a special handler (e.g., 404 or error chain itself);
    ///< bypass main error chain and respond with a generic 500 error.
};

/**
 * @brief Callback to signal the completion of an asynchronous task.
 */
// template <typename Session> // This type alias seems unused with the new IAsyncTask model
// using AsyncTaskCompletionCallback = std::function<void(Context<Session>& ctx, AsyncTaskResult result)>;

/**
 * @brief Defines the function signature for a user-defined HTTP route handler.
 *
 * Route handlers are responsible for processing a matched request and generating a response.
 * They receive a shared pointer to the `Context` object, which provides access to the
 * request, response, session, and path parameters. The handler **must** eventually call
 * `ctx->complete(AsyncTaskResult)` to signal its outcome and allow the routing system
 * to proceed or finalize the request.
 *
 * @tparam SessionType The type of the session object associated with the request context.
 * @param ctx A `std::shared_ptr<Context<SessionType>>` for the current request.
 */
template <typename SessionType>
using RouteHandlerFn = std::function<void(std::shared_ptr<Context<SessionType>> ctx)>;

/**
 * @brief Defines the function signature for a user-defined HTTP middleware handler.
 *
 * Middleware handlers intercept requests before they reach the main route handler.
 * They can inspect/modify the request, perform pre-processing, or short-circuit
 * the request by generating a response themselves.
 *
 * The middleware receives a `ContextPtr` and a `next` callback.
 * - To pass control to the next middleware or route handler in the chain, it should call `next()`.
 *   For synchronous downstream chains, response sending is deferred until the middleware lambda returns,
 *   so code after `next()` can post-process `ctx->response()`. For asynchronous downstream work,
 *   use lifecycle hooks (typically `PRE_RESPONSE_SEND`) when a mutation must run at final send time.
 * - To terminate processing and send a response directly, the middleware should set the response
 *   on `ctx->response()` and then call `ctx->complete(AsyncTaskResult::COMPLETE)` instead of `next()`.
 * - If an error occurs, it can call `ctx->complete(AsyncTaskResult::ERROR)`.
 *
 * @tparam SessionType The type of the session object associated with the request context.
 * @param ctx A `std::shared_ptr<Context<SessionType>>` for the current request.
 * @param next A `std::function<void()>` callback. Invoking this function passes control to the
 *             next task in the processing chain. Middleware is responsible for eventually calling
 *             `ctx->complete()` with an appropriate result (often `AsyncTaskResult::CONTINUE` after `next()`).
 */
template <typename SessionType>
using MiddlewareHandlerFn = std::function<void(std::shared_ptr<Context<SessionType>> ctx, std::function<void()> next)>;

// ============================================================================
// C++20/23 Concepts for Modern Template Constraints
// ============================================================================

// NOTE: route/middleware *callable* matching is done by the coroutine concepts in coro_task.h
// (CoroRouteHandler / CoroMiddlewareHandler) — sync handlers convert directly to RouteHandlerFn /
// MiddlewareHandlerFn (std::function) at the call boundary, so no extra concept is needed for them.

/**
 * @brief Concept for types that derive from a specific base class.
 * Used for validating CustomRoute and Middleware types.
 */
template <typename Derived, typename Base>
concept DerivedFrom = std::is_base_of_v<Base, Derived>;

} // namespace qb::http
