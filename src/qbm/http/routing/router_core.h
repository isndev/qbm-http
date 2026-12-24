/**
 * @file qbm/http/routing/router_core.h
 * @brief Defines the core engine for HTTP route registration, compilation, and execution.
 *
 * This file contains the `RouterCore` class template, which is the internal powerhouse
 * of the qb-http routing system. It manages a `RadixTree` for efficient route matching,
 * compiles route definitions (including middleware from `IHandlerNode`s) into executable
 * `IAsyncTask` chains, and dispatches incoming requests to the appropriate chains.
 * It is not intended for direct use by end-users but is leveraged by the main `Router` class.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>  // For std::copy, std::reverse (though reverse not used here currently)
#include <functional> // For std::function (used for _on_request_finalized_callback)
#include <memory>     // For std::shared_ptr, std::weak_ptr, std::enable_shared_from_this, std::make_shared
#include <optional>   // For std::optional (used in MatchedRouteInfo)
#include <string>     // For std::string
#include <tuple>      // For std::make_tuple (take_contents)
#include <utility>    // For std::move
#include <vector>     // For std::vector (used for _top_level_nodes and task chains)

#include "../detail/callable.h" // For callable_list (lifecycle hooks)
#include "../logger.h"          // For LOG_HTTP_DEBUG, LOG_HTTP_ERROR, LOG_HTTP_TRACE
#include "../request.h"         // For qb::http::Request
#include "../response.h"        // For qb::http::Response
#include "../types.h"           // For qb::http::method, http_status constants, HookPoint
#include "../utility.h"         // For qb::http::utility::decode_path_component
#include "./async_task.h"       // For IAsyncTask
#include "./context.h"          // For Context
#include "./handler_node.h"     // For IHandlerNode
#include "./middleware.h"       // For MiddlewareTask (potentially if global middleware were adapted differently)
#include "./observer.h"         // For IRequestObserver (Router::add_observer)
#include "./radix_tree.h"       // For RadixTree
#include "./route.h"            // For RouteLambdaTask (used in default 404 handler)
#include "./route_group.h"      // For dynamic_pointer_cast to RouteGroup
namespace qb::http {
/**
 * @brief Core engine for the HTTP routing system.
 *
 * `RouterCore` is responsible for:
 * - Storing and managing the hierarchy of route definitions (`IHandlerNode` objects).
 * - Compiling these definitions into a `RadixTree` for efficient path matching.
 * - During compilation, it resolves middleware chains for each route.
 * - Handling incoming requests by matching them against the `RadixTree`.
 * - Creating a `Context` for each request.
 * - Dispatching matched requests, 405, 404, or error scenarios to the appropriate compiled task chain.
 * - Managing default and custom handlers for "404 Not Found" and general errors.
 *
 * This class is not intended for direct instantiation by users; it serves as the internal logic
 * for the public-facing `Router` class.
 *
 * @tparam SessionType The session type used by the `Context` and `IAsyncTask` system.
 */
template <typename SessionType>
class RouterCore : public std::enable_shared_from_this<RouterCore<SessionType>> {
    friend class Context<SessionType>;
    friend class Router<SessionType>; // its clear() ends what take_contents() returns

private:
    RadixTree<SessionType>                                  _radix_tree; ///< The radix tree used for efficient route matching.
    std::vector<std::shared_ptr<IHandlerNode<SessionType>>> _top_level_nodes;
    ///< Stores top-level groups, controllers, or direct routes added to the router.

    std::shared_ptr<const RouteHandlerFn<SessionType>> _not_found_handler; ///< The user's handler for 404 Not Found; null for the default one.
    std::vector<std::shared_ptr<IAsyncTask<SessionType>>> _compiled_not_found_tasks;
    ///< Compiled task chain for 404 responses.
    std::vector<std::shared_ptr<IAsyncTask<SessionType>>> _compiled_method_not_allowed_tasks;
    ///< Compiled task chain for 405 Method Not Allowed responses.

    // Cache of global middleware tasks (from the root group) to prepend to special handlers like 404/405.
    std::vector<std::shared_ptr<IAsyncTask<SessionType>>> _global_prefix_tasks_for_special_handlers;

    // Stores the user-defined task chain for handling errors signaled by AsyncTaskResult::ERROR.
    std::vector<std::shared_ptr<IAsyncTask<SessionType>>> _user_defined_error_chain;
    bool _user_error_chain_explicitly_set = false; ///< True if `set_error_task_chain` was explicitly called.
    bool _is_compiled                     = false; ///< False after a change, or a compilation that threw: the next route() compiles.

    /** @brief Callback invoked by the `Context` when request processing is fully finalized (after response is sent or context cancelled). */
    std::function<void(Context<SessionType> &)> _on_request_finalized_callback;
    /// The hooks of every context this router creates, null while none is registered; held by a request that copies them.
    std::shared_ptr<detail::callable_list<typename Context<SessionType>::LifecycleHook>> _router_lifecycle_hooks;
    /// The router's observers, replaced whole (copy on write) by `add_observer`: every context keeps the list it
    /// was created with. Null while none is registered.
    std::shared_ptr<const detail::observer_list<SessionType>> _observers;

    [[nodiscard]] std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>>
    get_retained_error_tasks(std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>> previous_chain) const {
        if (!_user_error_chain_explicitly_set)
            return nullptr;
        // This Context may still refer to names from a preceding compilation.
        // Retain its chain, not the router's current generation, in the one
        // shared error-list allocation already paid on this cold path.
        return detail::make_owned_task_chain<SessionType>(std::move(previous_chain), _user_defined_error_chain);
    }

    /**
     * @brief Builds the value for the RFC `Allow` response header from a set of methods.
     * @param methods The HTTP methods permitted on a matched path (used for 405 responses).
     * @return A comma-separated list of method names (e.g. "GET, POST"), or an empty
     *         string when @p methods is empty.
     */
    [[nodiscard]] static std::string
    allowed_header_value(const std::vector<qb::http::method> &methods) {
        std::string allow;
        for (const auto method : methods) {
            if (!allow.empty()) {
                allow += ", ";
            }
            allow += std::to_string(method);
        }
        return allow;
    }

    /**
     * @brief Decodes URI-encoded path parameter values in place.
     * Each parameter value is replaced by its percent-decoded form (e.g. "%20" -> " ").
     * Path components keep '+' literal; only query/form decoding maps '+' to a space.
     * @param params The path parameters to decode (modified in place).
     */
    static void
    decode_path_parameters(PathParameters &params) {
        for (auto &param_pair : params) {
            param_pair.second = utility::decode_path_component(param_pair.second);
        }
    }

    /**
     * @brief (Private) Builds the task chain for the "404 Not Found" handler, and changes nothing of the router.
     * It prepends any specified `global_prefix_tasks` (typically global middleware)
     * to the actual 404 handler task (which is either user-defined or a default one).
     * @param global_prefix_tasks A vector of tasks (usually global middleware) to execute before the 404 handler.
     * @param handler The user's handler, held while it is copied -- the copy is the program's code --; null for the default one.
     */
    [[nodiscard]] static std::vector<std::shared_ptr<IAsyncTask<SessionType>>>
    not_found_chain(const std::vector<std::shared_ptr<IAsyncTask<SessionType>>> &global_prefix_tasks,
                    std::shared_ptr<const RouteHandlerFn<SessionType>>           handler) {
        // A very basic 404 handler, if none was provided by the user.
        static const RouteHandlerFn<SessionType> default_handler = [](std::shared_ptr<Context<SessionType>> ctx) {
            ctx->response().status() = qb::http::status::NOT_FOUND;
            ctx->response().set_content_type("text/plain; charset=utf-8");
            ctx->response().body() = "404 Not Found (Default)";
            ctx->complete(AsyncTaskResult::COMPLETE); // Signal completion of this handler
        };
        std::vector<std::shared_ptr<IAsyncTask<SessionType>>> compiled;
        compiled.reserve(global_prefix_tasks.size() + 1);
        compiled.insert(compiled.end(), global_prefix_tasks.begin(), global_prefix_tasks.end());
        compiled.push_back(std::make_shared<RouteLambdaTask<SessionType>>(
            typename RouteLambdaTask<SessionType>::from_a_table{}, handler ? *handler : default_handler, "DefaultOrCustomNotFoundHandler"));
        return compiled;
    }

    /** @brief (Private) Compiles the 404 chain behind @p global_prefix_tasks, from the handler the router has. */
    void
    compile_default_not_found_handler(const std::vector<std::shared_ptr<IAsyncTask<SessionType>>> &global_prefix_tasks) {
        auto compiled = not_found_chain(global_prefix_tasks, _not_found_handler);
        _compiled_not_found_tasks.swap(compiled); // the chain replaced ends here, last
    }

    /**
     * @brief (Private) Compiles the task chain for the "405 Method Not Allowed" handler.
     * It prepends any specified @p global_prefix_tasks (typically global middleware) to a
     * built-in handler that emits a plain-text 405 response.
     * @param global_prefix_tasks A vector of tasks (usually global middleware) to execute before the 405 handler.
     */
    void
    compile_default_method_not_allowed_handler(const std::vector<std::shared_ptr<IAsyncTask<SessionType>>> &global_prefix_tasks) {
        _compiled_method_not_allowed_tasks.clear();
        _compiled_method_not_allowed_tasks.reserve(global_prefix_tasks.size() + 1);
        _compiled_method_not_allowed_tasks.insert(_compiled_method_not_allowed_tasks.end(), global_prefix_tasks.begin(),
                                                  global_prefix_tasks.end());
        _compiled_method_not_allowed_tasks.push_back(std::make_shared<RouteLambdaTask<SessionType>>(
            [](std::shared_ptr<Context<SessionType>> ctx) {
                ctx->response().status() = qb::http::status::METHOD_NOT_ALLOWED;
                ctx->response().set_content_type("text/plain; charset=utf-8");
                ctx->response().body() = "405 Method Not Allowed";
                ctx->complete(AsyncTaskResult::COMPLETE);
            },
            "DefaultMethodNotAllowedHandler"));
    }

public:
    /**
     * @brief Constructs the `RouterCore`.
     * @param on_request_finalized_cb A callback function that the `Context` will invoke when its processing
     *                                is fully finalized (e.g., after the response is sent or it's cancelled).
     *                                This is typically used by the server to manage session lifecycle or send data.
     */
    explicit RouterCore(std::function<void(Context<SessionType> &)> on_request_finalized_cb)
        : _on_request_finalized_callback(std::move(on_request_finalized_cb)) {
        compile_default_not_found_handler({}); // Initial compilation with no global tasks yet.
        compile_default_method_not_allowed_handler({});
    }

    /**
     * @brief Registers a top-level handler node (e.g., `RouteGroup`, `Controller`, or a direct `Route`)
     *        with this router core. These nodes form the root of the routing hierarchy.
     * @param node A `std::shared_ptr` to an `IHandlerNode`.
     */
    void
    add_handler_node(std::shared_ptr<IHandlerNode<SessionType>> node) {
        if (node) {
            // Avoid adding null nodes
            _top_level_nodes.push_back(std::move(node));
        }
    }

    /**
     * @brief Compiles all registered routes, groups, and controllers into the internal `RadixTree`.
     * This method must be called after all route definitions are complete and before the router
     * starts processing requests. It recursively traverses the handler node hierarchy, builds full
     * paths, combines middleware, and registers the final task chains for each endpoint.
     * It also determines global middleware (from the root group, if any) to apply to special handlers
     * like the 404 and 405 handlers.
     */
    void
    compile_all_routes() {
        // The chains compiled before end last, with their copies of the handlers: once this router is compiled again.
        const auto                                            compiled_before = _radix_tree.take();
        std::vector<std::shared_ptr<IAsyncTask<SessionType>>> root_level_inherited_tasks; // Initially empty

        std::shared_ptr<RouteGroup<SessionType>> root_group_ptr = nullptr;

        // Find the root group (typically path_segment "") to extract its middleware as global for special handlers.
        for (const auto &node : _top_level_nodes) {
            if (node && node->get_path_segment().empty()) {
                // Check for null node
                if (auto rg_candidate = std::dynamic_pointer_cast<RouteGroup<SessionType>>(node)) {
                    root_group_ptr = rg_candidate;
                    break; // Found the main root group
                }
            }
        }

        std::vector<std::shared_ptr<IAsyncTask<SessionType>>> global_prefix_tasks;
        if (root_group_ptr) {
            // Combine tasks from the root group itself (doesn't inherit any from above)
            global_prefix_tasks = root_group_ptr->combine_tasks({});
        }
        _global_prefix_tasks_for_special_handlers.swap(global_prefix_tasks);

        // Compile all top-level nodes, they inherit nothing from above the router itself.
        for (std::size_t at = 0; at < _top_level_nodes.size(); ++at) {
            const auto node = _top_level_nodes[at]; // by its place, and held, as a group does
            if (node) {
                // Check for null node
                node->compile_tasks_and_register(*this, "", root_level_inherited_tasks);
            }
        }

        // Re-compile the default special handlers with any global prefix tasks found.
        compile_default_not_found_handler(_global_prefix_tasks_for_special_handlers);
        compile_default_method_not_allowed_handler(_global_prefix_tasks_for_special_handlers);
    }

    /**
     * @brief Registers a fully compiled route (path, method, and complete task chain) into the `RadixTree`.
     * This method is typically called by `IHandlerNode::compile_tasks_and_register` implementations.
     * @param full_path The complete, normalized URI path for the route.
     * @param method The HTTP method for the route.
     * @param task_chain_list The final, ordered vector of `IAsyncTask`s (middleware + handler) for this route.
     */
    void
    register_compiled_route(const std::string &full_path, qb::http::method method_val,
                            std::vector<std::shared_ptr<IAsyncTask<SessionType>>> task_chain_list) {
        _radix_tree.add_route(full_path, method_val, std::move(task_chain_list));
    }

    /**
     * @brief Sets a custom handler function for "404 Not Found" responses.
     * If set, this handler will be used instead of the default 404 response logic.
     * Global middleware (from the root group) will still be prepended to this custom handler. A call that throws -- the
     * copy of the handler, an allocation -- changes nothing: the handler before it answers, after the next compilation too.
     * @param handler_fn A `RouteHandlerFn` that will process the 404 case.
     */
    void
    set_not_found_handler(RouteHandlerFn<SessionType> handler_fn) {
        auto next = handler_fn ? std::make_shared<const RouteHandlerFn<SessionType>>(std::move(handler_fn)) : nullptr;
        // Built whole with the current global prefix tasks before either is replaced; what is replaced ends last: one its end
        // sets is the one kept.
        auto compiled = not_found_chain(_global_prefix_tasks_for_special_handlers, next);
        _not_found_handler.swap(next);
        _compiled_not_found_tasks.swap(compiled);
    }

    /**
     * @brief Sets a user-defined task chain to be executed when an error occurs during normal request processing
     *        (i.e., when a task calls `ctx->complete(AsyncTaskResult::ERROR)`).
     * @param error_chain A vector of `IAsyncTask` shared pointers forming the error handling chain.
     *                    This chain will be executed in its entirety.
     * @note Global middleware is **not** automatically prepended to this user-defined error chain.
     *       If global behaviors (like error logging) are desired, they must be explicitly included in `error_chain`.
     */
    void
    set_error_task_chain(std::vector<std::shared_ptr<IAsyncTask<SessionType>>> error_chain) {
        _user_defined_error_chain.swap(error_chain); // the chain replaced ends with the parameter, last
        _user_error_chain_explicitly_set = true;
    }

    /**
     * @brief Registers a lifecycle hook to be attached to every `Context` created by this router.
     * Hooks are invoked at defined `HookPoint`s during request processing.
     * @param hook_fn The lifecycle hook callable. Null callables are ignored.
     */
    void
    add_lifecycle_hook(typename Context<SessionType>::LifecycleHook hook_fn) {
        if (hook_fn) {
            if (!_router_lifecycle_hooks)
                _router_lifecycle_hooks = std::make_shared<detail::callable_list<typename Context<SessionType>::LifecycleHook>>();
            const auto hooks = _router_lifecycle_hooks; // held: the move of the hook is the program's code, which may clear the router
            hooks->push_back(std::move(hook_fn));
        }
    }

    /**
     * @brief Registers an observer of every request this router creates a context for (Huly QB-90).
     * @details The list is replaced, not changed in place: a context keeps the observers registered when it was
     *          created. A null observer is ignored.
     * @param observer The observer.
     */
    void
    add_observer(std::shared_ptr<IRequestObserver<SessionType>> observer) {
        if (!observer)
            return;
        auto next = _observers ? std::make_shared<detail::observer_list<SessionType>>(*_observers)
                               : std::make_shared<detail::observer_list<SessionType>>();
        next->push_back(std::move(observer));
        _observers = std::move(next);
    }

    /**
     * @brief Retrieves the compiled, user-defined error handling task chain.
     * @return A `std::shared_ptr` to the immutable (const) user-defined error chain vector,
     *         or `nullptr` if no error chain was explicitly set (see `is_error_chain_set()`).
     * @note The returned vector contains only the tasks explicitly set via `set_error_task_chain`.
     *       Global middleware is not automatically prepended here.
     */
    [[nodiscard]] std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>>
    get_compiled_error_tasks() const {
        if (!_user_error_chain_explicitly_set) {
            return nullptr;
        }
        // Error path is rare; wrap the user chain in a shared, immutable list for the Context to adopt.
        return std::make_shared<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>>(_user_defined_error_chain);
    }

    /**
     * @brief Checks if a user-defined error handling chain has been explicitly set.
     * @return `true` if `set_error_task_chain` was called (even with an empty list), `false` otherwise.
     */
    [[nodiscard]] bool
    is_error_chain_set() const noexcept {
        return _user_error_chain_explicitly_set;
    }

    /**
     * @brief Routes an incoming HTTP request to the appropriate handler chain.
     *
     * This is the main entry point for request processing by the `RouterCore`.
     * It performs the following steps:
     * 1. Creates a new `Context` for the request.
     * 2. Executes `PRE_ROUTING` lifecycle hooks on the context.
     * 3. Attempts to match the request's path and method against the `RadixTree`.
     * 4. If a match is found:
     *    a. Decodes extracted path parameters and sets them in the context.
     *    b. Sets the context's processing phase to `NORMAL_CHAIN`.
     *    c. Retrieves the compiled task chain for the matched route.
     * 5. If the path exists but not for the request method:
     *    a. Sets the context's processing phase to `METHOD_NOT_ALLOWED_CHAIN`.
     *    b. Sets the RFC `Allow` response header.
     *    c. Uses the compiled "405 Method Not Allowed" task chain.
     * 6. If no match is found:
     *    a. Sets the context's processing phase to `NOT_FOUND_CHAIN`.
     *    b. Uses the compiled "404 Not Found" task chain.
     * 7. If the selected task chain is empty (which should be a critical error if defaults are working),
     *    it sets a 500 error and completes the context.
     * 8. Executes `PRE_HANDLER_EXECUTION` lifecycle hooks.
     * 9. Starts the execution of the selected task chain on the context.
     *
     * @param session_ptr A `std::shared_ptr` to the client session handling this request.
     * @param request_obj The incoming `qb::http::Request` object (moved into the context).
     * @return A `std::shared_ptr<Context<SessionType>>` for the processed request.
     *         The caller typically doesn't need to do much with this immediately, as the context
     *         manages its own lifecycle and will invoke `_on_request_finalized_callback` when done.
     */
    [[nodiscard]] std::shared_ptr<Context<SessionType>>
    route_request(std::shared_ptr<SessionType> session_ptr, qb::http::Request request_obj) {
        // Create response prototype and copy stream_id from request
        Response response_prototype{};
        response_prototype.stream_id = request_obj.stream_id;

        auto ctx = std::make_shared<Context<SessionType>>(std::move(request_obj), std::move(response_prototype), std::move(session_ptr),
                                                          _on_request_finalized_callback,
                                                          this->weak_from_this() // Pass weak_ptr of RouterCore to Context
        );
        struct unserved { // an exception ends the context, whose end answered 200, the default, before the request failed (QB-1284)
            Context<SessionType> *ctx;
            ~unserved() {
                if (ctx) [[unlikely]]
                    ctx->suppress_response();
            }
        } failed{ctx.get()};
        struct owned { // `ctx` owns the context to the end of this call: what runs in it takes no owner of its own (Context::hold_internal())
            typename Context<SessionType>::Lifecycle &lc;
            explicit owned(typename Context<SessionType>::Lifecycle &lifecycle) noexcept
                : lc(lifecycle) {
                lc.held_by_route = true;
            }
            ~owned() {
                lc.held_by_route = false;
            }
        } const held{ctx->_lc};
        if (const auto hooks = _router_lifecycle_hooks) { // held: the copy of one is the program's code, which may clear the router
            ctx->copy_hooks_internal(*hooks);
        }
        if (_observers) [[unlikely]] {
            ctx->observe_internal(_observers);
        }

        ctx->execute_hook_internal(qb::http::HookPoint::PRE_ROUTING); // `ctx` holds it

        // Pass the path as a string_view to avoid an up-front copy. The request
        // (owner of the URI string) lives inside the context for the whole routing
        // call, so the view is stable. Lazy-decoding path parameters happens below.
        const std::string_view request_path_sv = ctx->request().uri().path();

        // Security: Limit path length to prevent DoS attacks
        // RFC 7230 recommends a practical limit of 8000 bytes for request-line, but we use a more conservative limit
        // for the path component alone. 4096 characters is a reasonable limit that prevents excessive allocations
        // while still allowing legitimate long paths (e.g., deep API hierarchies or encoded paths).
        constexpr size_t MAX_PATH_LENGTH = 4096;
        if (request_path_sv.length() > MAX_PATH_LENGTH) {
            LOG_HTTP_WARN("Path length exceeds maximum (" << request_path_sv.length() << " > " << MAX_PATH_LENGTH
                                                          << "): " << request_path_sv.substr(0, 100) << "...");
            ctx->response().status() = qb::http::status::BAD_REQUEST;
            ctx->response().body()   = "Path too long";
            ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
            ctx->complete(AsyncTaskResult::COMPLETE);
            failed.ctx = nullptr;
            return ctx;
        }

        qb::http::method request_method = ctx->request().method();

        LOG_HTTP_TRACE("Routing request: " << std::to_string(request_method) << " " << request_path_sv);

        auto matched_info_opt = _radix_tree.match(request_path_sv, request_method);

        // The task chain is held by shared pointer (immutable, compiled once, shared across requests).
        // The matched-route case shares the radix tree's list directly — no per-request copy (hot path).
        // The rare 404/405/error cases wrap their compiled vector in a shared list at point of use.
        std::shared_ptr<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>> tasks_to_execute;

        if (matched_info_opt && matched_info_opt->route_tasks) {
            PathParameters decoded_params = std::move(matched_info_opt->path_parameters);
            // Decode URI-encoded path parameters in place.
            // `RadixTree::match()` stores the segments in `PathParameters` with only `%5B`, `%5D` and
            // `%7C` decoded (Huly QB-1187); we decode them here once so middleware / handlers see
            // %20 -> space, etc.
            // Path components keep '+' literal; only query/form decoding maps '+' to space.
            // NOTE: Decoding only happens when a parameterised route matches – static
            // routes never allocate decoded strings (but for RadixTree::match()'s copy of a
            // path holding `%5B`, `%5D` or `%7C`, Huly QB-1187).
            if (!decoded_params.empty()) {
                decode_path_parameters(decoded_params);
            }
            ctx->set_path_parameters(std::move(decoded_params));
            ctx->set_route_pattern(matched_info_opt->route_pattern);

            tasks_to_execute = matched_info_opt->route_tasks; // share the compiled list (zero-copy)

            LOG_HTTP_DEBUG("Route matched: " << std::to_string(request_method) << " " << request_path_sv);
            LOG_HTTP_TRACE("Route matched with " << decoded_params.size() << " path parameters");

            ctx->set_processing_phase(Context<SessionType>::ProcessingPhase::NORMAL_CHAIN);
        } else if (auto allowed_info = _radix_tree.allowed_methods(request_path_sv); allowed_info && !allowed_info->methods.empty()) {
            PathParameters decoded_params = std::move(allowed_info->path_parameters);
            if (!decoded_params.empty()) {
                decode_path_parameters(decoded_params);
            }
            ctx->set_path_parameters(std::move(decoded_params));
            ctx->set_route_pattern(allowed_info->route_pattern);

            const auto allow         = allowed_header_value(allowed_info->methods);
            ctx->response().status() = qb::http::status::METHOD_NOT_ALLOWED;
            ctx->response().set_header("Allow", allow);
            tasks_to_execute = detail::make_owned_task_chain<SessionType>(
                std::shared_ptr<const detail::RouteNameArena>(_radix_tree._name_arena), _compiled_method_not_allowed_tasks);

            LOG_HTTP_DEBUG("Route path matched but method is not allowed for: " << std::to_string(request_method) << " " << request_path_sv
                                                                                << " (405; Allow: " << allow << ")");

            ctx->set_processing_phase(Context<SessionType>::ProcessingPhase::METHOD_NOT_ALLOWED_CHAIN);
        } else {
            // No route matched, use the compiled 404 tasks
            tasks_to_execute = std::make_shared<const std::vector<std::shared_ptr<IAsyncTask<SessionType>>>>(_compiled_not_found_tasks);

            LOG_HTTP_DEBUG("No route matched for: " << std::to_string(request_method) << " " << request_path_sv << " (404)");

            ctx->set_processing_phase(Context<SessionType>::ProcessingPhase::NOT_FOUND_CHAIN);
        }

        if (!tasks_to_execute || tasks_to_execute->empty()) {
            ctx->adopt_task_chain_for_hooks(std::move(tasks_to_execute));
            // This is a critical state: no tasks for a matched route or even for 404.
            // Should ideally not happen if compile_default_not_found_handler ensures a task.
            LOG_HTTP_ERROR("Router critical error: No task chain available for " << std::to_string(request_method) << " " << request_path_sv);
            ctx->response().status() = qb::http::status::INTERNAL_SERVER_ERROR;
            ctx->response().body()   = "Router critical error: No task chain available.";
            ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
            ctx->complete(AsyncTaskResult::FATAL_SPECIAL_HANDLER_ERROR); // Use FATAL to bypass normal error chain.
            failed.ctx = nullptr;
            return ctx;
        }

        // Context<SessionType>::log_task_chain_snapshot(*tasks_to_execute, "Initial routing decision", 0); // Removed debug log

        if (!ctx->_lc.has_hooks) {
            ctx->set_task_chain_and_start(std::move(tasks_to_execute));
        } else {
            ctx->adopt_task_chain_for_hooks(std::move(tasks_to_execute));
            const auto before_hooks = ctx->completion_count();
            ctx->execute_hook_internal(qb::http::HookPoint::PRE_HANDLER_EXECUTION);
            // A hook can complete/cancel, or already start an error chain.
            // Do not restart or replace the operation it selected.
            if (ctx->completion_count() == before_hooks)
                ctx->start_adopted_task_chain();
        }
        failed.ctx = nullptr;
        return ctx;
    }

    /**
     * @brief Clears all registered routes and top-level handler nodes from the router.
     * Resets special handlers (404, error) to their system defaults.
     * The router must be recompiled (via `compile_all_routes()`) after clearing if it is to be used again.
     */
    void
    clear() { // not noexcept: take_contents() allocates
        // It ends here, last.
        const auto held = take_contents();
    }

private:
    /// Leaves the router with its default handlers alone; @return all it held. The end of a handler or a hook is the
    /// program's code, which may set this router up again: the caller ends them once nothing is left to change.
    [[nodiscard]] auto
    take_contents() {
        auto held = std::make_tuple(_radix_tree.take(), std::exchange(_top_level_nodes, {}), std::exchange(_not_found_handler, {}),
                                    std::exchange(_compiled_not_found_tasks, {}), std::exchange(_compiled_method_not_allowed_tasks, {}),
                                    std::exchange(_global_prefix_tasks_for_special_handlers, {}), std::exchange(_user_defined_error_chain, {}),
                                    std::exchange(_router_lifecycle_hooks, {}), std::exchange(_observers, {}));
        _user_error_chain_explicitly_set = false;
        compile_default_not_found_handler({}); // Re-compile 404 with no global tasks for now.
        compile_default_method_not_allowed_handler({});
        return held;
    }
}; // End RouterCore
} // namespace qb::http
