/**
 * @file qbm/http/routing.h
 * @brief Main convenience header for the QB HTTP Routing system.
 *
 * This file serves as a single include point for all essential public components
 * of the qb-http routing module. By including this file, users gain access to
 * core routing elements such as `Router`, `RouteGroup`, `Controller`, `Context`,
 * `IMiddleware`, `IAsyncTask`, and various routing-specific types. This enables
 * the definition of complex routing logic, including path matching (static, parameterized,
 * wildcard), middleware chaining for cross-cutting concerns (e.g., logging, auth),
 * class-based controllers for route organization, and sophisticated request lifecycle
 * management via the `Context` object.
 *
 * The router includes its matching and dispatch code transitively.
 * Applications can define routes through Router and RouteGroup.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

// This file is the primary entry point for users of the QB HTTP Routing system.
// It includes all necessary public headers for defining and managing HTTP routes,
// middleware, controllers, and request processing contexts.

// Core types and interfaces for the routing system
#include "./routing/types.h" // Basic types, enums (HookPoint, AsyncTaskResult), function signatures (RouteHandlerFn).

#include "./routing/async_task.h"      // IAsyncTask interface for tasks in the processing chain.
#include "./routing/context.h"         // Context object for request/response lifecycle management.
#include "./routing/middleware.h"      // IMiddleware interface and MiddlewareTask adapter.
#include "./routing/observer.h"        // IRequestObserver: router-level request observers (metrics, access log).
#include "./routing/path_parameters.h" // PathParameters class for extracted route parameters.

// Building blocks for route definitions
#include "./routing/controller.h"   // Controller base class for grouping related routes.
#include "./routing/custom_route.h" // ICustomRoute interface for advanced route handlers.
#include "./routing/handler_node.h" // IHandlerNode base class for routes, groups, controllers.
#include "./routing/route.h"        // Route class for defining specific endpoints.
#include "./routing/route_group.h"  // RouteGroup for organizing routes under common prefixes/middleware.

// Main router class
#include "./routing/router.h" // The main Router class for defining the routing tree.

// routing/router.h includes routing/router_core.h for dispatch.
// The core includes routing/radix_tree.h for path matching.
// Use Router to register routes and start a request.

/**
 * @namespace qb::http
 * @brief Main namespace for QB HTTP functionalities.
 * The routing classes share this namespace with Request and Response.
 * Use qb::http::Router and qb::http::Context to name them.
 */
namespace qb::http {
// This convenience header primarily includes other headers.
// No specific declarations or definitions are typically placed directly in routing.h itself.

/**
 * @see Router for route registration and dispatch.
 * @see RouteGroup for routes under a common prefix.
 * @see Context for the request, response and task chain.
 * @see IMiddleware for middleware shared by several routes.
 */
} // namespace qb::http
