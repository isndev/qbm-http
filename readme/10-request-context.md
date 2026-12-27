# The request context

> **Audience:** Adopter · **Status:** stable · **Verified-against:** qbm-http @ qb 3.3.0 (C++20 default, C++23 supported)

`qb::http::Context<Session>` is the per-request object the router hands to every middleware and handler: it carries the request and response, the matched path parameters, a typed scratchpad shared across the chain, and the `complete()` / `cancel()` state machine that drives the request to a sent response.

**Prerequisites:** [Routing overview](./03-routing-overview.md) · [Core HTTP concepts](./01-core-concepts.md) — **See also:** [Middleware](./07-middleware.md) · [Custom middleware](./09-custom-middleware.md) · [Error handling](./13-error-handling.md)

## What this page covers

When the router matches a request, it builds one `Context<Session>` and runs the route's task chain on it: zero or more middleware, then the route handler, all sharing that single object. This page covers what the context carries, how it lives across the chain, how you complete or cancel it, and the lifecycle hooks that let cross-cutting code observe the stages of a request.

Everything here is in the `qb::http` namespace and reachable through the umbrella header:

```cpp
#include <qbm/http/http.h>   // pulls in qb::http::Context, Slot, HookPoint, AsyncTaskResult
```

`Session` is your server's per-connection session type (for the bundled servers, `qb::http::DefaultSession` or `qb::http::ssl::DefaultSecureSession`). You almost never spell `Context<Session>` out in full; handlers and middleware receive a `std::shared_ptr<Context<Session>>` and you write the session type once at the server declaration.

<!-- src: qbm/http/src/qbm/http/routing/context.h:84-127, src/qbm/http/routing/types.h:40-49,98-107, src/qbm/http/routing/slot.h:78-98 -->

## Concepts

### One context, always a shared pointer

`Context` derives from `std::enable_shared_from_this` and is **always owned and passed as `std::shared_ptr<Context<Session>>`**. The router creates exactly one per request and threads the same pointer through the whole chain, so anything a middleware writes onto the context is visible to every task downstream and to the handler. The shared pointer is also what makes asynchronous handlers safe: capture `ctx` in your async callback and the context stays alive until you call `complete()`.

```cpp
// A route handler. The session type is fixed at the server; here it is MySession.
router.get("/users/:id", [](std::shared_ptr<qb::http::Context<MySession>> ctx) {
    ctx->json(qb::json{{"id", ctx->path_param("id")}});   // see "Completing a response"
});
```

<!-- src: qbm/http/src/qbm/http/routing/context.h:84, 722 -->

### The session is held weakly

The context holds the session by `std::weak_ptr`, not a strong reference — this breaks the ownership cycle between the session (which owns the in-flight context) and the context (which needs to reach the session to send). The consequence for your code: `session()` returns `std::shared_ptr<Session>` that **may be `nullptr` if the client has already disconnected**. Null-check before you touch it.

```cpp
if (auto s = ctx->session()) {
    // safe to use s
}
```

In normal request handling you rarely call `session()` directly — completing the context sends the response for you, and `ctx->begin_stream()` streams a body for you. You reach for it only in advanced flows (protocol upgrades, an ownership transfer) where you drive the transport by hand.

<!-- src: qbm/http/src/qbm/http/routing/context.h:132-133, 686-698 -->

### Tasks are shared; per-request state lives on the context

After `router.compile()`, the task objects in a chain (`IAsyncTask`, middleware, handlers) are **immutable and shared** across concurrent requests — HTTP/1.1 pipelining and HTTP/2 multiplexing run many requests against the same task instances on one listener. Never store per-request state on a task. All per-request bookkeeping — the current-task cursor, the in-flight flag, cancellation, your custom data — lives on the `Context`, which is the one object that is unique per request.

<!-- src: qbm/http/src/qbm/http/routing/async_task.h:37-44 -->

## What the context carries

### Request and response

`request()` and `response()` return mutable references. Middleware reads and rewrites the request on the way in; handlers and middleware build up the response. Both have const overloads.

| Accessor | Returns | Notes |
| --- | --- | --- |
| `request()` | `Request&` / `const Request&` | the inbound request; mutable so middleware can rewrite headers/body |
| `response()` | `Response&` / `const Response&` | the response under construction |
| `session()` | `std::shared_ptr<Session>` | weak-locked; **may be `nullptr`** (see above) |
| `route_pattern()` | `std::string_view` | matched pattern, empty if no path matches |
| `stream()` | `std::shared_ptr<ResponseStream<SessionType>>` | the current stream while held, otherwise null |
| `stream_beginning()` | `bool` | true during the pre-send hooks for a streaming head |
| `path_parameters()` | `PathParameters&` | all extracted `:params` and `*wildcards` |
| `path_param(name)` | `const std::string&` | URL-decoded single parameter; static-empty string on miss |
| `path_param<T>(name)` | `std::optional<T>` | typed parse; `nullopt` on miss or parse error |
| `path_param_or<T>(name, fallback)` | `T` | typed parse, or `fallback` on miss/error |
| `query_param<T>(name)` | `std::optional<T>` | typed query-string value (`T` defaults to `std::string`); `nullopt` on absent/empty/parse-fail |
| `query_param_or<T>(name, fallback)` | `T` | typed query-string value, or `fallback` on absent/empty/parse-fail |
| `bind<T>()` | `std::optional<T>` | no-throw body deserializer; `nullopt` on failure (see below) |

<!-- src: qbm/http/src/qbm/http/routing/context.h:686-843 -->

### Path parameters

`path_parameters()` exposes the values the radix tree extracted from the matched pattern; `path_param(name)` is the convenience accessor for one of them.

```cpp
router.get("/orders/:order_id/items/:item_id", [](auto ctx) {
    const std::string& order = ctx->path_param("order_id");
    std::string item  = ctx->template path_param_or<std::string>("item_id", "unknown"); // fallback if absent
    // ...
    ctx->complete(qb::http::AsyncTaskResult::COMPLETE);
});
```

`PathParameters::get(name)` returns `std::optional<std::string_view>` (a view of the owned value string) if you want to distinguish "absent" from "empty". Parameter **values are owned strings**, while parameter **keys are `string_view` into compiled route storage**. A routed `Context` retains that storage through its existing compiled task chain, including its final `REQUEST_COMPLETE` hook. You may retain the context after its router or session is destroyed; `session()` may then return null. A 405 response or a switch to an error chain retains the names from the generation that matched the request, even if the router is recompiled meanwhile.

A standalone `PathParameters` copy still borrows its key names. Keep the original context alive, or copy the names into owned strings before retaining them beyond that context. Retaining a context does not retain the router's global error handlers or keep a destroyed session available for sending.

<!-- src: qbm/http/src/qbm/http/routing/path_parameters.h:32-57, 79; qbm/http/src/qbm/http/routing/context.h:135-146,686-695,702-724; qbm/http/src/qbm/http/routing/async_task.h:103-126; qbm/http/src/qbm/http/routing/router_core.h:92-98,484-494 -->

### Query parameters and body binding

The context also offers typed accessors over the query string and the request body, mirroring the typed `path_param<T>` accessors.

`query_param<T>(name)` parses one query-string value into `T` (which defaults to `std::string`) and returns `std::optional<T>` — `std::nullopt` when the parameter is **absent, empty, or fails to parse**. `query_param_or<T>(name, fallback)` returns the parsed value or the supplied `fallback` for those same cases.

```cpp
router.get("/search", [](auto ctx) {
    auto q    = ctx->query_param("q");                       // std::optional<std::string>
    int  page = ctx->template query_param_or<int>("page", 1); // typed, with a default
    // ...
    ctx->complete(qb::http::AsyncTaskResult::COMPLETE);
});
```

`bind<T>()` deserializes the request body into `T` without throwing, returning `std::optional<T>` (`std::nullopt` on any parse/convert failure). `bind<qb::json>()` parses JSON, `bind<std::string>()` returns the raw body, and any other `T` is parsed as JSON then converted via `qb::json::get<T>()` — for example a `NLOHMANN_DEFINE_TYPE` model. (`bind<std::string_view>()` is a compile error, because the view would dangle into a temporary `qb::json`.)

```cpp
auto dto = ctx->template bind<CreateTask>(); // std::optional<CreateTask>
if (!dto) { ctx->bad_request("invalid body"); return; }
use(*dto);
```

<!-- src: qbm/http/src/qbm/http/routing/context.h:797-843 -->

### Per-request custom data

The context is also a typed scratchpad for passing values down the chain — an authenticated user from an auth middleware, a decoded JWT payload, a parsed DTO, a trace id. Storage is a `qb::unordered_map<std::string, std::any>` (`CustomDataMap`), and there are two interchangeable APIs over it.

**Typed slots (recommended).** A `qb::http::Slot<T>` binds a compile-time name to the value type stored under it. Declare a slot once — usually an `inline constexpr` global in a header shared by the producer middleware and the consumer handler — and the type is checked at every call site.

```cpp
// shared_slots.h
struct AuthUser { std::string id; std::string email; };
inline constexpr qb::http::Slot<AuthUser>    kAuthUser{"auth.user"};
inline constexpr qb::http::Slot<std::string> kTraceId{"trace.id"};

// producer (middleware)
ctx->set(kAuthUser, std::move(user));                 // type-checked: storing the wrong T is a compile error
ctx->emplace(kAuthUser, "u-1", "alice@example.com");  // in-place construction, no move

// consumer (handler)
if (const auto* user = ctx->get_if(kAuthUser)) {      // T* or nullptr, no copy
    ctx->response().body() = user->email;
}
std::string tid = ctx->get_or(kTraceId, std::string{"<none>"});
if (ctx->contains(kAuthUser)) { /* ... */ }
ctx->remove(kAuthUser);
```

| Slot method | Signature | Behavior |
| --- | --- | --- |
| `set(slot, value)` | `void set(const Slot<T>&, T)` | store (moves into the `std::any`); wrong `T` is a compile error |
| `emplace(slot, args...)` | `T& emplace(const Slot<T>&, Args&&...)` | construct in place, return a reference |
| `get(slot)` | `std::optional<T>` | copy out if present |
| `get_if(slot)` | `T*` / `const T*` (`noexcept`) | pointer or `nullptr`; the hot-path read |
| `get_or(slot, fallback)` | `T` | value or `fallback` |
| `contains(slot)` | `bool` (`noexcept`) | key presence (does not re-check type) |
| `remove(slot)` | `bool` | erase; `true` if something was removed |

**String-keyed API.** Use when the key is computed at runtime, or to interoperate with code that predates slots. The two APIs share the same underlying map, so `ctx->set(kAuthUser, x)` and `ctx->set<AuthUser>("auth.user", x)` are strictly equivalent and round-trip across each other.

```cpp
ctx->set<std::string>("request.id", make_uuid());
if (auto id = ctx->get<std::string>("request.id")) {           // std::optional<std::string>
    ctx->response().set_header("X-Request-Id", *id);
}
const std::string* raw = ctx->get_if<std::string>("request.id");  // T* or nullptr
bool present = ctx->has("request.id");                             // contains() is an alias
ctx->remove("request.id");
```

The shipped `RequestIdMiddleware` does exactly this for every request, under the same key through the typed slot `qb::http::request_id_slot` (`Slot<std::string>{"request.id"}`): see [request id](./08-standard-middleware.md#request-id).

Why prefer slots: `ctx->set<int>("k", 1)` written one place and `ctx->get<std::size_t>("k")` read another **compiles and silently returns `std::nullopt`** at runtime. A slot makes that a compile error, documents at the declaration what gets stored under the key and by whom, and keeps the same `any_cast` read cost. Both APIs swallow `std::bad_any_cast` and return `nullopt` / `nullptr` on a type mismatch — a wrong-type read fails silently rather than throwing, which is exactly the footgun slots remove.

<!-- src: qbm/http/src/qbm/http/routing/context.h:891-1160; qbm/http/src/qbm/http/routing/slot.h:56-104 -->

## Completing a response

Every middleware, route handler, `ICustomRoute::process()`, and `IAsyncTask::execute()` **must eventually call `ctx->complete(AsyncTaskResult)` on every code path**, including inside asynchronous callbacks. If you don't, the request stays pending until the connection ends or times out — the router is waiting for the signal that this task is done. (Functional middleware may instead call `next()`, which completes `CONTINUE` for you; see [Middleware](./07-middleware.md).)

```cpp
void complete(AsyncTaskResult result = AsyncTaskResult::COMPLETE);
```

`AsyncTaskResult` tells the router how to proceed:

| Result | Meaning | Effect |
| --- | --- | --- |
| `CONTINUE` | this task is done; run the next one | advances to the next task in the chain |
| `COMPLETE` | the response in `ctx->response()` is ready | finalizes; no further tasks run |
| `ERROR` | unrecoverable error in this task | switches to the configured error chain, or sets 500 and finalizes if none |
| `CANCELLED` | processing was cancelled | marks cancelled and finalizes -- the first cancellation tells a live stream, as `cancel()` does, so a streamed head closes its connection (Huly QB-101); `cancel()` additionally notifies the active task and sets 503 |
| `FATAL_SPECIAL_HANDLER_ERROR` | a 404/error-chain handler itself failed | hardcoded 500, finalizes immediately, no error-chain re-entry |

`complete()` is **idempotent after finalization**: once the context is `Finalised` (or cancelled), further `complete()` calls are ignored — except `CANCELLED`, which is always honored. State only moves forward: `Ready → Running → Finalised`. This is what makes the late-arriving callback of an already-cancelled request harmless.

<!-- src: qbm/http/src/qbm/http/routing/context.h:1373-1466 -->

### Response helpers are terminal

`json`, `text` and `html` replace the body, Content-Type and status. Pass the status to the helper. It defaults to `200`, even if you set `response().status()` first. Set other headers before calling the helper. Each helper below completes the request.

| Helper | Sets |
| --- | --- |
| `json(data, status=OK)` | `application/json; charset=utf-8` body |
| `text(data, status=OK, content_type="text/plain; charset=utf-8")` | plain-text body |
| `html(data, status=OK)` | `text/html; charset=utf-8` body |
| `redirect(url, status=FOUND)` | `Location` header + redirect status |
| `no_content()` | 204, clears body, drops `Content-Type`/`Content-Length` |
| `bad_request` / `unauthorized` / `forbidden` / `not_found` / `internal_server_error` | the matching 4xx/5xx + plain-text message |

```cpp
router.get("/health", [](auto ctx) {
    ctx->response().set_header("Cache-Control", "no-store");   // headers BEFORE the helper
    ctx->json(qb::json{{"status", "ok"}});                     // sets body + completes
});
```

The one **non-terminal, chainable** helper is `status()`: it sets the status code and returns `*this`, so you build the rest of the response yourself and call `complete()` (or another terminal helper) when ready.

```cpp
router.post("/items", [](auto ctx) {
    ctx->status(qb::http::status::CREATED);          // chainable, does NOT finalize
    ctx->response().set_header("Location", "/items/42");
    ctx->response().body() = "created";
    ctx->complete(qb::http::AsyncTaskResult::COMPLETE);
});
```

Statuses are `qb::http::status` and JSON bodies are `qb::json` — see [Core HTTP concepts](./01-core-concepts.md).

<!-- src: qbm/http/src/qbm/http/routing/context.h:1164-1310 -->

### Suppressing the response on ownership transfer

If you hand the request or response off to another subsystem — most commonly a **WebSocket upgrade**, where the connection stops being an HTTP request/response exchange — call `ctx->suppress_response()`. It marks the context finalized *without* invoking the send callback, so the destructor won't push a stale or moved-from HTTP response back over a transport you no longer own. After this, `is_completed()` is `true` and neither the finalization callback nor `POST_HANDLER_EXECUTION` hooks run.

<!-- src: qbm/http/src/qbm/http/routing/context.h:1634-1638 -->

### Streaming the body instead

A handler that writes its body piece by piece calls `ctx->begin_stream()` instead of a terminal helper (`qbm/http/src/qbm/http/routing/context.h:1672`, Huly QB-86). From that call the stream owns the completion: `complete()` is ignored while it is open, and the stream completes the context at `end()`, at `abort()` or when it is dropped, so the handler never calls `complete()` itself and may hand the stream on and return. The handler owns the stream, and a stream dropped before `end()` closes the connection (a 500 when buffered). For a response that cannot be streamed, or on a session without the streaming hooks, the same calls gather the body and send it whole at `end()`. `is_streaming()` says the head already left at `begin_stream()` (`qbm/http/src/qbm/http/routing/context.h:1817`), and `streamed_bytes()` the producer’s byte count before content coding and framing, once the stream ends (`qbm/http/src/qbm/http/routing/context.h:1864`). Backpressure, framing, `HEAD` and cancellation are in [Advanced topics](./16-advanced-topics.md).

## Cancellation

`cancel(reason)` stops a request in flight — for an application-level timeout, a precondition failure that should abort everything, or a deliberate teardown.

```cpp
void cancel() noexcept;                          // the reason reads "Cancelled by application"
void cancel(const std::string& reason) noexcept; // a literal and a C string too
```

It sets the sticky cancellation flag, records the reason, calls `cancel()` on the in-flight task (so it can release pending I/O), sets the response to **503 Service Unavailable**, and completes with `CANCELLED`. A streamed response is the exception to the status: its head already left at `begin_stream()`, so it keeps the status the peer received, and its connection closes, since the message can no longer be completed. A context whose stream was begun but whose head never left -- a buffered stream, or one a `PRE_RESPONSE_SEND` hook cancelled inside `begin_stream()` -- answers its 503 with no body, and without the representation headers the head declared (`Content-Type`, `Content-Length`, `Transfer-Encoding`, `Content-Encoding`, `Content-Range`, `Content-Language`, `Content-Location`, `Content-Disposition`, `ETag`, `Last-Modified`, `Cache-Control`, `Expires`), whether it was cancelled through `cancel()` or `complete(CANCELLED)` (Huly QB-101): those headers describe a body the 503 does not carry. It is applied once, at the first cancellation, and not to a buffered stream that already ended, whose answer is decided: what a middleware writes after `next()` on the cancelled request is kept. A `complete(CANCELLED)` -- a middleware's, after `next()` -- tells a stream still open exactly as this call does: under a streamed head the connection closes and the observers read the bytes that left; it used to finalise the context alone, while its stream ran on to its end on a connection that served on (Huly QB-101). It is a no-op if the context is already cancelled or finalized. Query it with:

- `is_cancelled()` — `true` once `cancel()` has run (sticky; never clears).
- `cancellation_reason()` — `std::optional<std::string>`: the reason `cancel()` was given, or its default text; nothing after a `complete(CANCELLED)`. A request the library cancels tells its event in the same words on HTTP/1.1, HTTP/2 and HTTP/3: "Session disconnected", "Session extracted", "Streamed response aborted", "Response head not sent", "Response end not sent". A stream that ends alone is told in the words of its protocol.

Memory refused does not stop a cancellation: without a reason it allocates nothing, and a reason that cannot be copied reads as an empty one (Huly QB-1284).

For conditional middleware, the context notifies the child selected for this request, including a pending leaf inside nested conditionals. Selection belongs to the context, so two requests may select different children on the same conditional instance. The `IMiddleware::cancel()` interface has no context argument: it is a notification to that instance, not a guarantee that a shared user middleware can identify or preempt one particular native operation. Async callbacks still check `is_cancelled()` before proceeding.
<!-- src: qbm/http/src/qbm/http/middleware/conditional.h:87-110; qbm/http/src/qbm/http/routing/context.h:1481-1593; qbm/http/src/qbm/http/routing/middleware.h:58-61 -->

The asymmetry to remember: a **handler or middleware** signals failure with `complete(AsyncTaskResult::ERROR)`; a task's own **`cancel()` override must not call `complete()`** — the context owns the cancellation-and-finalization sequence, and a second completion would double-finalize. For async work, check `is_cancelled()` in your completion callback before doing anything further; if it's set, clean up and return — the context is already finalizing.

```cpp
// A deferred continuation of the handler (defer = next loop turn; a bare callback(fn)
// would run inline here instead). For a timed wait use callback(fn, delay).
qb::io::async::defer([ctx]() {
    if (ctx->is_cancelled())
        return;                      // already finalized elsewhere; do NOT complete()
    ctx->json(load_result());        // terminal helper completes for us
});
```

<!-- src: qbm/http/src/qbm/http/routing/context.h:1481-1613; qbm/http/src/qbm/http/routing/async_task.h:67-79 -->

## Lifecycle hooks

A `LifecycleHook` is `std::function<void(Context<Session>&, HookPoint)>` you register to observe a request without being a full task in the chain — for logging, metrics, tracing, or injecting final headers. Register one per request with `ctx->add_lifecycle_hook(fn)`, or register it router-wide with `Router::add_lifecycle_hook(fn)` (copied into every new context before routing begins).

`HookPoint` and where each one actually fires:

| HookPoint | Fired by | When |
| --- | --- | --- |
| `PRE_ROUTING` | `RouterCore` | before route matching — **only observable via `Router::add_lifecycle_hook`** (a context-local hook is added too late) |
| `PRE_HANDLER_EXECUTION` | `RouterCore` | after a route matches, just before its task chain starts |
| `POST_HANDLER_EXECUTION` | `Context` (during finalize) | after the chain's logical processing, before the send callback |
| `PRE_RESPONSE_SEND` | default finalize callback; `Context::begin_stream()` for a response that may stream | immediately before the response is serialized and sent — ideal for final headers (`Date`, `Server`) or end-of-timing. A response that may stream runs it once, at `begin_stream()`, before its head leaves, with the body empty: a body already set is the stream's first piece |
| `POST_RESPONSE_SEND` | session / IO layer | transport-write cleanup: HTTP/1 fires it at output drain; HTTP/2 collects completed contexts whose native stream is closed on write progress and full-drain EOS; HTTP/3 fires it when the end of the response (FIN) is handed to QUIC's queue, before the client has read it |
| `REQUEST_COMPLETE` | `Context` destructor | when the context is about to be destroyed — final logging, releasing request-scoped resources |

```cpp
ctx->add_lifecycle_hook([](qb::http::Context<MySession>& c, qb::http::HookPoint point) {
    if (point == qb::http::HookPoint::PRE_RESPONSE_SEND) {
        c.response().set_header("X-Served-By", "edge-1");
    }
});
```

The hook contracts:

- **Hook exceptions are caught and suppressed** — a throwing hook never aborts request processing.
- The Context destructor is `noexcept` and fires `REQUEST_COMPLETE` as a safety net. **A hook running from the destructor must not call `shared_from_this()`** — the control block is already in terminal release.
- **A hook, or an observer, may let go of the last owner of its context**, whichever call runs it -- `execute_hook()`, `complete()`, `cancel()`, `begin_stream()`: the hooks and observers behind it are heard, the request is answered, and the context ends as that call returns, `REQUEST_COMPLETE` heard once.
- A hook registered during hook dispatch becomes visible only after the **outermost dispatch returns**. The active dispatch and nested dispatches keep the previously published hooks; the next separate phase sees the additions in registration order. Registration is local to that context, and mutable callable state survives publication.

HTTP/2 also collects completed contexts when a write empties the transport output completely, so a persistent connection need not close to release them; a context whose request was answered through the session itself (`session << response`) and that the registry alone still holds goes after them, completed as it leaves. Collection selects stream IDs in batches, rechecks each one, and removes one context from the registry before `POST_RESPONSE_SEND`. That owner is released before the next candidate; when it was the last owner, `REQUEST_COMPLETE` and member destruction finish first. Rescans catch contexts made eligible without new output by hooks or destruction. A changed output size stops collection until a later write. Stream-ID ordering is unspecified. Full-drain EOS proves that the framework's output buffer drained, not that the peer acknowledged it. The partial-write cleanup path keeps its existing timing and does not provide per-stream byte acknowledgments.

To observe `PRE_ROUTING` at all, you must use the router-level registration:

```cpp
// the ONLY way to see PRE_ROUTING; per-context hooks can only be added once handlers run
router.add_lifecycle_hook([](qb::http::Context<MySession>& c, qb::http::HookPoint point) {
    if (point == qb::http::HookPoint::PRE_ROUTING) { /* log raw request */ }
});
```

<!-- src: qbm/http/src/qbm/http/routing/context.h:254-309,378,640,859-875; qbm/http/src/qbm/http/routing/router_core.h:417-424,527; qbm/http/src/qbm/http/routing/router.h:376-377; src/qbm/http/2/http2.h:236-312,1225-1258 -->

## Lifecycle in order

For a normal matched route, the context moves through these stages:

1. **Creation** — `RouterCore` builds the `Context` (state `Ready`).
2. `PRE_ROUTING` hooks run (router-level only).
3. **Route matching** — path + method against the compiled radix tree.
4. **Chain setup** — middleware + handler tasks are set on the context; path parameters are populated.
5. `PRE_HANDLER_EXECUTION` hooks run.
6. **Chain execution** — state becomes `Running`; each task calls `complete(...)`. `CONTINUE` advances; `COMPLETE` / `CANCELLED` / `ERROR` (when no error chain remains) drive finalization.
7. **Finalize** — state becomes `Finalised`; `POST_HANDLER_EXECUTION` hooks run, then the send callback fires.
8. `PRE_RESPONSE_SEND` hooks run inside the default send callback, then the response is serialized and sent. A response that may stream ran them at `begin_stream()`, before its head left, and the callback does not run them again; a streamed one sends nothing more: the body went through the stream.
9. `POST_RESPONSE_SEND` hooks run during the protocol's transport-write cleanup (see the hook table).
10. **Destruction** — `REQUEST_COMPLETE` hooks run as the last `shared_ptr` drops.

When a route is not matched, or a task returns `ERROR`, the same machinery runs a different chain — `ProcessingPhase` records which one (`NORMAL_CHAIN`, `NOT_FOUND_CHAIN`, `METHOD_NOT_ALLOWED_CHAIN`, `ERROR_CHAIN`). See [Error handling](./13-error-handling.md) for how the error chain is wired.

A `PRE_HANDLER_EXECUTION` hook that completes or cancels the context owns that outcome; the router does not restart the normal chain afterward. An asynchronous error chain selected by the hook remains in flight. Calling `complete(CONTINUE)` at this hook point is terminal for the normal route, as before; use the hook as an observer when you intend the route chain to run normally.

<!-- src: qbm/http/src/qbm/http/routing/context.h:95-114, 254-387, 617-640; qbm/http/src/qbm/http/routing/router_core.h:344-381, 527; qbm/http/src/qbm/http/routing/router.h:373-389 -->

### Introspection (advanced)

These read-only queries exist mainly for instrumentation, coroutine adapters, and tests — the normal request path never needs them: `is_completed()`, `state()`, `get_processing_phase()`, `last_task_result()`, and `completion_count()` (the number of accepted `complete()` calls processed, including `CONTINUE`; ignored calls after finalization do not count). `defer_finalization_scope()` returns an RAII guard that holds back finalization until it leaves scope; it is the mechanism behind synchronous post-`next()` mutation in functional middleware, and you should not need it directly.

<!-- src: qbm/http/src/qbm/http/routing/context.h:1373-1389,1607-1638,1999-2048, 596 -->

## Pitfalls

- **Forgetting `complete()`.** Every task must call `complete()` (or `next()` in functional middleware) on every path, including async callbacks and early returns; a streamed response completes through `stream->end()`, and `complete()` is ignored while its stream is open. A missed call hangs the request until the connection times out.
- **Mutating the response after a terminal helper.** `json`/`text`/`html`/`redirect`/`no_content` and the error helpers all finalize. Set headers and body first; use the chainable `status()` if you need to keep building.
- **Calling `complete()` from a task's `cancel()` override.** The context drives cancellation itself; a second completion double-finalizes. Use `complete(ERROR)` for failures instead.
- **Assuming `session()` is non-null.** It is weak-locked and returns `nullptr` after a disconnect — null-check before sending or streaming by hand.
- **Storing per-request state on a task.** Tasks are shared across pipelined/multiplexed requests after `compile()`; per-request state belongs on the `Context`.
- **Silent type mismatches in custom data.** Reading a key with the wrong `T` returns `nullopt`/`nullptr`, not an error. Use `Slot<T>` so the mismatch is a compile error.
- **Expecting `PRE_ROUTING` from a per-context hook.** It fires before any handler runs, so only router-level hooks can observe it.
- **Forgetting `suppress_response()` on upgrade.** After a WebSocket upgrade (or any ownership transfer), suppress the response so the destructor doesn't send a stale one.

## See also

- [Routing overview](./03-routing-overview.md) — how the router builds and dispatches the chain that runs on the context.
- [Middleware](./07-middleware.md) and [Custom middleware](./09-custom-middleware.md) — the tasks that share the context, and the `next()` shorthand for `complete(CONTINUE)`.
- [Error handling](./13-error-handling.md) — the `ERROR` result, error chains, and `ProcessingPhase`.
- [Core HTTP concepts](./01-core-concepts.md) — the `Request`, `Response`, `status`, and `qb::json` types the context carries.
- [WebSocket](./20-websocket.md) — where `suppress_response()` and the upgrade path apply.

---

Previous: [Custom middleware](./09-custom-middleware.md) · Next: [Authentication system](./11-authentication.md) · Up: [Index](./README.md)
