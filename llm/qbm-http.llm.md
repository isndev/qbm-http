<!-- Verified-against: qbm-http @ qb 3.3.0. Source of truth: the headers under qbm/http/src/qbm/http/. -->
# qbm-http — concepts for writing correct code

> Audience: an LLM that must emit compiling, idiomatic qbm-http (qb actor framework, C++20-first; optional C++23). Every signature here is verified against the headers under `qbm/http/` and the FACTBOOK. Start with `<qbm/http/http.h>`. Include the feature headers listed below as needed.

<!-- llms-txt:lead -->
> qbm-http is the HTTP stack of the qb Actor Framework (QBAF), C++20-first: asynchronous
> HTTP/1.1, HTTP/2, HTTP/3 and WebSocket servers and clients over qb-io's non-blocking,
> single-thread-per-listener I/O, plus a fluent router (path parameters, groups, controllers),
> a middleware pipeline, request validation and sanitization, cookies, multipart, JWT
> authentication, and both callback and C++20-coroutine client APIs. A **compiled** library — link `qbm::http` — behind
> one umbrella header, `<qbm/http/http.h>`.

Six rules decide whether generated qbm-http code is correct; everything else is detail.

1. **Feature gates are real `#ifdef` boundaries.** HTTP/1.1, routing, middleware, validation,
   cookies and multipart are always available. HTTPS, HTTP/2, WebSocket (`ws://` included),
   JWT and `qb::http::auth` need `QB_HAS_SSL`; HTTP/3 needs `QBM_HTTP_HAS_HTTP3`. Gate on
   those two, never on the private `QBM_HTTP_HAS_SSL`.
2. **Call `router().compile()` at the end of setup to catch route errors early.** Changes through `Router` trigger
   compilation on the next request. After editing a retained group or controller, call `compile()` yourself.
3. **Every task completes exactly once.** A handler, `IMiddleware::process`,
   `ICustomRoute::process` or async callback must call `ctx->complete(...)` on every path or
   the request stays pending until disconnection or timeout. Functional middleware may call `next()` instead. A `cancel()` override
   must never call `ctx->complete()`. Capture `ctx` (a `shared_ptr`) into async callbacks,
   complete from the callback, and guard on `ctx->is_cancelled()`. A handler that streams its
   body (`ctx->begin_stream()`) completes through `stream->end()`; `complete()` is ignored while its stream is open.
4. **Handlers and middleware are shared across concurrent requests.** Never store per-request
   state on them — put it in the `Context` via `Slot<T>`. `ctx->session()` is weak-locked and
   may be `nullptr` after a disconnect. A routed context retains its compiled parameter names
   even after the router is destroyed; standalone parameter-key views remain borrowed.
5. **DELETE is `qb::http::method::DEL`** (`router().del(...)`); `method::DELETE` does not
   exist. `Body` and `Headers` are base classes, so it is `req.set_header(...)` and
   `req.body()`, not `req.headers().set(...)`.
6. **Time is `std::chrono`.** Cookie `max_age`, CORS preflight, rate-limit windows and every
   client or protocol timeout are `qb::duration` (`qb::duration::zero()` means *no* timeout,
   not an immediate one); JWT `token_expiration` / `leeway` / `clock_skew_tolerance` are
   `std::chrono::seconds` by RFC 7519. Never emit `qb::Timestamp`, `qb::Duration`,
   `qb::TimePoint`, `to_timestamp(` or `to_time_point(`: they do not exist.
<!-- /llms-txt:lead -->

## Purpose

`qbm-http` gives a qb actor asynchronous HTTP servers and clients over qb-io's non-blocking, single-thread-per-listener I/O: **HTTP/1.1 always**, plus **HTTP/2, HTTP/3, WebSocket, JWT, and authentication on builds that enable SSL/QUIC**. It ships a fluent routing engine (path params, groups, controllers), a middleware pipeline, request validation/sanitization, cookies/multipart, and both callback and C++20-coroutine client APIs. WebSocket is part of this module (`qb::http::ws`, under `qbm/http/src/qbm/http/ws/`); there is no separate ws module.

## Mental model

- **It is a compiled library, not header-only.** The CMake build registers it with `qb_register_module` + a `SOURCES` list (`request.cpp`, `response.cpp`, `body.cpp`, the HTTP/1.1 protocol/client, the validation engine, and SSL-gated `auth/`, `ws/`, `2/` sources). You must link `qbm::http`; including headers alone will not resolve symbols.
- **Core include.** `<qbm/http/http.h>` brings in HTTP/1.1, routing, clients and SSE, plus HTTP/2, WebSocket and HTTP/3 under their feature gates. Include `<qbm/http/validation.h>`, `<qbm/http/redirect.h>`, `<qbm/http/auth.h>` and `<qbm/http/middleware/all.h>` separately as needed. Include `<qbm/http/middleware/recaptcha.h>` directly for reCAPTCHA.
- **The message model is protocol-agnostic.** `Request`/`Response` derive from `internal::MessageBase`, which multiply-inherits `Headers` (case-insensitive, multi-value) and `Body` (backed by `qb::allocator::pipe<char>`). The same objects flow through HTTP/1.1, HTTP/2, and HTTP/3 unchanged; only the wire framing differs. `MessageBase::stream_id` carries the multiplexed stream id (0 for HTTP/1.1).
- **A server is an actor that mixes in a server base.** `qb::http::Server<>` (default session `qb::http::DefaultSession`) gives you `router()`, `listen(...)`, `start()`. You define routes on `router()`, call `router().compile()`, then `listen()`, which binds and starts. Use `listen_no_start()` then `start()` for separate steps. Handlers receive a `std::shared_ptr<qb::http::Context<Session>>` (`ctx`), read `ctx->request()`, write `ctx->response()`, and call `ctx->complete()`.
- **Routing → context → task chain.** The session parses bytes into a `Request`, the `Router` matches it (radix tree), builds one `Context<Session>` per request, and runs a compiled chain (middleware…, then handler) against it. Each task drives the chain by calling `ctx->complete(AsyncTaskResult)`.
- **Compile gates are real `#ifdef` boundaries that propagate `PUBLIC` to your target.** `QB_HAS_SSL` ⇒ HTTPS, HTTP/2, WebSocket (even `ws://`), JWT, `qb::http::auth`. `QBM_HTTP_HAS_HTTP3` (needs `QB_HAS_SSL` + `QB_HAS_QUIC` + libnghttp3) ⇒ HTTP/3. Gate your own optional code on these exact macros (never on the private `QBM_HTTP_HAS_SSL`).
- **Single-thread-per-listener.** No internal threads for HTTP logic. Never block in a handler/middleware; use `qb::io::async::callback`, actor messages, or the async client. Fan CPU/business work out through actors and post the response back to the owning listener.

## Namespaces

`qb::http` (core + router + context + helpers + `Server`/`make_server`), `qb::http::auth`, `qb::http::validation`, `qb::http::ws`, `qb::http1` (persistent HTTP/1.1 client + `make_client`), `qb::http2` (HTTP/2 server/client), `qb::http3` (HTTP/3), `qb::http::async` (one-shot client types: `Reply`, `awaiter`), `qb::protocol::http*` / `qb::protocol::hpack` (protocol internals — rarely touched).

---

## HTTP/1.1 server

```cpp
#include <qbm/http/http.h>
#include <qb/main.h>

class ApiServer : public qb::Actor, public qb::http::Server<> {   // default session = DefaultSession
public:
    qb::io::async::task<bool> onInit() override {
        router().get("/", [](auto ctx) {
            ctx->response().body() = "Hello from qbm-http";
            ctx->complete();                         // sends the response
        });
        router().get("/users/:id", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "user " + ctx->path_param("id");
            ctx->complete();
        });
        router().compile();                          // catch route errors before serving
        co_return listen({"tcp://0.0.0.0:8080"});
    }
};

int main() {
    qb::Main engine;
    engine.addActor<ApiServer>(0);
    engine.start();   // launches one worker thread per used core, then returns
    engine.join();    // blocks until every actor terminates
}
```

Standalone (no actor) variant uses the factory: `auto s = qb::http::make_server();` (returns `std::unique_ptr<qb::http::Server<DefaultSession>>`), then `s->router()...`, `s->router().compile()`, `s->listen(qb::io::uri("http://0.0.0.0:8080"))`, and drive `qb::io::async::run()`.

## Message types

```cpp
qb::http::Request req{qb::http::method::POST, qb::io::uri("/submit?type=test")};
req.set_header("User-Agent", "qb-client/2.0");        // replaces all values
req.add_header("Accept-Encoding", "gzip");             // appends (multi-value)
req.set_content_type("application/json");
req.body() = R"({"key":"value"})";

const std::string &ua = req.header("user-agent");      // case-insensitive; ref to default if absent (never throws)
const std::string &q  = req.query("type");             // query param, "" if absent
req.parse_cookie_header();                              // a request you BUILD; the h1/h2/h3 servers parse theirs
const qb::http::Cookie *c = req.cookie("name1");       // nullptr if absent

qb::http::Response res;                                 // defaults to 200 OK
res.status() = qb::http::status::CREATED;
res.set_content_type("application/json; charset=utf-8");
res.body() = qb::json{{"message", "ok"}};               // qb::json serializes into the buffer
res.add_cookie("session", "abc123");                    // jar + matching Set-Cookie header, in sync
int code = res.status().code();                         // 201 Created
```

- `Body`/`Headers` are **base classes, not members**: call `req.set_header(...)` / `req.body()` directly. `headers()` returns the raw map for bulk inspection; after direct mutation call `refresh_content_type()` (the typed `content_type()` is derived from the raw header on the next read, and only when read).
- Body extraction is closed: only `std::string`, `std::string_view`, `qb::json`, `Multipart`, `Form` convert out; anything else is a compile error. Two accessors share that set — `as<T>()` **throws** on malformed input, `try_as<T>()` returns `std::optional<T>`, `std::nullopt` for a malformed body, and throws `std::bad_alloc` alone. **Use `try_as<T>()` for anything a client sent you**, so a bad payload becomes a `nullopt` you turn into a 400 instead of an exception crossing your handler. Append/constructor accepts `Body`, `Chunk`, `Multipart`, `qb::json`, `std::string`, `std::string_view`, `std::vector<char>`, arithmetic values, built-in `char[N]` arrays, and `char*`/`const char*`; assignment has explicit support for `std::string`, `std::vector<char>`, `qb::json`, `Multipart`, `Form`, `std::string_view`, and `const char*`. `Form` is assignment-only; arithmetic is append-only.
- **DELETE is `qb::http::method::DEL`** (`DELETE` is a macro of the Windows headers); `method::DELETE_METHOD` is an alias. Default `Method` is `UNINITIALIZED`; `Request{uri}` defaults to `GET`.
- **Trailers are a section of their own: `msg.trailers()`** (a `Headers`; QB-1073), on HTTP/1.1 (chunked), HTTP/2 and HTTP/3 alike. **Received** trailer fields are in `trailers()` **and also** in the header fields, after the header-section values of the same name -- kept for 3.x source compatibility; read `trailers()` to tell a trailer field from a header field and never trust one as the other (RFC 9110 §6.5.1). **To send** trailers: `res.trailers().set_header("grpc-status", "0");` -- the protocol announces them (a `trailer` header, when the message has none) and sends them after the body; HTTP/1.1 only for a `Transfer-Encoding: chunked` message (Content-Length framing and `MessageHead` send none). A field that frames, routes, manages the connection or authenticates to a proxy (`qb::http::detail::is_forbidden_trailer_field`, one list for the three protocols) refuses the message: a client answers such a request `400`, naming the field. The non-const `trailers()` allocates the section: read with `has_trailers()` or a const message.

## Routing

```cpp
router().get   ("/users",        h);   // also post, put, del (DELETE), patch, options, head
router().add_route("/x", qb::http::method::GET, h);          // computed verb
router().get<MyCustomRoute>("/users/:id", ctor_args...);     // construct ICustomRoute in place

// Path patterns: static "users", parameter ":id" (one segment), wildcard "*rest" (must be last).
router().get("/files/*path", [](auto ctx) {
    ctx->text("serving " + ctx->path_param("path"));   // "docs/a.pdf" for /files/docs/a.pdf
});
```

- Handler type: `RouteHandlerFn<S> = std::function<void(std::shared_ptr<Context<S>>)>`. No return value; signal outcome via `ctx->complete(...)`.
- `ctx->path_param("name")` returns the decoded value by `const std::string&` (static-empty string on miss, never throws); use `ctx->path_param_or<std::string>("name", "fallback")` for a fallback. Query string is **not** a path param — use `ctx->request().query("q")`.
- **Typed accessors.** In a generic lambda, use `ctx->template` for members with explicit template arguments. With a typed `std::shared_ptr<qb::http::Context<S>>` parameter, use `ctx->`.
  - `ctx->path_param<int>("id")` → `std::optional<int>` (integral/floating via `std::from_chars`, `bool` from `true/false/1/0`, `std::string`/`string_view` pass through). `nullopt` on absence or parse error. `ctx->path_param_or<int>("id", -1)` for a fallback.
  - `ctx->query_param<int>("page")` / `query_param_or<int>("page", 1)` — same for query strings. Missing and empty values both yield `std::nullopt`.
  - `ctx->bind<T>()` → `std::optional<T>`: `bind<qb::json>()` parses JSON, `bind<std::string>()` is the raw body, any other `T` is JSON→`get<T>()` (e.g. a `NLOHMANN_DEFINE_TYPE` model). `nullopt` on any parse/convert failure — no try/catch needed.
  ```cpp
  router().post("/lots/:id", [this](auto ctx) -> qb::io::async::task<void> {
      auto id = ctx->template path_param<int>("id");  // `template`: ctx is `auto`
      if (!id) { ctx->bad_request("bad id"); co_return; }
      auto dto = ctx->template bind<CreateLot>();     // POST body → model
      if (!dto) { ctx->bad_request("bad body"); co_return; }
      ctx->json(co_await fetch(*id));
  });
  ```
- Register `head()` explicitly. A path with only `get()` returns `405` for HEAD.
- Precedence: static > parameter > wildcard. A wildcard not last, a `:` or `*` without a name, a capture name used twice in one pattern, or two names for the same place (`/:a/x` and `/:b/y`) throws `std::invalid_argument` from `compile()`. Empty segments are dropped: `/a//b` is `/a/b`.
- **Call `router().compile()`** after all routes/groups/controllers/middleware are declared and before serving. Router-facade mutations reset the compiled flag; direct mutations through retained group/controller handles do not, so recompile explicitly.
- Class-based handler: implement `qb::http::ICustomRoute<S>` — `process(ctx)` (must `complete()`), `name()`, `cancel()` (must NOT `complete()`). Handler/task instances are **shared across concurrent requests**; keep per-request state on the `Context`, never on the task.

Groups and controllers share the same verb API:

```cpp
auto api = router().group("/api");          // path prefix + scoped middleware
api->use<RequireApiKey<MySession>>();
api->get("/users", h);                      // effective path /api/users
```

## Coroutine routes (server-side)

A coroutine handler is registered **directly** — the verb methods auto-detect a
`task<void>` return via the `CoroRouteHandler` concept and wrap it automatically.
No explicit wrapper, no repeated session type. Same three forms on `router()`, any `group()`, and `Controller`:

```cpp
// 1. coroutine lambda — co_await DB / Redis / HTTP, then write the response
router().get("/lots", [this](auto ctx) -> qb::io::async::task<void> {
    auto r = co_await _db->execute("select_lots", {});
    ctx->json(build(r));                      // json() completes immediately. A pending handler auto-completes on return.
});

// 2. member function (sync OR coroutine) — no binding lambda, no wrapper
router().get("/lots", this, &MyActor::handle_lots);   // task<void> handle_lots(ctx)
router().post("/lots/:id/bids", this, &MyActor::place_bid);

// 3. coroutine middleware (auto-wrapped; default outcome = CONTINUE)
router().use([](auto ctx) -> qb::io::async::task<void> { co_await gate(ctx); });
```

- Inside a `Controller::initialize_routes()`: `get("/:id", this, &MyController::get_user)`
  (the bound member may be sync or coroutine — the router auto-detects via concept).
- Sync lambdas (`[](auto ctx){ ... }`) keep working unchanged (they already convert to
  `RouteHandlerFn`). Coroutine handlers default to `COMPLETE`, coroutine middleware to
  `CONTINUE`, unless the body already called `ctx->complete(...)`. Exceptions → `500`.

## Async route

```cpp
router().get("/slow", [](auto ctx) {
    qb::io::async::callback([ctx]() {        // ctx is a shared_ptr -> keeps context alive
        if (ctx->is_cancelled()) return;     // already finalized elsewhere; do NOT complete
        ctx->text("done");                   // terminal helper completes here, off the call stack
    }, std::chrono::milliseconds(250));   // qb::io::async::callback takes a std::chrono::duration, never a bare double
    // handler returns now; request stays open until the callback completes it
});
```

## Context

```cpp
auto& request = ctx->request();
auto& response = ctx->response();
auto session = ctx->session();  // may be null after disconnect
auto id = ctx->path_param("id");
const auto& parameters = ctx->path_parameters();

// Slots also support get_or(slot, fallback), emplace(slot, args...), contains(slot) and remove(slot).
// Typed per-request scratchpad (preferred over string keys):
static constexpr qb::http::Slot<AuthUser> kUser{"auth.user"};   // `inline constexpr` at namespace scope, to share it
ctx->set(kUser, std::move(user));            // wrong T is a compile error
if (const auto* u = ctx->get_if(kUser)) { /* T* or nullptr, hot path */ }
// String-keyed equivalent (shares the same map): ctx->set<T>("k", v); ctx->get<T>("k") -> std::optional<T>

ctx->complete(qb::http::AsyncTaskResult::COMPLETE);  // COMPLETE is the default arg
ctx->cancel("reason");                       // sets 503, finalizes; is_cancelled() sticky
```

Terminal response helpers call `complete()`. Set other headers first. `json`, `text` and `html` replace the body, Content-Type and status (default `200`). `no_content` clears the body. Use `ctx->json(data, qb::http::status::OK)`, `ctx->text(...)`, `ctx->html(...)`, `ctx->no_content()` (204), `ctx->redirect(url, qb::http::status::FOUND)`, `ctx->bad_request/unauthorized/forbidden/not_found/internal_server_error(...)`. The one non-terminal helper is `ctx->status(code)` (chainable, does not finalize).

Route pattern and observers (QB-90): `ctx->route_pattern()` is the canonical pattern of the route that matched (`/users/:id`; empty for a 404; a static segment's `%5B`/`%5D`/`%7C` decoded, QB-1187: `/a%7Cb` registered is `/a|b`) -- name a request by it in metrics and logs, never by the raw path. `router().add_observer(std::make_shared<MyObserver>())` registers a `qb::http::IRequestObserver<S>`: `on_request(ctx)` when the request is received, `on_response(ctx, RequestEnd{outcome, duration})` exactly once when its response is decided (after `PRE_RESPONSE_SEND` and the hand-over to the session) -- for every routed request, 404/405/errors/departed clients included. Both are `noexcept` and run on the router's thread; an unobserved router pays one null test at each end of a request. `RequestMetrics` and `AccessLog` are observers. _(src/qbm/http/routing/observer.h:72; src/qbm/http/routing/router.h:301; src/qbm/http/routing/context.h:735)_

On HTTP/1.1, HTTP/2 and HTTP/3, `session.set_stream_high_watermark(bytes)` sets the value for new streams. `session.stream_high_watermark()` returns the configured bytes. Read `stream->high_watermark()` for the effective value. Zero selects 1 MiB. A finite write cap limits it to half the cap, with a minimum of one byte.

Streaming a body (QB-86): set the status and headers, then `auto stream = ctx->begin_stream();`, a `qb::http::ResponseStream<S>`. `PRE_RESPONSE_SEND` runs there, with the body empty (a body already set is the first piece; `CompressionMiddleware` codes a streamed body on the fly, QB-1208 below); the framing is read from the head the hooks left -- a valid `Content-Length` honoured and enforced on every protocol; `Transfer-Encoding: chunked` kept or added on HTTP/1.1; `stream_framing::end_of_stream` on HTTP/2 and HTTP/3 (each piece a DATA frame, END_STREAM/FIN at the end, no coding: `Transfer-Encoding` is hop-by-hop there) -- and the head leaves at once. The body follows through `stream->write(bytes)`, which returns `write_result::taken | wait | too_large | closed` at once (it may throw -- an allocation; on HTTP/3 a handler that ran under its sends --: write the piece again only if `written()` did not move, QB-1284), and `stream->end()` closes the message AND completes the context (after the response's `trailers()` as a trailing header block on HTTP/2 and HTTP/3, when set before `end()`). The stream owns the completion: `ctx->complete()` is ignored while it is open, so a handler may hand the stream to a producer and return. The producer OWNS the `shared_ptr`: a stream dropped before `end()` aborts the exchange -- the connection closes on HTTP/1.1, the stream alone is reset on HTTP/2 (`RST_STREAM` `INTERNAL_ERROR`) and HTTP/3 (`H3_REQUEST_CANCELLED`); a 500 when buffered. Backpressure: when `stream->needs_drain()`, `co_await stream->drain()` (`false` on cancellation, end or refusal) or `stream->on_drain(fn)` (one-shot, deferred to the end of a loop turn). A stream accepts one drain waiter across both forms. `on_drain(fn)` returns `false` for an empty callback or a second waiter. A second coroutine receives `false` too. The first waiter stays registered; on HTTP/2 a piece wider than the peer's frame size is split into DATA frames and what the stream's or the connection's window cannot take yet waits in the session (`pending()` counts it, a WINDOW_UPDATE resumes the drain), on HTTP/3 `pending()` is what the peer has not acknowledged, what waits for room in the QUIC transport included (QB-1284), and `needs_drain()` also turns true, below the mark, once QUIC has no room for more of the stream (default settings, one stream alone: 4.75 MB or 1 159 sends unacknowledged -- 16 KiB pieces hear it at 1 MiB, 100-byte pieces sent one by one at 116 KB, a piece larger than the room at once, taken whole; one that never asks keeps the rest in the program's memory). HTTP/1.0 without a length, 1xx/204/304 and the HTTP/1.1 fallback of an HTTP/2 server get a BUFFERED stream with the same interface, sent whole at `end()`; HEAD completes at its head, the producer's pieces counted and discarded. A connection that ends under a live stream, for any reason -- and on HTTP/2 and HTTP/3 a peer that ends the stream alone: RST_STREAM, GOAWAY, a QUIC stream reset -- cancels the stream and the context; `ctx->cancel()` ends a streamed exchange (the connection on HTTP/1.1, the stream on HTTP/2 and HTTP/3). Observers read `ctx.streamed_bytes()` for the producer’s byte count before content coding and framing. _(src/qbm/http/routing/context.h:1672; src/qbm/http/routing/response_stream.h:246)_ If a live stream cannot arm its idle deadline or minimum rate, the setter logs the failure and aborts the stream. Subsequent writes return `closed` and `end()` does nothing.

```cpp
using Stream = qb::http::ResponseStream<MySession>;
router().get("/events", [](std::shared_ptr<qb::http::Context<MySession>> ctx) -> qb::io::async::task<void> {
    ctx->response().set_header("Content-Type", "text/event-stream");
    auto stream = ctx->begin_stream();               // nullptr when the request already ended
    if (!stream) co_return;
    while (has_more()) {
        if (stream->needs_drain() && !co_await stream->drain()) co_return;          // the peer left
        if (stream->write(next_event()) != Stream::write_result::taken) co_return;  // dropped stream = closed connection
    }
    stream->end();                                   // completes ctx; never ctx->complete() for a stream
});
```

Server-Sent Events (QB-86): `auto events = ctx->begin_sse(qb::http::sse::Options{.retry = 3000ms, .heartbeat = 15s});` (or `qb::http::sse::begin(ctx, options)`) sets the head of an event stream -- `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, `Connection: keep-alive` on HTTP/1.1 only (hop-by-hop elsewhere), when the request keeps the connection and the session is not draining, `X-Accel-Buffering: no` when `accel_buffering_off`, no `Content-Length` -- then `begin_stream()`, and returns a `qb::http::sse::Stream<S>` (nullptr when `begin_stream()` refuses, and when the stream would be BUFFERED -- an HTTP/1.0 request, the HTTP/1.1 fallback of an HTTP/2 server, a session without the hooks: an event stream buffered until its end is none, so the request is answered 500 and the handler is told). `send(qb::http::sse::Event{.name, .data, .id, .retry})` writes one event (`event:`, `id:`, `retry:` in ms, one `data:` line per line of `data` -- a trailing line break gives an empty last line, so the data arrives as sent --, a blank line; nothing escaped, a CR or LF inside `name`/`id`/a comment dropped since it would start another field) and returns the stream's `write_result`; `comment(text)` writes `: text` (ignored by clients, the heartbeat form); `co_await send_async(event)` returns `taken` immediately on acceptance. An event that cannot fit returns `too_large` and leaves the stream open. Pressure delays the next event. A refused drain returns `wait` on an open stream and `closed` otherwise; `heartbeat(interval)` writes a comment every interval on a `qb::io::async::callback` timer holding the stream weakly (it stops by itself, at its next tick, once the stream is gone, ended or cancelled); `end()` / `abort()`; `qb::http::sse::last_event_id(request)` is the `Last-Event-ID` a reconnecting browser sends (empty when absent): resume after it. Same handler on HTTP/1.1 (chunked), HTTP/2 and HTTP/3 (DATA frames). On HTTP/3 the QUIC idle timeout defaults to 30 s for the connection. Other traffic can keep it alive. Set the heartbeat below the idle timeout. On HTTP/1.1 and HTTP/2 a silent stream ends at the session's inactivity timeout -- with its connection on HTTP/1.1, and on HTTP/2 when nothing else keeps the connection busy; beside other streams the HTTP/2 stream sweep resets it alone (`RST_STREAM(CANCEL)`), and one whose peer takes nothing of what it wrote for 30 s is reset the same way, unless it waits its turn on a connection whose DATA leaves; the HTTP/3 server resets the second (QB-1304), never the first: the heartbeat keeps it. `Last-Event-ID` is the client's: parse it with `std::from_chars` into a bounded unsigned, never `std::stoi` (a throw after the head left aborts the stream; a signed `+ 1` on its maximum overflows). A HEAD gets the head alone and an ended stream back (`send()` answers `closed`). _(src/qbm/http/sse.h:64,90,120,302; src/qbm/http/routing/context.h:1850)_

```cpp
router().get("/events", [](auto ctx) -> qb::io::async::task<void> {
    const std::string &last = qb::http::sse::last_event_id(ctx->request());   // "" on a first connection
    auto events = ctx->begin_sse(qb::http::sse::Options{.retry = 3000ms, .heartbeat = 15s});
    if (!events) co_return;
    std::uint32_t last_seen = 0;
    std::from_chars(last.data(), last.data() + last.size(), last_seen);   // a client's value: no throw, bounded
    for (std::uint64_t n = std::uint64_t{last_seen} + 1; has_more(); ++n)
        if (const auto result = co_await events->send_async(qb::http::sse::Event{.name = "tick", .data = payload(n), .id = std::to_string(n)}); result != decltype(result)::taken)
            co_return;                                   // the client left, or the stream ended
    events->end();
});
```

Lifecycle hooks: `ctx->add_lifecycle_hook(fn)` or router-wide `router().add_lifecycle_hook(fn)`. `HookPoint`s: `PRE_ROUTING` (router-level only), `PRE_HANDLER_EXECUTION`, `POST_HANDLER_EXECUTION`, `PRE_RESPONSE_SEND` (best place for final headers), `POST_RESPONSE_SEND`, `REQUEST_COMPLETE`. Hook exceptions are caught and suppressed; a destructor-time hook must not call `shared_from_this()`.

Hooks registered during dispatch are published after the outermost dispatch returns. The current dispatch and nested dispatches retain the old published list; the next separate phase sees additions in registration order. Active callable state is preserved, and registration affects only this context. A hook or an observer may drop the last owner of its context: those behind it are still heard, the request is answered, and the context ends as the call that ran it returns. _(src/qbm/http/routing/context.h:254-309,376-387,859-862)_

Router-extracted parameter values are owned; their key views are backed by compiled storage retained through the context's existing `IAsyncTask` chain. A retained context may outlive its router or session, including `REQUEST_COMPLETE`; `session()` remains weak and may return null. A 405 or error-chain transition retains the matching compilation's names. A standalone `PathParameters` copy still borrows keys: retain the original context or copy names into owned strings. _(src/qbm/http/routing/path_parameters.h:32-57; src/qbm/http/routing/async_task.h:103-126; src/qbm/http/routing/router_core.h:92-98,484-494)_

Conditional middleware records the selected pending child on the context; cancellation notifies that child once, including a nested leaf. A predicate that completes/cancels or a child that throws after synchronous completion cannot replace newer work. The unchanged `IMiddleware::cancel()` has no context argument: do not promise per-operation native cancellation inside a shared user child. _(src/qbm/http/middleware/conditional.h:87-110; src/qbm/http/routing/context.h:1481-1593; src/qbm/http/routing/middleware.h:58-61)_

Context and HTTP session templates contain updated private lifecycle bookkeeping. Rebuild consumers that share the same specializations with consistent headers; public signatures do not imply that mixed template definitions have compatible layout.

## Middleware

```cpp
// Functional (ctx, next) — call next() to continue, or complete(COMPLETE) to short-circuit:
router().use([](std::shared_ptr<qb::http::Context<MySession>> ctx, std::function<void()> next) {
    ctx->set<qb::wall_time>("start", qb::wall_now());
    next();                                   // wrapper translates this to complete(CONTINUE)
}, "RequestTimer");

// Object middleware: implement qb::http::IMiddleware<S>
class HeaderGuard : public qb::http::IMiddleware<MySession> {
public:
    std::string name() const override { return "HeaderGuard"; }
    void cancel() override {}                  // release I/O only; never complete() here
    void process(std::shared_ptr<qb::http::Context<MySession>> ctx) override {
        if (!ctx->request().has_header("X-Api-Key")) {
            ctx->response().status() = qb::http::status::UNAUTHORIZED;
            ctx->complete(qb::http::AsyncTaskResult::COMPLETE);   // short-circuit; no later task runs
            return;
        }
        ctx->complete(qb::http::AsyncTaskResult::CONTINUE);       // next task
    }
};
router().use(std::make_shared<HeaderGuard>());
router().use<HeaderGuard>();                  // in-place construction, forwards ctor args
```

- `AsyncTaskResult`: `CONTINUE` (next task), `COMPLETE` (final response, stop chain), `ERROR` (run error chain), `CANCELLED`, `FATAL_SPECIAL_HANDLER_ERROR`.
- Chain order per route: global → outer group → inner group → controller → handler (parent before child, declaration order within a level).
- Adapters wrap `process()` in try/catch: an uncaught exception becomes a 500 + `ERROR`, without the body begun nor the headers that describe one (so prefer not to throw deliberately — call `complete(ERROR)` with a set status instead).
- Async middleware: capture `ctx` (shared_ptr), call `complete()` exactly once, guard `ctx->is_cancelled()` in the callback.
- Global middleware **is** prepended to 404/405 chains, but **not** to the user-defined error chain (`Router::set_error_task_chain`) — add cross-cutting concerns there explicitly.
- Put `ErrorHandlingMiddleware` in `set_error_task_chain()`. It completes the request, so `use()` would bypass the route. Other factories include `logging_middleware<S>`, `timing_middleware<S>`, `transform_middleware<S>` and `recaptcha_middleware<S>`.
- Built-in middleware (`<qbm/http/middleware/all.h>`) factories: `qb::http::cors_middleware<S>(CorsOptions::permissive())`, `compression_middleware<S>(...)`, `security_headers_middleware<S>(...)`, `rate_limit_middleware<S>(...)`, static files (`StaticFilesMiddleware`), plus the auth/validation/jwt factories below. There is also `qb::http::conditional_middleware<S>(predicate, if_mw[, else_mw])`. `SecurityHeadersMiddleware` sends HSTS by the connection (the session transport's `is_secure()` for HTTP/1.1 and HTTP/2). For sessions without a transport accessor, including HTTP/3, it checks the request URI scheme.
- **CSRF (QB-95):** `router.use(qb::http::csrf_middleware<S>())` refuses an unsafe request another site's page made the browser send: `Sec-Fetch-Site` (`same-origin`/`none` pass), else `Origin` == the request's host:port (`Host`, or the authority of a target with a scheme: h2/h3, absolute-form; never an origin-form `//host`), https over TLS, neither header passes (Go 1.25's `CrossOriginProtection`; no token, no client code). Defence in depth: `CsrfOptions{}.tokens(secret).session_binding(fn)` (32+ bytes, `QB_HAS_SSL`) adds a signed double-submit cookie (`__Host-csrf`) the request echoes in `X-CSRF-Token` or the `_csrf` field of a urlencoded or multipart form; the page reads it from the cookie or `ctx->get_if(qb::http::csrf_token_slot)`. `trusted_origin("https://app.example.com")` and `exempt(pred)` skip both layers. A bearer-token API (Authorization header, no cookie) needs none of it.
- **Request ids (QB-166):** `router.use(qb::http::request_id_middleware<S>())` FIRST, globally. Each request gets a UUID v4 (or, with `RequestIdOptions{}.trust_incoming_id()`, the client's `X-Request-ID` when it is 1-128 chars of `[A-Za-z0-9._-]`; anything else is replaced, never echoed), stored under `qb::http::request_id_slot` (`Slot<std::string>`, key `"request.id"`) and set in the response header at once. Read it with `ctx->get_if(qb::http::request_id_slot)`; `LoggingMiddleware` prefixes its lines with `[<id>] `. The client's id is not trusted by default; the id is a correlation, not a secret.
- **Access log and request metrics are router OBSERVERS (QB-90), not middleware:** `router().add_observer(qb::http::access_log<S>(sink, qb::http::access_log_format::json))` (one line per request; `common`/`combined` are Apache's lines, `json` carries the request id, the route pattern, the duration) and `auto m = qb::http::request_metrics<S>(); router().add_observer(m);` (`qb_http_requests_total{method,route,status}`, `qb_http_request_duration_seconds{method,route}`, `qb_http_requests_in_flight`, labelled by route pattern, `unmatched` for none). Publish `m->collect(s)` through the core's `qb::metrics::Registry` (`add_source`) so a scrape reads it on its own core; `qb::http::add_connections(s, "http/1.1", session_count())` adds `qb_http_connections`. _(src/qbm/http/middleware/access_log.h:160; src/qbm/http/middleware/metrics.h:175)_
  AccessLog obtains the peer through the session's `ip()`, which an HTTP/3 session has too since 3.4 (the address its client has proven; `port()` beside it): stock socket transports cache a successful lookup; custom transports keep their own behavior. The line buffer is reused, but the returned address string is still a value, not an allocation-free guarantee. _(src/qbm/http/middleware/access_log.h:110-118; qb/src/qb/io/async/tcp/client.h:239-244; qb/src/qb/io/system/sys__socket.h:1316-1327)_
- **The `/metrics` endpoint (QB-154) is mounted by you, never by default:** `router().get("/metrics", qb::http::metrics_handler<S>(*this))` from a server actor whose core has a `qb::metrics::Registry` (`engine.addActor<qb::metrics::Registry>(core)` on every core to scrape) answers the Prometheus text 0.0.4 of every core: a silent core is `qb_scrape_core_up{core} 0`, not an error. It exposes the process's internals: mount it behind auth or on its own listener. _(src/qbm/http/middleware/metrics.h:238)_
- **Static files stream large bodies (QB-101; on HTTP/2 and HTTP/3 too, QB-86).** A body over `StaticFilesOptions::stream_threshold` (1 MiB default) is streamed through `begin_stream()` with bounded memory on every protocol; `max_file_size` then bounds only bodies read whole (small bodies, and the HTTP/1.1 fallback of an HTTP/2 server). A streamed body is coded on the fly by `CompressionMiddleware` when the client accepts a coding (QB-1208: `Content-Encoding`, no `Content-Length`, `Vary`, a weak ETag, no `Accept-Ranges`; never a 206); `with_stream_threshold(SIZE_MAX)` reads every body whole. A streamed download its client stops taking is ended at `StaticFilesOptions::stream_idle_deadline` (QB-1212; 60 s by default, nginx's `send_timeout`; `qb::duration::zero()` disables): an IDLE deadline between two acceptances of bytes by the socket, never a total one, so a slow but steady client finishes; `stream_min_rate` over `stream_min_rate_window` adds a floor under the client's rate when set (0: none). Past either the stream is aborted -- the file closed, the connection closed on HTTP/1.1, the stream alone reset on HTTP/2 and HTTP/3 -- and any `ResponseStream` takes the same settings itself: `set_idle_deadline(d)`, `set_min_rate(bytes_per_second, window)`, counted only while bytes wait for the socket (a slow producer with nothing waiting is never cut). _(src/qbm/http/middleware/static_files.h:89-97; src/qbm/http/routing/response_stream.h:654-698)_
- **A middleware codes a streamed body from a `PRE_RESPONSE_SEND` hook (QB-1208):** inside `begin_stream()` the hook sees an empty body and `ctx->stream_beginning()` true; `ctx->set_stream_coding(std::make_unique<F>())` with an `F : qb::http::stream_filter` (`name`, `bound`, `code`, `finish`) codes every piece the producer writes and the tail at `end()`, the stream admitting a piece against `bound()` before coding it; the context sets the head for it once the framing is known (`Content-Encoding` = the filter's `name()`, `Content-Length` dropped, `Vary`, a weak `ETag`, no `Accept-Ranges`), and an HTTP/1.0 request keeps its length and gets no coding -- touch no header in the hook. `CompressionMiddleware` is the shipped one (`qb::http::detail::StreamCoding` over qb-io's incremental compressor). _(src/qbm/http/routing/response_stream.h:156; src/qbm/http/routing/context.h:1825-1843; src/qbm/http/middleware/compression.h:507)_
- **Static files serve from any cwd.** `StaticFilesOptions`'s `root_directory` is a `std::filesystem::path` (string literals convert implicitly); a **relative** root is resolved by the middleware ctor via `qb::io::sys::resolve_resource` (cwd first, then the executable's own directory), so `static_files_middleware<S>(StaticFilesOptions{"public"})` finds assets bundled next to the binary regardless of where the process is launched. Absolute roots are used unchanged; the resolved root must exist or the ctor throws.
- Static-file ETags are metadata-based and marked weak (`W/`). `If-None-Match` still compares weakly and accepts previously issued decimal tags, with or without `W/`; treat the current compact tag as opaque. `If-Range` requires a strong validator, so these tags and filesystem dates fall back to the full 200 representation. An ignored Range cannot produce 416. Cache preconditions run first, HEAD stays bodyless, and an ordinary Range without If-Range retains 206/416 behavior.

## Authentication & JWT (needs `QB_HAS_SSL`)

```cpp
#include <qbm/http/auth.h>
#include <qbm/http/middleware/auth.h>
#include <chrono>

qb::http::auth::Options opts;
opts.secret_key("a-strong-32-byte-minimum-hmac-secret")
    .algorithm(qb::http::auth::Options::Algorithm::HMAC_SHA256)
    .token_expiration(std::chrono::hours(1))      // std::chrono::seconds (RFC NumericDate) — NOT qb::duration
    .token_issuer("my-api")                        // non-empty auto-enables iss verification
    .clock_skew_tolerance(std::chrono::seconds(30));

const qb::http::auth::Manager manager(opts);       // const: safe to share on the request path
qb::http::auth::User alice; alice.id = "u-101"; alice.username = "alice"; alice.roles = {"editor"};
std::string token = manager.generate_token(alice);
std::string raw   = manager.extract_token_from_header("Bearer " + token);   // "" on format mismatch
if (auto user = manager.verify_token(raw)) { /* user->id, user->has_role("editor") */ }
// verify_token NEVER throws; returns std::nullopt on any failure. Algorithm/key come from Options, not the token header.

using MySession = qb::http::DefaultSession;
auto gate = qb::http::auth_middleware<MySession>(opts);
gate->with_auth_required(true).with_user_context_key("user").with_roles({"administrator"});
router().use(gate);
router().get("/admin", [](auto ctx) {
    auto u = ctx->template get<qb::http::auth::User>("user");   // std::optional<User>
    ctx->json(qb::json{{"hello", u->username}});
});
```

Auth factories (`<S>`-templated): `auth_middleware`, `jwt_auth_middleware(secret, algo="HS256")`, `role_auth_middleware(roles, require_all=false)`, `optional_auth_middleware`. `JwtMiddleware` (`<qbm/http/middleware/jwt.h>`) stores the raw payload as `qb::json` under `"jwt_payload"` (no `User`); claims that read as JSON booleans/numbers are coerced there, but `iss`/`sub`/`aud`/`jti`/`username` stay the signed strings, and `auth::Manager::verify_token` rebuilds the `User` from the token's own JSON payload, so a textual id such as `"123"` survives both; `JwtOptions::leeway` is `std::chrono::seconds`. Never ship `require_signature_verification(false)` or `verify_expiration(false)`.

## Validation (always available)

```cpp
#include <qbm/http/validation.h>
using namespace qb::http::validation;

auto rv = std::make_shared<RequestValidator>();
rv->for_body({                                     // JSON-Schema subset; throws if not a JSON object
    {"type", "object"},
    {"properties", {{"message", {{"type", "string"}, {"minLength", 1}}}}},
    {"required", {"message"}}
});
rv->for_query_param("id", ParameterRuleSet("id").set_type(DataType::INTEGER).set_required());
rv->add_header_sanitizer("X-Custom-Input", PredefinedSanitizers::trim());
rv->set_error_value_policy(Result::ErrorValuePolicy::Preview, 256);

router().use(qb::http::validation_middleware<qb::http::DefaultSession>(rv));  // 400 + JSON error list on failure
```

- `validate()` **mutates the request** (sanitizers rewrite query/header values in place; a sanitized body is re-serialized). Capture raw input before validating if you need it.
- A changed `Content-Type` sanitizer result refreshes `request.content_type()`; error-value policy reaches both body schema and parameters regardless of whether it is set before or after `for_body`.
- A parameter `CustomRule` returning `false` without adding an error still rejects the request with a generic error named for that rule. Report the value it received with `result.add_error(path, rule, message, value)`: the `qb::json` overload takes that `const qb::json&` under nlohmann 3.11 and 3.12 alike (QB-1008). `Preview` trims to a complete UTF-8 prefix within its byte limit.
- String length rules count Unicode code points, not UTF-8 bytes; malformed programmatic strings fail without echoing their invalid bytes. JSON numeric limits and `enum`/`uniqueItems` preserve exact 64-bit integer distinctions, including inside arrays and objects. Numeric `exclusiveMinimum`/`exclusiveMaximum` are independent bounds; the prior boolean form beside `minimum`/`maximum` remains an extension for existing schemas.
- Cached schema numeric rules own a typed scalar bound selected when the rule is compiled. Standalone numeric rules retain their JSON storage. Both paths report a non-finite programmatic bound before the nonnumeric-value pass-through and share exact comparison and diagnostic logic.
- A schema node with valid `minLength` and `maxLength` shares one Unicode count in its cached evaluation. It still reports both keyword errors in order; standalone and parameter rules retain their own evaluation.
- Most primitive rules are type-gated and pass silently for the wrong kind — always assert `type` first.
- `SchemaValidator` caches compiled rules lazily and mutates a recursion-depth counter on every validation. Warm-up does not make it safe to share across cores; use one per core or serialize every call.
- JSON Schema `pattern` uses unanchored ECMAScript search (`"es"` matches `"expression"`); use `^...$` for a whole-field constraint. Standalone `PatternRule` still matches the entire string. Both retain the 1024-byte pattern limit and the 2 KiB input limit. `std::regex` compiles the expression, the module matches it (as it does `CorsOptions::origin_patterns`): one answer on every standard library, work bounded by length times size, no recursion. Only a pattern with a back-reference (`\1`) can be given up on: refused as "Pattern could not be evaluated ...", never as a mismatch. The cached schema rule compiles only once per node.

## HTTP/2 (needs `QB_HAS_SSL`, TLS-only, ALPN `h2`)

```cpp
#include <qbm/http/http.h>     // pulls <qbm/http/2/http2.h> under QB_HAS_SSL
qb::io::async::init();
auto server = qb::http2::make_server();            // std::unique_ptr<Server<DefaultSession>>
server->router().get("/hello", [](auto ctx) {
    ctx->response().body() = "Hello over HTTP/2";
    ctx->complete();                               // session sets the matching stream_id automatically
});
server->router().compile();
if (!server->listen({"https://0.0.0.0:8443"}, "cert.pem", "key.pem")) return;  // builds SSL_CTX, ALPN {"h2","http/1.1"}
qb::io::async::run();
```

- Routing/middleware/controllers/validation are identical to HTTP/1.1 — the same `Router`.
- Client is `qb::http2::Client` via `qb::http2::make_client("https://...")` (returns `std::shared_ptr`; non-copyable/non-movable — always keep the shared_ptr). `push_request(req, cb)`, `push_requests(vec, batch_cb)`, or coroutine overloads. Callback `connect` has no zero-arg overload — use `connect(nullptr)` for fire-and-forget.
- An HTTP/2 batch callback may disconnect or enqueue another batch: the completed batch leaves the registry before user code runs. _(src/qbm/http/2/client.cpp:489-505)_
- A failed pending send calls user code. The queue drain retains the client and rechecks the connection and h2 protocol before its next iteration, so a callback may disconnect or enqueue work without sending on the old connection. _(src/qbm/http/2/client.cpp:1247-1386)_
- Request bodies of the HTTP/2 client that wait for the connection's window send first to wait, first served (QB-1284): a connection `WINDOW_UPDATE` asks the streams that hold request data in the order each began to hold it and stops when the connection's window is spent; a stream its own window holds back keeps its place. The order is the one the requests were sent in, not a hash table's.
- Each HTTP/2 retry uses `RetryPolicy::connect_timeout` when positive and the client's `set_connect_timeout()` otherwise. One deadline covers the wait for the previous connection to close, TCP, TLS and HTTP/2 readiness. Explicit connects use the client setting.
- A request of the HTTP/2 client in flight past its request timeout hears `408`, and its stream is reset with `RST_STREAM(CANCEL)` first, as the HTTP/3 client resets one: it no longer counts against the server's stream limit, and what waited for it is sent at once. Requests in flight that time out together hear it oldest first, in the order they were pushed in. The timer's pass answers only the requests it took, on the connection it took them on: a `408` callback may reconnect and run the loop (QB-1246; left open, 50 timeouts on a qb server made every later request on the connection fail `503`; taken by stream number, the pass answered the new connection's).
- A request field HTTP/1.1 cannot write (a name that is not a token; CR, LF, NUL, another control byte but HTAB, or DEL in a value; past `MAX_HEADER_NAME_LENGTH` / `MAX_HEADER_VALUE_LENGTH`) REFUSES its request on the three clients: `400`, the reason naming the field, nothing written, the connection kept (QB-1191; HTTP/2 dropped it without a word, HTTP/3 refused `503`). A connection-specific field is still dropped on HTTP/2 and HTTP/3; a value's edge SP/HTAB is trimmed, a value of whitespace alone sent empty. Never rely on a client to drop a bad field: fix it, or leave it out.
- `http2_sweep_streams()` resets an incomplete request after 10 s without progress. The limit for a stalled response is 30 s. An unanswered request uses the session timeout.
- There is no plaintext h2c. Never write a response with `stream_id == 0` (it is the HTTP/1.1 sentinel). The server advertises a fixed limit of 50 concurrent streams. The client starts at 100. Use `set_max_concurrent_streams(n)` to change the client limit. Server push is off by default and not a router feature.
- If the HTTP/2 sweep cannot allocate a reset, it returns the number already sent. The next tick retries the remaining streams. The four-argument HTTP/2 sweep treats `max_unanswered` of zero or less as unlimited. The two-argument overload still applies `max_idle` as supplied, even to a handler that has yet to answer.
- The HTTP/2 server's Rapid Reset guard (CVE-2023-44487) closes a client with `GOAWAY(ENHANCE_YOUR_CALM)` past `qb::http2::protocol_limits::MAX_RAPID_RESETS` (100) counted resets, once they pass half of the streams it opened -- both over the connection's whole life. A reset of a stream the server still holds counts only when PREMATURE (`premature_reset()`), as Envoy counts one but stricter on a streamed response: no work done (no response begun, or a streamed one its producer still writes) and young (`within_reset_window()`) -- at most `RAPID_RESET_WINDOW_SECONDS` (1) whole seconds since the request's dispatch, or since the stream's creation while it is not dispatched (`start_reset_window()`, restarted at the dispatch of a request a later frame completes: `window_starts_at_dispatch`), truncated: less than two seconds. A reset of a stream the server ended (answered, reset, or refused after creating it) that arrives once its request is past that window is spared once (`crossed_late()`) -- the server remembers, in each of `ERASED_STREAMS` (64) classes of client ids (the id over two, modulo 64: `erased_slot()`), the last stream of that class it ended, never a stream it pushed, until a reset of that id arrives, young or late --; any other reset of a stream no longer open counts. So a client that cancels the requests it gave up on, two seconds or more after their dispatch or while their buffered response is still leaving, is not cut (Huly QB-1282: every reset counted, and a client cancelling at its deadline the requests of a slow server was closed at its 101st). A reset the client provokes (MadeYouReset, CVE-2025-8671) on a dispatched request counts by the same rule. The window is read on the steady clock, or in the whole seconds of the io's `no_progress_clock_seconds()` when its handler keeps one, as the bucket below is -- a clock of one's own must count monotonic seconds: one that jumps ahead ages every stream past the window, one stepped back keeps every stream young. _(src/qbm/http/2/protocol/base.h:117,142; src/qbm/http/2/protocol/server.h:1010-1021,3817-3824,3835-3839,3854-3860,3888-3889,668,3803-3809,2906-2907,2969-2972,3842-3845,4054)_
- The HTTP/3 server counts its client's premature cancellations by the rule of the module's HTTP/2 guard and with its two constants (Huly QB-1288): a cancellation by the client of a dispatched request -- its `RESET_STREAM` of its half, its `STOP_SENDING` alone, or a close of the stream by a reset the server did not make --, once per request, premature when no work was done (no buffered response handed, no streamed one ended, nothing sent whole; a streamed response its producer still writes is none) within `RAPID_RESET_WINDOW_SECONDS` whole seconds of the dispatch (`premature_cancellation()`). What the server reset or stopped itself, by whichever member -- `reset_stream()` and `stop_stream()` called on the server are its own, which mark first and hide the endpoint's --, is never counted (`mark_given_up_here()`). Past `MAX_RAPID_RESETS` with them outnumbering half the requests dispatched on the connection, `count_client_cancellation()` closes it at once, `H3_EXCESSIVE_LOAD` (0x0107), as every HTTP/3 connection error: no `GOAWAY`, so the client cannot tell which requests were processed. Once this side asks a connection's close -- `close_http3_connection()`, or the server's own `close_connection()`, 0 naming the sole peer (`sole_peer()`), or `close()` --, nothing more of it is served: what the batch of transport events still holds of its streams is not read, no `peer_stop_sending` told, no answer handed after it told sent (`close_asked()`). A close the transport decides itself (its send queue overflowing, a protocol error it raises) is known when it is told, at the batch's end: what that batch read is dispatched. _(src/qbm/http/3/http3.h:1137,1856)_
- The replies a peer draws for nothing are bounded by what is QUEUED (Huly QB-1270): a PONG, a SETTINGS ACK, on the server the `RST_STREAM` of a stream the client never opened (a frame on a closed stream, a stream refused, a request reset or refused before its dispatch) and on the client the `RST_STREAM` of anything but a request in flight (a `HEADERS` on a stream that has closed) each count from the moment they are written to the session's output until the socket has taken their last byte, and once `qb::http2::protocol_limits::MAX_QUEUED_CONTROL_REPLIES` (1000) are queued the next is not written -- the connection is closed with `GOAWAY(ENHANCE_YOUR_CALM)`. Nothing the peer sends forgives a queued reply; only the output draining does. So a peer that reads its replies as they come may ping for ever with no request in flight (keep-alive), and one that reads nothing is cut at a thousand. A reply waits behind what the output already holds, and the replies to the frames of one read are written after that read: a peer that writes more than a thousand such frames -- `PING`s, empty `SETTINGS`, for a server `HEADERS` on a closed stream -- before it reads any reply can be cut. On the client the reset of a request in flight is not counted: it retires the request, one per request the client opens. A frame on an idle stream is not a reply to count but a connection error on the client (`GOAWAY(PROTOCOL_ERROR)`, RFC 9113 §5.1): an odd id past its last request, and every even id since it disables push -- `HEADERS`, `DATA`, `WINDOW_UPDATE`, `RST_STREAM`; a `PRIORITY` is ignored. The server's resets also keep their own budget of 1000 between two streams the client opens, which reading them does not forgive. The count is read from the session's `bytes_written()` (a `std::size_t`) and `out().size()`; a protocol instantiated on an io handler without that `bytes_written()` forgives its replies only when the handler's output is empty. Modelled on nghttp2's `max_outbound_ack`. _(src/qbm/http/2/protocol/base.h:1179-1187,1270-1283; src/qbm/http/2/protocol/server.h:3998-4006; src/qbm/http/2/protocol/client.h:2453-2472)_
- The frames a peer sends that make no progress and draw no reply are bounded too (Huly QB-1270; the empty-frame flood, CVE-2019-9518), on the client and the server: an empty `DATA` without `END_STREAM`, a `DATA` of padding alone, a `HEADERS` of an empty block without `END_STREAM`, a `CONTINUATION` of an empty fragment without `END_HEADERS`, a `PRIORITY`, a frame of an unknown type, a `SETTINGS` or `PING` ACK that answers nothing the endpoint sent, and on the client every `HEADERS` it discards on a stream it reset, a stream error of the frame layer it ignores there and an empty `DATA` with `END_STREAM` there each take a token (`Http2Protocol::refuse_no_progress_frame()`) from a bucket of `qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST` (10000) that regains `NO_PROGRESS_FRAME_RATE` (330) a second, read on the steady clock; with none left the connection is closed with `GOAWAY(ENHANCE_YOUR_CALM)`, debug data `Excessive frames making no progress (flood)`. A peer that sends fewer than that rate, beyond the burst, is never cut; elsewhere a `DATA` or a `HEADERS` that ends its stream takes no token, nor does a `WINDOW_UPDATE` or a `RST_STREAM` on a stream that has closed (RFC 9113 §5.1 lets them cross its end). A `GOAWAY` after the peer's first takes a token too, one that changes nothing (the same last-stream-id, `NO_ERROR`) is not dispatched again, and one that raises the last-stream-id is `GOAWAY(PROTOCOL_ERROR)` (RFC 9113 §6.8; `Http2Protocol::admit_goaway()`). It is nghttp2's glitch rate limiter (1.67.0; these values since 1.69.0), which of these frames charges at v1.69.0 an empty `DATA` without `END_STREAM` on a stream it holds (a padded one only when nothing follows its Pad Length), a `HEADERS` of an empty block (a malformed message, its stream reset), a `PRIORITY`, a frame of an unknown type and a `HEADERS` whose header block it ignores (once, on the `HEADERS`); the rest is qb's own -- an empty `DATA` on a stream it does not hold, a `DATA` of padding alone, an empty `CONTINUATION`, an ACK that answers nothing, a `GOAWAY` after the first (nghttp2 refuses one that raises the last-stream-id or names the wrong parity; qb checks no parity), and on a client's reset stream the empty `DATA` with `END_STREAM` and the stream errors: nghttp2 ignores some uncounted, bounds others otherwise, and makes a `SETTINGS` ACK it did not solicit, or a `PRIORITY` of the wrong size on any stream, a connection error. A `GOAWAY` is logged at `WARN` when it carries an error or when its number on the connection is a power of two. An IO handler with a `no_progress_clock_seconds()` (`qb::protocol::http2::keeps_no_progress_clock`) is read instead of the steady clock: the test suite's fake handlers keep one, to step time. _(src/qbm/http/2/protocol/base.h:167-193,210-220,1459-1483,1487-1496,1740-1744,2104-2108,1774,1791,1834,1850,1892,1917,1969,1998,2132,2160-2177,1242-1244; src/qbm/http/2/protocol/client.h:793-794,2144,1931,1297-1298; src/qbm/http/2/protocol/server.h:1086-1087; src/qbm/http/2/client.cpp:2010; src/qbm/http/2/http2.h:1355)_
- An HTTP/2 connection THIS side ends is closed after its peer (Huly QB-1270; qb-io's close of a connection an object ends). The server session `disconnect()`s on the `GOAWAY` it sends with an error and is released at once, its streams cancelled then; when the frame was written whole its descriptor goes to the loop, which closes it after the client (EOF, `linger()`, or 16 MiB read) -- a client still sending reads the `GOAWAY` instead of a reset, which on Windows dropped it. A `GOAWAY` still queued behind output the client has not taken is dropped with the session (resources win over delivery). `qb::http2::Client` after `disconnect()` or its own error `GOAWAY` holds no descriptor (`transport().is_open()` false) and reconnects at once; a server that keeps writing into it meets a closed connection within `linger()`, not a blocked write. A connection either side ends with its own `GOAWAY(ENHANCE_YOUR_CALM)` (a flood) is closed at once -- `set_linger(zero)` for that close; the client's `linger()` is restored in `on(event::dispose)`. _(src/qbm/http/2/http2.h:1351-1378; src/qbm/http/2/client.cpp:624-719, 2190-2208)_
- What a server sent on a stream the HTTP/2 client reset, before it read the reset, is discarded, not answered (Huly QB-1270, RFC 9113 §5.1): a `DATA` still counts against the connection window and is given back with the connection `WINDOW_UPDATE`, and against the window the stream had left when it was reset -- past it, `GOAWAY(FLOW_CONTROL_ERROR)` (§6.9.1; such `DATA` had no bound) --, a header block is still decoded for the HPACK table. The client remembers the last `qb::http2::protocol_limits::MAX_RESET_STREAMS_REMEMBERED` (1000) streams it reset while the server could still send on them (not one whose `END_STREAM` it had read) -- only its own resets of the streams it holds, at most one per request it opens; a frame on a stream it does not hold adds nothing; the oldest reset is forgotten first, and a frame on a forgotten one is a frame on a closed stream again (a `DATA` there is a connection error, `GOAWAY(STREAM_CLOSED)`, a `HEADERS` a counted reset). So a response reset for passing `MAX_BODY_SIZE` or its `content-length` no longer closes the connection and the other requests on it. On the client `HEADERS` or `DATA` on stream 0 are connection errors; a `WINDOW_UPDATE` of 0 or a `PRIORITY` that is not 5 octets on a stream resets that stream (`on_stream_frame_error()`, as on the server), on an idle stream or stream 0 ends the connection with a `GOAWAY`, and every other error the frame layer reports ends it with a `GOAWAY` of the error's code, the three checks made on a frame's header before it is dispatched included (a frame past `SETTINGS_MAX_FRAME_SIZE`; `SETTINGS`, `PING`, `GOAWAY` on a stream other than 0) -- on both sides, the server's whatever stream the frame names (`handle_framer_detected_error()`; it used to end without one, and the server reset a stream other than 0 instead). A frame the server sends on a stream it ended is `STREAM_CLOSED` (§5.1): in half-closed (remote) -- a request whose body or trailers are still on their way -- a `DATA` (counted in the connection window and given back) or a `HEADERS` resets the stream; on a closed stream a `DATA` is `GOAWAY(STREAM_CLOSED)` (it was `PROTOCOL_ERROR`). A `DATA` or `HEADERS` of no octet whose `PADDED` or `PRIORITY` flag calls for some is `GOAWAY(FRAME_SIZE_ERROR)`, on both sides. A `HEADERS` on a closed stream is logged at `WARN` once, then at each power of two of their count on the connection. A request the client's own `GOAWAY` fails reads `GOAWAY sent by client: <reason>`, a server's `Server sent GOAWAY: <its debug data>`, told by `Http2GoAwayEvent::sent` -- `true` for the `GOAWAY` a protocol sends itself, on either side, its `debug_data` the frame's as on the wire (it carried a « GOAWAY sent by client: » or « GOAWAY sent by server: » prefix); the server session logs its own as `Sent GOAWAY to client`, no longer as received. Nothing follows the `GOAWAY` that ends a connection, on either side: every frame but that `GOAWAY` goes through `Http2Protocol::write_frame()`, which refuses it once the connection has ended (not `ok()`), and the protocol ends the connection before it dispatches its own `GOAWAY` or the peer's of an error -- a response, a reset, an upload's trailers sent after it or from an observer of the event were written (§5.4.1). _(src/qbm/http/2/protocol/client.h:57-101,2482-2489,2141-2154,784-799,1925-1934,2639-2643,1945-1947,2169,637-638,2835,2554,2549,1308-1310; src/qbm/http/2/protocol/base.h:159,1059-1082,1201-1236; src/qbm/http/2/client.cpp:2003; src/qbm/http/2/protocol/server.h:3613-3615,3087,3082; src/qbm/http/2/protocol/stream.h:474; src/qbm/http/2/http2.h:1358)_

- An HTTP/2 context leaves with its stream, whoever ended the stream: a reset -- the client's, or `reset_stream()` with any code -- cancels and releases it, as the handler returns when the handler itself resets the stream or extracts the session; a request answered with `session << response` and held by nobody but the session is completed as it leaves (QB-1284). The stock server collects completed contexts with closed native streams on write progress and full-drain EOS. It selects batches of 32 IDs (128 bytes of stack ID scratch, no heap scratch), refinds and rechecks each ID, then detaches one owner before `POST_RESPONSE_SEND` and releases it before the next candidate. The last release runs `REQUEST_COMPLETE` and member destruction; external owners can postpone that destruction. Same-drain rescans catch silent eligibility changes from hooks or destruction, even with no hooks registered, within the removal budget fixed to the registry size at entry. No iterator or pointer to a native stream crosses user code. Selection is unordered, with no public stream-ID ordering contract. Reentry is suppressed; protocol, connection and output size are checked before each scan/candidate. Changed output size defers collection; first-POST extraction cancels the remaining contexts. EOS means framework output drain, not peer acknowledgment, and partial-write timing remains. The batching changes no public API or Session data members; no measured performance gain is claimed. _(src/qbm/http/2/http2.h:236-353,1225-1275)_
- A lifecycle hook may extract its own session (`extractSession()`, an ownership transfer) from under a context's `cancel()` or its `POST_RESPONSE_SEND`: the session's handler of `event::extracted` cancels and releases its contexts while the session is calling one. The stock sessions detach a context from their table before they call it and hold it across the call: their handlers of `event::extracted` and `event::disconnected` -- after `connection_left()` on HTTP/2, `cancel_live_stream()` on HTTP/1.1 -- take the contexts out first: the HTTP/2 table leaves the session whole and is walked once, no iterator into the session's own table held across the call; an HTTP/1.1-fallback request whose predecessor's hook took the session is not routed by the session that gave its connection away (`_connection_left`) (since 3.4, Huly QB-1246). _(src/qbm/http/2/http2.h:1143-1149,1246-1250,1260-1272,1298-1321; src/qbm/http/1.1/http.h:554-557,576-591,606-648)_
- Peer resets of unfinished routed streams cancel the stock context, including `NO_ERROR`, without turning a neutral reset into `Http2StreamErrorEvent`. The optional internal notification adds no required callback to custom protocol I/O. The private `on_peer_stream_reset` hook removes registry ownership before cancellation; late completion remains inert. _(src/qbm/http/2/protocol/server.h:1032-1057; src/qbm/http/2/http2.h:543-545,1340-1344)_
- Reconnection is a RUN with a backoff, not a loop: `client->enable_auto_reconnect(qb::http2::RetryPolicy{}.with_initial_delay(100ms).with_max_attempts(5))` (`qb::http::RetryPolicy`, the redis shape; `set_auto_reconnect(bool)` keeps the policy). A loss fails the outstanding work with a 503 and what the failure callbacks push back is what the run reconnects for (bound that retry and space it: an unbounded one spins, one push a loop turn; pushed while the client is being destroyed it is answered inside the push, and pushed again from inside that answer it is refused by the return value alone) — attempt 1 at once, then the policy's waits, `on_retry(attempt, next_delay)` before each; exhausted, the waiting requests get `503 Reconnection attempts exhausted (N)` and nothing reconnects until the next `connect()` or push. A push made from a failure callback queues behind the scheduled attempt: never `connect()` from one to "retry faster". `is_reconnecting()` / `reconnect_attempts()` are the observable state. _(src/qbm/http/2/client.h:716-746)_

## HTTPS / TLS (needs `QB_HAS_SSL`)

```cpp
auto server = qb::http::ssl::make_server();        // std::unique_ptr<ssl::Server<DefaultSecureSession>>
server->router().get("/secure-ping", [](auto ctx) { ctx->response().body() = "pong over TLS"; ctx->complete(); });
server->router().compile();
if (!server->listen(qb::io::uri("https://0.0.0.0:8443"), "cert.pem", "key.pem")) return;  // false if cert/key fails to load
```

For mTLS/cipher policy, configure a fresh `qb::io::ssl::Context::server(cert,key)` and pass it to `server->listen(uri, context)` (or `listen_no_start(uri, context)` then `start()`). HTTPS pins ALPN `http/1.1`; HTTP/2 pins `h2,http/1.1`. Rotate on the listener's owner thread with `set_tls_context(context)`: invalid input keeps the current context, and accepted connections keep their old context even if their handshake has not begun. **Context copies share `SSL_CTX`**; the setter mutates the supplied context's ALPN, so never pass a copy already in service or mutate it after publication. Preserve SNI by configuring each child with the protocol's ALPN before publishing a fresh root whose callback captures the child contexts by value. `reload_certificates(cert,key)` is synchronous sugar that replaces the **entire configuration with defaults**; mTLS, cipher policy, callbacks and session caches are not retained. Build a complete fresh context when those matter. Rotation does not guarantee TLS session resumption across contexts. These operations are SSL-only and cover h1/h2, not HTTP/3 or dual-stack. _(src/qbm/http/1.1/http.h:1432,1446,1456,1467; src/qbm/http/2/http2.h:1746,1757,1765,1776)_

Client verification is secure by default (`verify_peer=true`); disable only for trusted/self-signed endpoints, and set it before connecting.

A TLS connection qb ends sends a `close_notify` before the FIN once everything queued is written (qb 3.4, QB-1270): the peer reads a clean end of stream. An HTTP/1.1 streamed response cut before its `end()` -- an abort, a cancellation, the connection ended under it -- ends its TLS session without it, so the peer reads OpenSSL's unexpected EOF, and a session extracted under one leaves with its stream marked cut, so that its next owner's close says nothing either; the session does it, the application has nothing to call.

The server setter accepts TLS server/generic contexts, including fresh raw `Context::adopt`/`share` wrappers, and rejects client-only or DTLS contexts before publication. Its checks establish usability and role, not complete handshake validity; the caller supplies certificates, SNI and/or custom authentication. _(src/qbm/http/detail/server_tls.cpp:11)_

- **Cert/key (and CA/DH) paths are self-locating.** The HTTP/1.1 `listen(uri, cert, key)` here takes defaulted `std::filesystem::path cert={}, key={}`; the http2/http3/dual-stack `listen` overloads take `std::filesystem::path` cert/key too but WITHOUT defaults (both are required). `create_server_context` (and the CA/mTLS helpers) resolve a **relative** path via `qb::io::sys::resolve_resource` (`<qb/io/system/file.h>`): cwd first, then the executable's own directory — so certs shipped next to the binary load from any working directory; absolute paths are used unchanged. String literals convert implicitly, so `"cert.pem"` keeps working.

## HTTP/3 (needs `QBM_HTTP_HAS_HTTP3`)

An HTTP/3 GOAWAY callback may call `client->disconnect()`: inside the native read, the client becomes logically disconnected at once while protocol and QUIC teardown wait until that read returns. GOAWAY may still invoke other pending-request callbacks during the read; the remaining active requests fail after it. A reentrant `connect(callback)` is accepted and waits: its handshake starts once the read has returned and the close has run, and its callback is never called inside the call (QB-1246). New requests are refused, `503` -- heard on the client's turn of the loop when one of its callbacks pushes them --, and explicit disconnect itself starts no automatic reconnect. Ordinary disconnect also marks the client down before failure callbacks and refuses their request attempts, `503`, heard on the client's turn of the loop, until close finishes; a `connect()` from one of them starts when it has, unless a `disconnect()` before the attempt starts gives it up. _(src/qbm/http/3/client.cpp:424-466,702-896,989-996,1113-1135,2082-2134,2212-2275)_

An HTTP/3 event callback can release the last external `shared_ptr`: the client is retained until endpoint dispatch unwinds, as the HTTP/1.1 and HTTP/2 clients are held to the end of every callback. An HTTP/1.1 or HTTP/3 client destroyed directly from its own callback is undefined behaviour, as in 3.3.0: let the callback own the last reference, or call `disconnect()` and destroy the client once the callback has returned. A Debug build of the module stops there and says so. An HTTP/2 client that no `shared_ptr` owns is refused every connect, request and batch, and the callback of that answer may destroy it (Huly QB-1363). Explicit cancellation of an active request also retains the client through its callback and stream reset. The pending-request drain likewise retains the client and checks the connection, protocol and shutdown state before each submission, including after failed submit invokes user code. Failure to start QUIC, a connect timeout or a remote close retires the old transport and requests before connection callbacks can queue a new attempt; qb-io refreshes its internally owned native backend on retry. _(src/qbm/http/3/client.h:168-194; src/qbm/http/3/client.cpp:37-102,512-588,1055-1085,1232-1667,1726-1767,1890-1910,2150-2208,2211-2274,2277-2330; qb/src/qb/io/async/quic/endpoint.h:1995-2017,2229-2306)_

The connection timeout belongs to one attempt: `disconnect()` of an in-progress attempt reports failure to its connection callbacks once, and that attempt's timer cannot fail a later attempt still connecting on the same client. _(src/qbm/http/3/client.cpp:513-559,702-896,1671-1748,1891-1911)_

`max_streams_bidi` limits HTTP/3 requests in flight, not requests over the connection's lifetime. Qb returns a bidirectional slot on close for client-initiated streams delivered through `stream_open_cb`; ngtcp2 handles implicit openings itself. The loopback test completes 130 sequential requests on one connection with the default QUIC limit of 100. _(qb/src/qb/io/quic.cpp:1725,2455-2482; qbm/http/tests/system/http3/http3-loopback.cpp:1475-1537)_

A request past the server's credit (`endpoint::bidirectional_streams_left()`, a value: what is left) WAITS in the queue -- its request timeout answers it `408` "while pending", the pending cap counts it, a GOAWAY or a close fails it `503` `unavailable` -- and is sent when qb-io tells `event::stream_limit_raised`. A QUIC backend that does not tell its credit (no value) gates nothing. An open the transport still refuses fails that request ALONE, `503` `unavailable` ("HTTP/3 request stream not opened": nothing written), the connection kept; `push_request()` never throws for it.

The HTTP/3 client and server ARE QUIC endpoints: one destroyed inside one of its own handlers or calls stops the process (qb-io 3.4, one line on stderr: it was a use-after-free). Hand the destruction to `qb::io::async::defer()`, or keep a shared owner across the dispatch: a client made by `make_client()` holds itself through each dispatch; a `Client` owned otherwise, and a server, are held by nothing there.

If QUIC closes synchronously during request submission, the request already removed from the queue receives a `503` and is not entered into the active registry of the closed connection, even if an old failure callback throws during teardown. A submission an exception cuts short ENDS the connection -- by the close it deferred or, with none, the client's own ("HTTP/3 submission cut short by an exception": the engine may write again bytes the transport took, and a peer with a QPACK dynamic table then reads an encoder instruction twice) -- and gives its request ONE outcome: inside the program's own push for it (the callback form, the batch form or the `co_await` of either), the exception alone (everything that call pushed is taken back, a whole batch included: no callback, no awaiter completion); where the loop submits, or under a call made for another request, a `503` once, given as any refusal of the client (inside that call, or on the client's turn when a callback of this client is on the stack or something is owed), the exception going on to that caller. A callback that throws under another request's push (a queued request the engine refuses there) leaves that push by its exception: what the push was pushing is taken back unanswered, the connection kept. A stream reset the transport refuses (refusal, cancellation, timeout) is logged at WARN and asked again: nothing more of its request leaves meanwhile, no answer lost, the pass behind it still runs. What a callback the loop brought throws (a response, a failure, a connection that comes up or is lost, a server's GOAWAY, a timeout, a refusal where the loop submits) is CONTAINED by the client and logged at WARN ("exception escaped an HTTP/3 client callback; contained") where the build has a logger (`QB_WITH_LOGGING`, the default, or `QB_STDOUT_LOGGING`): every other callback is called, the request behind is submitted, the connection stays. On all three clients, `disconnect()` logs callback exceptions and continues delivering the remaining answers. A push takes back what it pushed (queued; in flight, its stream then reset as a cancellation resets it and freed for what waits; or refused with the answer still owed) and submits what waited behind the request whose callback threw, a cancellation resets its stream and submits what waited for it; then the FIRST exception is rethrown, and what one more callback threw is dropped. _(src/qbm/http/3/client.cpp:298-390,702-896,1233-1668,1671-1748,1771-1874)_

The connection's `drain()` is one call of the QUIC endpoint that owns it (`endpoint::call_scope`, qb Huly QB-1283): what an endpoint handler throws under its sends goes on only once nghttp3 has been told how many bytes went (`nghttp3_conn_add_write_offset`), so nghttp3 never writes them again; a `static_assert` holds the client and the server to that scope. _(src/qbm/http/3/protocol/connection.h:3199-3229)_

Nothing of the owner runs inside nghttp3's close of a stream: the connection records it, and once nghttp3 has returned tells the owner (`on_http3_stream_closed()`), erases the stream's state and, last, asks the server (`on_http3_stream_released()`), where a graceful shutdown ends at its last request stream's close, whoever told it and however the call under which it was told ends (Huly QB-1284).

An HTTP/3 connection starts with this side's own streams -- control, QPACK encoder, QPACK decoder -- by one table both roles ask, `bind_own_streams(credit)`, the credit the peer's as qb-io tells it before anything opens (`unidirectional_streams_left()`). A credit of 1 or 2: closed `H3_GENERAL_PROTOCOL_ERROR` (0x0101), nothing opened. A credit of 0, of three or more, or none told: the streams are opened, and any failure of the bind is this side's, `H3_INTERNAL_ERROR` (0x0102) -- a 0 establishes nothing, qb-io reads it also for a connection whose close was read before its start. A refused connection never reaches the application: the server's hooks hear neither its `connected` nor its close; the client's connect is told `false` once with the cause, its queue fails `503` `unavailable` (safe to send again), one connect per `connect()` or push. The client reads the endpoint's `transport_epoch()` around the bind: a transport that failed under the first write ended the attempt, told by its own close, and nothing is marked. A control or QPACK stream the peer closes is closed `H3_CLOSED_CRITICAL_STREAM` (0x0104) on both roles -- a peer's STOP_SENDING for one at its receipt where qb-io tells it (ngtcp2 >= 1.24.0), at the stream's close elsewhere; the client fails what was in flight `protocol`. _(src/qbm/http/3/protocol/connection.h:2524,2554,3060; src/qbm/http/3/http3.h:902; src/qbm/http/3/client.cpp:1693)_

A QUIC endpoint ends its connections three ways -- each one's close, its listener's own close (connection 0: after each peer's close, or alone), a replaced backend (`set_backend()` on a live endpoint, or a start after a close: `dispatch(backend_replaced)`) --, and a `listen()` again counts ids from 1. The HTTP/3 server ends the whole generation at the two last (`end_generation()`): every session cancelled -- one still routed, once its context is attached --, every engine reaped, never under a read, the graceful shutdown's entries and timer dropped; a new connection reusing an id gets a fresh engine. On `close()` the sessions are cancelled at connection 0's close, before its `on(connection_closed)`. The HTTP/3 client's connection ends with a replaced backend: nothing told inside `set_backend()`, not connected from there, a `connect()` held; on its turn in flight `connection_closed`, queued `unavailable`, each once; if that turn cannot be scheduled (an allocation fails) the end is owed, paid by the first of a push, `connect()`, `disconnect()`, a request's timeout, an event the loop delivers, its destruction -- with none, a request in flight waits. _(src/qbm/http/3/http3.h:201,1233,1268,1452; src/qbm/http/3/client.cpp:798,804)_

```cpp
#ifdef QBM_HTTP_HAS_HTTP3
#include <qbm/http/http.h>     // pulls qb::http3 when the macro is defined; 3/ headers #error otherwise
qb::io::async::init();
auto server = qb::http3::make_server();
server->router().get("/ping", [](auto ctx) {
    ctx->response().set_header("x-protocol", "HTTP/3");
    ctx->response().body() = "pong-h3";
    ctx->complete();
});
server->router().compile();
if (!server->listen(qb::io::uri("https://0.0.0.0:4433"), "cert.pem", "key.pem")) return;  // ALPN fixed to {"h3"}

auto client = qb::http3::make_client("https://127.0.0.1:4433");  // std::shared_ptr; same-origin only; throws if not https
client->push_request(qb::http::Request{qb::io::uri("/ping")}, [](qb::http::Response res) { /* runs on I/O thread */ });
#endif
```

Runs HTTP semantics over QUIC (UDP), reusing the same `Router`/`Context`/`Request`/`Response`. `qb::http::make_dual_stack_server()` runs h2 (TCP/TLS) and h3 (QUIC) against one route table — `listen(tcp_uri, quic_uri, cert, key)` starts both listeners. If either bind fails, it closes the other listener and returns `false`. Detect protocol via `ctx->request().major_version == 3`. Always guard HTTP/3 application code with `#ifdef QBM_HTTP_HAS_HTTP3`. A `dual_stack_server` is moved only before `listen()`; its moves keep `router()` bound to the destination. The h3 client's `push_requests` admits members one by one against `set_max_pending_requests` (503 at the index past it), and `:authority` brackets an IPv6 literal (`[::1]:8443`). A body of any size, response or upload, and any number at once stay within what qb-io's QUIC may hold for a connection (`settings::max_pending_stream_bytes`, 16 MiB, and `max_pending_stream_frames`, 4096; past either qb-io closes it): the HTTP/3 engine holds the rest and goes on as the peer acknowledges (QB-1284).

## WebSocket (`qb::http::ws`, needs `QB_HAS_SSL` even for `ws://`)

WebSocket is merged into qbm-http (lives in `qbm/http/src/qbm/http/ws/`). A server session starts as HTTP/1.1, validates the RFC 6455 `GET` upgrade, then switches the connection to WebSocket framing.

```cpp
#include <qbm/http/http.h>
#include <qbm/http/ws.h>

class WsServer;
class WsSession : public qb::io::use<WsSession>::tcp::client<WsServer> {
public:
    using Protocol    = qb::http::protocol<WsSession>;       // HTTP/1.1 parser
    using ws_protocol = qb::http::ws::protocol<WsSession>;   // WebSocket framer
    explicit WsSession(WsServer &server) : client(server) {}

    void on(Protocol::request &&request) {                    // HTTP upgrade arrives
        if (!this->switch_protocol<ws_protocol>(*this, request))  // validates, queues 101, installs framer
            close_after_deliver();                            // not an upgrade: the 400 is queued, closed once delivered
    }
    void on(ws_protocol::message &&event) {                   // a complete framed message
        *this << event.ws;                                    // echo (event.ws owns; event.data/.size are a view)
    }
    void on(ws_protocol::ping &&) {}   // framer auto-replies with pong
    void on(ws_protocol::close &&) {}
};
class WsServer : public qb::io::use<WsServer>::tcp::server<WsSession> {};
```

Sending frames — value types streamed with `<<`, then `session << frame`:

```cpp
qb::http::ws::MessageText text; text << R"({"event":"hello"})"; *this << text;
qb::http::ws::MessageBinary bin; bin << bytes; *this << bin;
qb::http::ws::MessageClose bye(qb::http::ws::CloseStatus::Normal, "done"); *this << bye;
```

Client (CRTP or callback):

```cpp
class Client : public qb::http::ws::WebSocket<Client> {       // WebSocketSecure<Self> for wss
public:
    void on(connected &&) { set_ping_interval(std::chrono::seconds(30)); /* qb::duration keepalive */ }
    void on(message &&e)  { qb::io::cout() << std::string_view(e.data, e.size) << '\n'; }
    void on(closed &&) {} void on(error &&) {} void on(disconnected &&) {}
};
Client ws; ws.connect(qb::io::uri("ws://localhost:9000/chat"));  // connect(uri, timeout=zero, verify_peer=true)

qb::http::ws::client cb;                                      // callback form; client_secure for wss
cb.on_connected([](auto&){}).on_message([](auto& e){}).on_error([](auto&){});
cb.connect(qb::io::uri("ws://localhost:9000/"));
```

WebSocket notes: a positive `connect` timeout is one deadline across transport and HTTP Upgrade; the ping timer starts only after the 101 is validated. An unoffered server `Sec-WebSocket-Extensions` header fails the handshake, and destroying a stack or `unique_ptr` client during transport connect is safe. `connected`, parsed-handshake/protocol `error`, and `disconnected` callbacks run after parser dispatch and may release the client; a transport connect failure or explicit pending `disconnect()` may report `error` synchronously. A request hook that cancels or replaces the attempt sends no Upgrade. A reconnect retires the old transport and clears its input/output buffers. The masking direction is enforced (client→server masked, server→client not — `operator<<` forces `masked=true` on outbound, do not pre-mask). Reassembly is capped at `protocol_limits::MAX_BODY_SIZE`. On the server, call `set_max_payload_size(0)` on the framer returned by `switch_protocol<ws_protocol>()` to remove this limit. Client classes expose no such setter. `MessageClose` throws on reserved (`1004/1005/1006/1015`) or out-of-`[1000,4999]` codes. When handing an upgrade off to another actor, call `ctx->suppress_response()` so the routing context destructor does not send a moved-from HTTP response. Coroutine API: `qb::http::ws::coro_client`/`coro_session` with `co_await connect/receive/close_async`; a lowered `set_pending_cap` trims the queue at once (0 never purges), and a refused `coro_session` upgrade answers the hook's status when ≥ 300, else `400`. A framer protocol failure marks the connection failed before it reports `on(error)` to an I/O handler, and an exception from that observer is contained.

A destroyed suspended WebSocket receive/next-frame/close awaiter makes its slot inactive; a successor can reserve it, while a genuinely concurrent live waiter still throws. An older awaiter cannot clear a newer reservation. Frame buffering remains bounded; abandoning a close waiter does not retract queued bytes. Close codes and UTF-8 reasons are validated before coroutine state is published, permitting a valid later close after rejection. No full allocation/serialization rollback or new actor-cancellation behavior is promised. Use `auto`/`co_await` and consistent rebuilt headers for the new concrete WebSocket awaiter types; ordinary HTTP callback factories retain their path. _(src/qbm/http/coro.h:93-112,184-225,240-267; src/qbm/http/ws/coro.h:494-547,992-1012,1022-1050)_

## Clients (one-shot + persistent)

HTTP/1.1 and HTTP/2 clients discard informational responses (`100`, `103`, other 1xx)
while waiting for the final response. They do not complete the callback/awaiter, advance
the HTTP/1.1 request queue, or cancel the request timeout. Informational fields are absent
from the final result. HTTP/1.1 status `101` is final and ends HTTP on its connection: it answers a
request whose `Upgrade` offered the protocol it names, and the persistent client retires the
connection; a `101` to a protocol the request did not offer fails it with 502 (QB-1248). HTTP/2 rejects
`101`, informational END_STREAM and DATA before final headers with a stream error.
Bodies are sent immediately, including when the request carries `Expect: 100-continue`;
there is no wait-for-100 upload handshake or informational callback API.
HTTP/2 locally reset streams are retired before their error callback runs, so a callback
can re-enter cancellation or submit another request without re-notifying the failed one.

```cpp
// One-shot callback (HTTP/1.1). Self-deleting heap session; callback fires exactly once (never when its loop ends first).
// The request owns it: a temporary is moved in, a name is copied, std::ref(cb) shares yours (keep it alive until it is called).
// A name whose copy may not be the same callable does not compile. It does not copy, a std::function, a mutable lambda with a capture: std::move it, or std::ref it. A polymorphic class not final: std::ref it.
qb::http::GET(std::move(req), [](qb::http::async::Reply&& reply) {     // also POST/PUT/DEL/HEAD/OPTIONS/PATCH/REQUEST
    if (reply.response.status() == qb::http::status::OK)
        use(reply.response.body().as<std::string_view>());
}, qb::duration::zero() /* timeout: zero == NO timeout */, /*verify_peer=*/true);

// One-shot coroutine (same verb names, 2-arg form returns an awaiter):
auto reply = co_await qb::http::GET(qb::http::Request{{"http://localhost:8080/"}}, 5s);
auto r2    = qb::http::run_sync(qb::http::GET(qb::http::Request{{"http://localhost:8080/"}}));  // from main/tests

// Persistent, connection-reusing, same-origin (own via shared_ptr from make_client):
auto client = qb::http1::make_client("https://api.example.com");
client->set_connect_timeout(std::chrono::seconds(10));               // default 30s; request default 60s
client->set_verify_peer(true);                                       // set before connect
auto connected = qb::http::run_sync(client->connect());              // ConnectResult is bool-convertible
auto resp = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/items/42")}));
```

`qb::http::async::Reply` = `{ Request request; Response response; }`. Every client writes `Host` (HTTP/1.1, WebSocket) and `:authority` (HTTP/2, HTTP/3) with `qb::http::origin::authority(uri)`: an IPv6 literal between brackets without its zone identifier, the scheme's default port left out (QB-1064). One-shot helpers compare URI schemes case-insensitively for transport selection: unsupported schemes fail locally with 400, and HTTPS without SSL support fails locally with 503; neither opens a socket. Qb-io also resolves default ports for portless mixed-case HTTP(S) URLs (QB-919). A local rejection may invoke the callback before the helper returns; the coroutine awaiter schedules its continuation. Connection failures produce 503. A timeout produces 504. Compression or serialization failures produce 400, for example when a query contains a raw space or control byte. If the session ends before a complete response arrives, the client reports 502. Possible causes include a peer close, a protocol error or a read limit.

Persistent clients limit response bodies to 100 MiB on HTTP/1.1 and HTTP/2 and 64 MiB on HTTP/3 by default. Call `set_max_body_size()` to change the limit. Zero removes the body limit. The separate qb-io read cap (`QB_MAX_READ_BUFFER_SIZE`, 200 MiB) still applies. The error names the limit reached (QB-1248).

A response the client made carries `Response::failure`, a `qb::http::client_errc`: `qb::http::safe_to_send_again(response.failure)` -- true for `unavailable` and `not_processed` alone -- is the one rule its values give. The callback runs exactly once, and a response delimited by the connection close (no Content-Length, no Transfer-Encoding) is delivered at the peer's clean end of the connection -- an EOF with no error, over TLS after the server's close_notify -- while a reset, the event loop's kill of the connection or a TLS close without close_notify fails it with 502, its body naming what cut it (QB-507, QB-1284); `qb::http::tls_truncation::ignore()` as a verb's last argument (`set_ignore_tls_truncation()` on the persistent client, `RedirectOptions::ignore_tls_truncation`) tolerates qb-io's `stream_truncated` alone, for servers that end such a response without close_notify. A response the client made itself carries `Response::failure` (the system's error, or a `qb::http::client_errc`; empty for a server's response): test it, not the body's text. Persistent clients (`http1`/`http2`/`http3`) are non-copyable/non-movable, single-origin, and must be owned through `make_client`'s `shared_ptr`. Timeouts everywhere are `qb::duration`; `qb::duration::zero()` means **no timeout**. `qb::http::run_sync(awaitable)` (used above; declared in `coro.h`, pulled in by `<qbm/http/http.h>`) drives one awaitable to completion on the current I/O thread — it bridges synchronous top-level code and tests, **not** code inside an already driven coroutine. The WebSocket side has its own alias, `qb::http::ws::run_sync`; both re-export `qb::io::async::run_sync`. A coroutine parked on a client request shows as `"http"` in qb's `CoroutineScheduler::dump()` when its thread tracks suspensions (3.3).

Opt-in redirects require `<qbm/http/redirect.h>` and a final `RedirectOptions` argument: all eight helpers (`REQUEST/GET/POST/PUT/DEL/HEAD/OPTIONS/PATCH`) take five callback arguments or four coroutine arguments, with no defaults in these overloads. `RedirectOptions{}` is `{max_hops=5, allow_cross_origin=false}`. The result is `async::RedirectReply : Reply` with `std::vector<Reply> hops`; inherited request/response describe the terminal attempt, and hops are the completed exchanges followed, without repeating it. Snapshots retain the ordinary preparation/compression state. A logical request copy supplies each attempt, avoiding double compression. History grows with followed hops and retains full bodies; it is not a byte budget or an upfront reservation of the cap.

Follow only 301/302/303/307/308 with one usable Location. At the cap or on a refused target, return the last completed reply, not 508. Default policy is same-origin; explicit crossing strips Authorization, Proxy-Authorization, Cookie, Origin and Referer plus the cookie jar. HTTPS→HTTP, malformed references, userinfo, scoped IPv6 and IPvFuture stop following. 301/302 rewrite POST to GET; 303 drops content and uses GET except HEAD; 307/308 replay method/body. Timeout is per attempt, zero disables it. Final callback delivery occurs after dispatch; awaiter destruction prevents further attempts but does not cancel a session already started. Listener teardown drops queued callbacks without invoking them. A later-hop setup exception returns the preceding completed reply; startup before any reply can still throw, and enqueue allocation failure remains fatal at the existing noexcept boundary. Relative resolution preserves raw escapes, slash segments and an empty query. _(src/qbm/http/redirect.h:26-44,98-181,193-219,236-361; src/qbm/http/origin.h:28-66,146-192; src/qbm/http/detail/redirect.cpp:64-112,123-151,161-229,233-270; qb/src/qb/io/async/listener.h:1082-1142,1441-1464,1907-1921)_

The persistent HTTP/1.1 client answers no request with octets that came before it left (QB-1471): behind a complete response (`keep_alive` is false when read with it) or on an idle connection. _(src/qbm/http/1.1/protocol/client.h:86-93)_ They retire the connection (`http1_unasked_octets()`), and the next request, never written, goes over a new one (`put_back_unsent()`) -- `client_errc::unavailable` with auto-reconnect off. The first request of a connection takes what the server wrote as it accepted it. A response that arrives after the next request has begun to leave cannot be told from its answer. _(src/qbm/http/1.1/client.cpp:100-121,1009-1037)_

HTTP/1.1 closing response callbacks see the client down. Disconnect/failure/timeout -- a response cut by the body limit or the read cap included (QB-1248) -- retires the old request and connect-callback cohort before user notification; new callback submissions belong to the next cycle. What a close keeps for automatic reconnection -- the queue behind a closing response, a timeout or a lost connection -- is settled inside it once its callbacks have run, under the policy they leave: one that turned automatic reconnection off has it failed there, 503 (QB-1246). An explicit connect accepted during retirement starts after the old callback/protocol dispatch returns, and pending work may queue behind that intent with auto-reconnect disabled. Destruction and explicit disconnect both report a pending connect's cancellation once (`false`). A client with no shared owner refuses `connect()` by its return value alone. _(src/qbm/http/1.1/client.cpp:419-439,497-552,581-598,1276-1360,1457-1553)_

An HTTP/1.1 request now has one timeout from admission through the final response. A request that waited in the queue has that much less time for its answer. Expiry returns 408 while queued and 504 once sent.

An HTTP/1.1 connect timeout starts when the client accepts the attempt. It includes the wait for a previous close. Callbacks joining that attempt share its deadline.

On all three persistent clients, `set_request_timeout()` affects only requests accepted after the call. Each request keeps its limit from its push through the final response, including time spent queued, connecting or retrying. Zero or less gives that request no limit. This applies to every batch member. A coroutine pushes when you first await it. Creating the awaiter starts no timer.

All three clients read their response body limit with `max_body_size()`. HTTP/3 keeps `max_http3_body_size()` as an alias. Its default is 64 MiB. Zero disables the limit.

HTTP/1.1 `get_stats()` counts a response with a nonempty `failure` as failed. A 502 from the server with no client failure counts as successful.

**Callback batches with `push_requests`.** The return value and the callback answer different questions. Never resubmit the batch because the call returned `false`. Read each response at its request's index.

A member refused by the pending request limit gets a 503 and makes the call return `false`. Other members can still run. A validation error alone does not make the call return `false`. With a callback, the call otherwise returns `true` and an empty batch produces an empty vector. The callback runs once in request order, even after a limit refusal. For an empty or fully refused batch it can run inside the call or on the client's turn of the loop.

One exception applies during destruction. A push made inside the answer to a push the destructor refused returns `false` without calling its callback, even for an empty batch. Without a callback, a nonempty batch returns `false` and queues nothing, and an empty one returns `true`.

If the client is gone when you first await `push_requests`, each request gets a 503 with `client_errc::unavailable` at its original index.

A client kept in static storage is destroyed at process exit AFTER its thread's event loop (`listener::current` is a thread-local, destroyed first), where nothing can be registered, armed or resumed (QB-1246). `qb::http1::Client`, `qb::http2::Client` and `qb::http3::Client` are destroyed under ONE contract, there as anywhere: every request in flight or queued hears once (503; "Connection closed", "Client destroyed", "HTTP/3 client destroyed"); every `connect()` still waiting hears `false` once; a request pushed from one of those callbacks, alone or in a batch, is answered INSIDE the push (503), never queued, with no deadline armed and nothing connected for it; a `connect()` called from one is refused by its return value alone (`false`, its callback never called); what such a callback throws is logged (where the build has a logger) and goes no further. A request pushed from inside that answer is refused by the return value alone (`false`, never answered), on the three clients, a batch likewise and an empty one included: a callback that always pushes again ends at its second push. In ordinary operation each of the three clients keeps ONE QUEUE of the answers it owes, oldest first, heard by its own turn of the loop and by its destructor. An answer the client gives by itself -- a refusal known at once (another origin, the pending bound, a target that cannot be sent -- `400` for a URI that failed to parse, a path and query longer together than `MAX_URL_LENGTH`, or a query with a raw SP, control byte or DEL: percent-encode it --, a request that cannot be written, submitted or sent, a batch whose members are all refused), `connect()` on a connected client, an empty batch, a cancellation on HTTP/3, a coroutine push completed at once, the `false` of a coroutine `connect()` awaited during a close, what a `disconnect()` the program calls ends (the requests it fails, the `connect()` it gives up), what a connection lost under a push's own submission ends on HTTP/3 -- is given inside the call only when no callback of this client is on the stack and nothing is owed; an answer the loop brings (a response, a timeout, a failure, a close) is given at once when nothing is owed; otherwise the answer joins the queue. Every answer is heard exactly once, in the order the client came to owe it, and from the destructor when no turn comes: it hears what is still owed first, in order; an answer that comes meanwhile waits behind what is owed, the loop's (a callback the destructor runs ran the loop) and the client's own (such a callback called `disconnect()`) alike. A request has ONE outcome: its answer, or -- when its own `push_request()` / `push_requests()` / `co_await` throws before any answer -- that exception, with no callback called and no awaiter completed: what the push was pushing is taken back. A push lets an exception through on HTTP/2 and HTTP/3 only: what the callback of another request throws when that push answers it on its way (a queued request refused where it is sent), and on HTTP/3 a submission cut short, which also ends the connection; HTTP/1.1 logs what a callback throws. A callback that throws costs no other request its answer, no connection, and not the process, on the three clients: what a callback the LOOP brought throws (a response, a RST_STREAM, a GOAWAY, a timeout, a connection that comes up, fails or is lost, the client's turn, the hook of a retry policy) is CONTAINED by the client where it calls that callback and logged at WARN ("exception escaped an HTTP/2 client callback; contained") where the build has a logger -- `QB_WITH_LOGGING`, the default: qb's log, the file qb.1.log of the working directory or the one `qb::io::log::init()` names; `QB_STDOUT_LOGGING` in its place: the standard output; neither: nothing is written --; what the call was part of goes on (every other request answered once, the close to its end, the reconnection asked, the next request sent). On all three clients, `disconnect()` logs callback exceptions and continues delivering the remaining answers. On HTTP/2 and HTTP/3 a push takes back what it was pushing, wherever it has got to (queued; sent, its stream then RESET -- `RST_STREAM(CANCEL)` on HTTP/2, `NGHTTP3_H3_REQUEST_CANCELLED` on HTTP/3 --, which frees it for what waits and tells the server nobody does, an answer that still comes dropped; refused, that answer never heard), still sends what waited behind the request whose callback threw, then rethrows the first exception; `cancel_request()` on HTTP/3 resets its stream and submits what waited for it first. What one more callback throws under the same call is dropped. Do NOT throw from a callback all the same: under the loop only the log hears it, and a build with no logger hears nothing. With callbacks that run no loop turn of their own, no callback of a client is called inside another one of the same client: nesting is exactly one outside the destructor. A callback that runs the loop -- `qb::io::async::run()`, `run_once()`, `run_until()`, `run_sync()` -- receives inside that loop whatever the client owes, its own refusals included: one that pushes a refused request back and then runs the loop recurses once per refusal. To relaunch without nesting, push back and return. The rule is per client: a callback of client A pushing to client B gets B's refusal inside the push. No request leaves a timer armed: on HTTP/1.1 and HTTP/3 each owns its timeout's timer and its answer stops it first; the HTTP/2 client arms one timeout, for the nearest deadline of what it still holds. ALWAYS bound a retry (a count of attempts or a deadline) and give it a delay: an unbounded one spins, one push a loop turn, and on a client with no shared owner it recurses. The coroutine `push_request()` / `push_requests()` awaited from a callback of a close complete `503` without waiting for a connection on the three clients. `connect()` returning `false` always means nothing started: a client being destroyed, whose callback is never called, and an HTTP/1.1 or HTTP/2 client with no shared owner or an HTTP/3 client with no shared owner whose attempt cannot start, whose callback hears `false`, once, inside the call (with an owner, such an attempt -- a name that resolves to no address, AAAA-only names included since a name resolves in IPv4, no UDP socket, an address the network refuses at once -- returns `true` and its callback hears `false` on a later turn); the HTTP/1.1 client also returns `false` for `connect(nullptr)` while an attempt is under way. On HTTP/3 a `connect()` asked while a close is under way (from a callback of `disconnect()`, or of a read that disconnected or lost its connection) returns `true` and starts once that close has run; a `disconnect()` before the attempt starts gives it up (its callback hears `false`), from a failure callback of that teardown included: `disconnect()` never starts a `connect()` asked before it; one its own callbacks ask starts at its end. On HTTP/2 a `connect(callback)` asked from a callback of a close, of a failure or of a lost connection starts once the transport that ended is torn down, never under that callback; its connect timeout counts from the ask and covers that wait and the attempt (on HTTP/3 as well), so a loop run there to wait hears `false` ("Connection timeout") at that deadline where the teardown waits for the callback's return, and nothing starts afterwards -- return instead --; a request pushed from the callback of a `connect()` that failed or that a close refused, or once a `connect()` held back was told `false`, is the next attempt's (queued for the reconnection run when automatic reconnection is on); and a close ends the transport it found, never the next connection a callback saw come up. The coroutine `connect()` awaited from a callback of a close completes `false` without waiting for an attempt on the three clients, "... connection is closing" (an answer the client gives by itself: heard on its turn of the loop, which a `run_sync()` runs): a `run_sync()` of it there would block, after most closes and failures, on what is heard only once the callback returns -- one rule covers them all, and a coroutine a pump nested in such a callback resumes is answered the same. The coroutine `push_request()` / `push_requests()` are answered the same way on the three clients (`503` without waiting, "... connection is closing"). A close is every close and every failure of a connection or an attempt: `disconnect()`, a response or a read that ends its connection, a connection lost or closed by the server, an error GOAWAY or the end of a graceful GOAWAY's drain on HTTP/2, an attempt that failed or timed out. A one-shot request in flight is destroyed with the loop it waits on, at exit and when its thread ends: its connection is closed and its callback is never run. The WebSocket clients close their transport with no Close frame and no event (`disconnected`, `closed`, `error` never come from a destructor). Each peer reads a clean end of stream when the client had read all it sent (a close with bytes unread is a TCP reset). Those callbacks run after the loop and must ask nothing of it. A coroutine parked on a client is destroyed with the loop, before the client, and is not resumed. `exit()` from the callback of a response leaves an HTTP client alive (its own dispatch holds it: only the static pointer is destroyed).

---

## Invariants (must hold)

- A server (HTTP/1.1, HTTP/2, HTTP/3) is never destroyed from inside its own handlers, hooks, middleware, cancel or completion callbacks (a `drain()` report included), nor from a session type's constructor or destructor: stop it and let the call return, or `qb::io::async::defer()` its destruction. Otherwise undefined, as in 3.3.0 (HTTP/3: the QUIC endpoint refuses with a line if control reaches it, nothing promises it does); `std::exit()` from any of them is legal.
- Call `router().compile()` after all definitions, before serving.
- Every task (handler, `IMiddleware::process`, `ICustomRoute::process`, async callback) calls `ctx->complete(...)` exactly once on every path — or the request stays pending until disconnection or timeout. Functional middleware may call `next()` instead (= `complete(CONTINUE)`).
- A task's `cancel()` override must never call `ctx->complete()`.
- Capture `ctx` (a shared_ptr) into async callbacks; complete from the callback, not before the handler returns. Guard `ctx->is_cancelled()` in the callback.
- Never store per-request state on a handler/middleware/task object — it is shared across concurrent (pipelined/multiplexed) requests. Use the `Context` (`Slot<T>`).
- Null-check `ctx->session()` — it is weak-locked and may be `nullptr` after disconnect.
- A streamed response (`ctx->begin_stream()`, `ctx->begin_sse()`) is completed by `stream->end()`, and `ctx->complete()` is ignored until then: hold the returned `shared_ptr` until the end (dropping it aborts the exchange: the connection on HTTP/1.1, the stream on HTTP/2 and HTTP/3) and wait on `drain()` whenever `needs_drain()`. Use `heartbeat()` before the session timeout (60 s by default), or before the QUIC idle timeout on HTTP/3 (30 s by default).
- Gate SSL features on `QB_HAS_SSL`, HTTP/3 on `QBM_HTTP_HAS_HTTP3` (never on the private `QBM_HTTP_HAS_SSL`).
- Link `qbm::http`; this is a compiled library.

## Gotchas

- **DELETE ⇒ `qb::http::method::DEL`** and `router().del(...)`. `method::DELETE` does not exist.
- `Body`/`Headers` are base classes — `req.set_header(...)`/`req.body()`, not `req.headers().set(...)`. After mutating `headers()` directly, call `refresh_content_type()`; `content_type()` derives itself from the raw header on the next read.
- Request cookies: the h1, h2 and h3 servers parse them before routing (every `Cookie` line of the header section, never a trailer's; read as a browser sends them: split on `;` alone, a `"`-wrapped value without its quotes and nothing unescaped, every other byte kept; a malformed pair -- no `=` (a nameless cookie), an empty or `$` name, a control character other than HTAB, a name over 1024 bytes or a value over 4096 -- is dropped, the others kept; only a header over 16 KiB joined is refused and served without cookies, Huly QB-1174, QB-95; no memory for them is a 503, the handler not called); a `Request` you build needs `req.parse_cookie_header()`, which throws only on that 16 KiB refusal (jar left empty). Read a `__Host-`/`__Secure-` cookie with `cookie_value_exact(name)`: the jar folds case. Response cookie edits via the pointer/jar need `update_cookie_header(name)`.
- A server request's `uri()` is the target the client sent (QB-1177). HTTP/1.1 origin-form: no scheme, no host -- the authority is `request.header("Host")`, which the server checks (QB-1186: one field, empty or a host and an optional port, required on HTTP/1.1, else 400; a request whose major version is not 1 -- HTTP/0.9, which has neither a version nor a `Host`, or `HTTP/2.0` on a request line -- is answered 505) -- and every byte of the path, `//a/b` the path `//a/b` (routed as `/a/b`), never the host `a`; absolute-form: a URI with a host and no userinfo, and `header("Host")` reads its authority as written (the field is ignored, RFC 9112 §3.2.2; an HTTP/1.0 request may send none); CONNECT authority-form: `host()` + `port()`, `header("Host")` likewise; `OPTIONS *`: the path `*`; any other target is answered 400. HTTP/2 and HTTP/3: `:scheme://:authority` + `:path` (`origin::request_uri`), a malformed one a stream error; beside `:authority`, a `host` field is accepted only as one value naming it (case-insensitive text: `h:443` is not `h`), any other refuses the stream (HTTP/3 since QB-1177; HTTP/2 since QB-1189, before which it reset every request carrying `host`, and refused a response carrying one, which it now sends and delivers) -- on HTTP/3, any other that nghttp3 delivers: a `host` holding a byte nghttp3's authority check refuses (`@`, a space, `/`, `?`, `#`, a control byte, ...) is removed by nghttp3 before qbm-http sees it, so `:authority: example.test` + `host: user@evil.test` is served with no `Host` (HTTP/2 refuses it), and of two `host` fields without `:authority` the one it keeps names the authority (nghttp3 1.18.0, no hook to detect the removal); without `:authority`, the one `host` field is the request's authority, composed as `:authority` would be, and a request naming neither is malformed (QB-1195; both servers refused a `host` alone before). A request path may hold `[`, `]` and `|`, which browsers send unencoded, on every protocol (QB-1187: `qb::io::is_request_path_character()`; `\`, `^`, `{`, `}`, `"`, `<`, `>`, a space or a control byte stay refused: 400 on HTTP/1.1, a stream error on HTTP/2 and HTTP/3), and the router and the static files take `%5B`, `%5D`, `%7C` for those octets: `/a|b` and `/a%7Cb` reach the route registered as either. `uri().path()` is the raw path on every protocol, `//` and empty segments included: never guard by `uri().path().starts_with("/admin")` (`//admin/x` routes to `/admin/x`; guard the route group; the static files compare their `path_prefix_to_strip` as the router reads the path, leading slashes collapsed, so `//static/a.txt` is served as `/static/a.txt` is), never build a file path by stripping one slash (`//etc/passwd`), never echo it into a `Location` or a link without collapsing its leading slashes (`//evil.test/x` is another host). `OPTIONS *` on HTTP/2 and HTTP/3: the URI `*`, no authority. CONNECT is HTTP/1.1's alone (its authority-form target, routed): HTTP/2 and HTTP/3 refuse it, a stream error, with or without `:scheme` and `:path` (QB-1177: one carrying them, or a `connect` in any case, reached the router as a CONNECT on an ordinary path; HTTP/3's nghttp3 closes the connection for an uppercase `CONNECT` carrying them). `qb::io::uri(text)` reads a reference, where `//a/b` names the host `a` and `[`, `]`, `|` make a path invalid: build a server URI with `qb::io::uri::origin_form()` / `absolute_form()` / `authority_form()`, or read it into the uri a message already holds with `read_origin_form()` / `read_absolute_form()` / `read_authority_form()` (what the HTTP/1.1 parser does: a uri built apart and moved in cost 830 instructions a request).
- An HTTP/1.1 field value excludes the whitespace around it (`Host: a ` is `a`; QB-1186). The request serializer writes no `Host`: a request written by hand (`pipe << request`) sets it -- every client of the module does -- or a qbm-http server answers 400.
- Terminal context helpers (`json`, `text`, `redirect`, `no_content`, the 4xx/5xx ones) call `complete()` internally — set other headers first and pass the body and status to the helper. Only `ctx->status(code)` is chainable.
- `Body::as<T>()`/`try_as<T>()` and the assignment set are closed; non-supported `T` is a compile error. `as<T>()` throws on a malformed payload — reach for `try_as<T>() -> std::optional<T>` on request bodies (`std::bad_alloc` alone leaves it).
- `out << msg` writes a COMPLETE HTTP/1.1 message — an empty chunked body is its last-chunk — and a request with a raw SP, control byte or DEL in its URI's query throws `std::length_error` (percent-encode it; `qb::io::uri` already refuses them in a path), as does one with no method (a default-constructed `Request`) or an invalid URI; an empty path goes out as `/`. A refusal writes nothing and keeps what the pipe held before it (QB-1066). A chunked message's `Trailer`-announced fields and its `trailers()` go out after the last chunk, and received trailer fields land in `trailers()` and, for 3.x, in `headers()` too, as on HTTP/2 and HTTP/3 (QB-1067, QB-1073). To stream chunks yourself, write `qb::http::MessageHead{msg}` (start line + header section only), then the `Chunk`s and the terminating `Chunk{}`; in a routed handler, `ctx->begin_stream()` does it with backpressure.
- Assigning a C++-constructed `qb::json` with invalid UTF-8 to `Body` throws for const and rvalue JSON alike and clears partial output; a routed `Context::json` handler becomes a 500 instead of terminating the process.
- HTTP/2 / HTTP/3 are TLS-only with ALPN; no plaintext h2c. HTTP/2 client `connect(nullptr)` for fire-and-forget.
- `request_limits` defaults to `max_url_length` 8 KiB, `max_header_name_length` 1 KiB,
  `max_header_value_length` 8 KiB, `max_headers_count` 100, `max_chunk_size` 0 (HTTP/1.1: no limit
  of its own, a chunk is held to what the body may still take) and `max_body_size` 100 MiB. The HTTP/3 server starts with a 64 MiB body limit.
- The request limits are the server's `set_request_limits(qb::http::request_limits)` on HTTP/1.1, HTTP/2, HTTP/3 and
  the dual stack alike (0 = none; read live, so they apply to requests that arrive after the call; defaults the
  `protocol_limits` constants -- a 100 MiB body, 64 MiB on h3, which also bounds a field section at the 1 MiB it
  advertises, HTTP/2's header-list bound -- 64 KiB until Huly QB-1203 --, Huly QB-1196; `set_max_body_size` sets the body alone). A request over
  one is answered before the handler runs, the same everywhere, once it is known well-formed -- a malformed one stays the
  stream error it is, whatever limit it also passes (Huly QB-1195, QB-1197): `414` target, `431` field name, value or a section's
  field count, `413` body (or an h1 chunk); h1 with `Connection: close` and the close after its delivery, h2 on the
  stream then `RST_STREAM(NO_ERROR)`, h3 on the stream then STOP_SENDING(`H3_NO_ERROR`) (Huly QB-168, QB-94; until 3.3
  h1 closed with no answer, h2 had no field limits and h3 reset the stream). _(1.1/http.h:1096-1098; 2/http2.h:1457-1459;
  3/http3.h:1540-1542)_
- An h1 request whose framing is refused is answered `400`, then closed (RFC 9112 §6.3; QB-1248): a `Content-Length`
  llhttp refuses (past 2^64-1, not a number, twice, beside `Transfer-Encoding`), a `Transfer-Encoding` with no value, `chunked` named twice or not last, a
  chunk size llhttp refuses (not hexadecimal, past 2^64-1), a framing field in the trailer section; `501` for a coding before a final `chunked`
  (§6.1); any other request llhttp refuses as malformed, `400` too (§2.2). Until 3.4 the connection closed with no answer.
  `chunked` named twice is `400`, never that `501`. A `CONNECT` that declares content -- a coding, or a `Content-Length`
  other than 0 -- is refused `400` (RFC 9110 §9.3.6: it has none), and so is an HTTP/2 preface, whatever its target.
  An HTTP/1.0 message with `Transfer-Encoding` is processed, then its connection closes: `keep_alive` is false whatever
  `Connection: keep-alive` or the session's `keep_alive(true)` say (§6.1; QB-1248); an interim response counts (the client
  retires the connection after the final one). The session's `keep_alive(true)` fills a silence only: it keeps no
  request that carries a `Connection` or a `Proxy-Connection` field (llhttp reads both), so never one that says `close`
  (§9.6; QB-1248). `close` has precedence over `keep-alive` on every version (§9.3), and a HTAB after a `Connection`
  option ends it as a SP does (QB-1248); `close x` is `close` (QB-1463). The answer the connection closes after names `close` in its `Connection` field,
  beside the options a handler wrote there (§9.6; QB-1280).
  A `Content-Length` given twice is refused even when the values agree (deliberate: llhttp, Node.js and nginx do).
- To stop an HTTP/1.1 server, `drain(deadline, on_drained)`: the listener closes, idle sessions close, busy ones answer
  what they received -- the last answer `Connection: close` -- and `on_drained` reports `drained` or `deadline` once,
  on the server's loop (Huly QB-167). An in-place WebSocket upgrade still owned by that server receives Close
  `1001 Going Away` and counts until it closes or the deadline aborts it (QB-1097); an extracted session belongs
  to its new owner and remains outside this drain. Close observers still run; a custom observer checks the
  protocol's `server_draining()` before echoing an already initiated Close. _(1.1/http.h:1206-1247,1286-1309,1338-1353;
  ws/ws.h:537-590,682-701)_
- HTTP/2 and HTTP/3 drain connections in two GOAWAYs (Huly QB-91). The notice names the largest stream id.
  HTTP/2 sends its final GOAWAY on the notice PING's ACK and names the last stream opened; HTTP/3 names the first
  request not read and rejects one at or above it, after two of that peer's smoothed RTTs (minimum 1 ms).
  One shared H3 timer services the distinct due times; an older custom backend without per-peer RTT uses the
  aggregate fallback. HTTP/3 drain disables native admission of new Initial packets; pre-existing handshakes and
  legacy backends without admission control retain the final stream-0 GOAWAY fallback (QB-1098).
  `qb::http3::Server::graceful_shutdown()` does not disable admission and serves connections made afterwards; the dual stack
  reports once for both sides. _(2/http2.h:1599; 3/http3.h:958-1070,1675-1759; 3/dual_stack.h:322)_
- `verify_peer` defaults to `true`; disable only for trusted/self-signed endpoints, and set it before connecting on persistent clients.
- Validation `validate()` mutates the request; type-gated rules pass silently for the wrong kind (assert `type` first).
- `PRE_ROUTING` is observable only via `router().add_lifecycle_hook(...)`, not a per-context hook.

## Time vocabulary (verify, never invent)

- Cookie `max_age`/`expires_in`, CORS preflight, rate-limit windows, all client/protocol timeouts ⇒ `qb::duration` (`qb::duration::zero()` = no timeout). Use `qb::wall_now()` for wall-clock stamps.
- JWT `token_expiration`, `clock_skew_tolerance`, `JwtOptions::leeway`, and `exp`/`nbf` ⇒ `std::chrono::seconds` (RFC 7519 NumericDate; deliberately seconds resolution).
- HTTP date API (`qb::http::date`) bridges `std::chrono::system_clock` and `qb::wall_time` — it has NO `qb::Timestamp` overloads and NO `to_timestamp(`/`to_time_point(`.
- **Never write in examples:** `qb::Timestamp`, `qb::Duration`, `qb::TimePoint`, `to_timestamp(`, `to_time_point(`. (Name them only to warn off.)

## Build / integration (one line)

`add_subdirectory(qb)` (must precede), then `qb_load_modules("${CMAKE_CURRENT_SOURCE_DIR}/qbm")`, then `target_link_libraries(app PRIVATE qbm::http)` (PUBLIC-propagates qb::core/qb::io -- the llhttp fork is compiled into qbm::http itself, its functions linked as `qb_llhttp_*` -- and the `QB_HAS_SSL`/`QBM_HTTP_HAS_HTTP3` defines + `cxx_std_${QB_CXX_STANDARD}` — `cxx_std_20` by default, `cxx_std_23` when the C++23 preset is selected), and `#include <qbm/http/http.h>`.
