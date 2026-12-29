# Asynchronous HTTP client

> **Audience:** Adopter · **Status:** stable · **Verified-against:** qbm-http @ qb 3.3.0 (C++20 default, C++23 supported)

Make non-blocking outbound HTTP/1.1, HTTP/2, and HTTP/3 requests over the qb-io event loop — through one-shot callbacks, single-shot coroutine awaiters, or a persistent connection-reusing client.

**Prerequisites:** [An HTTP server is an actor](./00-http-in-an-actor.md), [Core concepts](./01-core-concepts.md), [Request and Response bodies](./02-body-deep-dive.md) — **See also:** [HTTP/2 protocol specifics](./17-http2-protocol.md), [Enabling HTTPS (SSL/TLS)](./18-https-ssl-tls.md), [HTTP/3 protocol](./19-http3-protocol.md), [WebSocket](./20-websocket.md)

The qbm-http client surface is non-blocking from the ground up. Every request is driven by the same per-thread qb-io reactor that powers the server side, so a single I/O thread can have hundreds of outbound calls in flight without one thread per request. There are three layers, from simplest to most capable:

- **One-shot callback client** — the free functions `qb::http::GET`, `POST`, `PUT`, `DEL`, `HEAD`, `OPTIONS`, `PATCH`, and the generic `REQUEST`. Without redirect options, each heap-allocates a self-deleting session, performs a single HTTP/1.1 request, and delivers an `async::Reply` to your callback, once. What that callback throws is contained where the session calls it and logged at WARN; the session then ends as it does after a callback that returns.
- **One-shot coroutine client** — the same verb names, overloaded to return an awaiter you `co_await`. Driven from a coroutine, or run to completion with `qb::http::run_sync(...)`.
- **Persistent client** — `qb::http1::Client`, `qb::http2::Client`, and `qb::http3::Client`. Long-lived, same-origin, connection-reusing clients with a request queue, batching, configurable connect/request timeouts, and automatic reconnection. HTTP/2 and HTTP/3 are only available through their persistent clients.

> **Feature gates.** HTTP/2 and the WebSocket subsystem require `QB_HAS_SSL` — `<qbm/http/http.h>` includes `src/qbm/http/2/http2.h` and `src/qbm/http/ws/ws.h` only under `#ifdef QB_HAS_SSL`, and `src/qbm/http/ws/ws.h` itself `#error`s without it (the handshake needs OpenSSL). HTTP/3 (`qb::http3`) requires `QBM_HTTP_HAS_HTTP3`, which CMake defines only when `QB_HAS_SSL`, `QB_HAS_QUIC`, and libnghttp3 are all present. The HTTP/1.1 client works without SSL; `https://` targets additionally require `QB_HAS_SSL`. Plaintext HTTP/1.1 is the only unconditional client.

## Concepts

### Informational responses

HTTP/1.1 and HTTP/2 clients wait through `100 Continue`, `103 Early Hints` and other
informational responses. Only the final response completes your callback or coroutine;
the request's timeout and cancellation still apply while it waits. Interim fields such
as an Early Hints `Link` are not merged into that final response, and an HTTP/1.1 queued
request does not start because a 1xx arrived.

HTTP/2 also accepts repeated and CONTINUATION-split informational header blocks. A 1xx
that sets END_STREAM, status 101, or DATA before final headers is a stream protocol
error. On HTTP/1.1 a `101 Switching Protocols` is final, and the connection speaks HTTP no
more after it (RFC 9110 section 15.2.2): it answers a request whose `Upgrade` field offered
the protocol it names, and the persistent client then retires the connection, sending the
next request on a new one (with auto-reconnect, the default). A 101 to a protocol the request
did not offer -- or to a request that offered none -- which a server must not send (section
7.8), fails that request with `502 Bad Gateway`; one with no request in flight retires the
connection too. This follows
[RFC 9110 section 15.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2) and
[RFC 9113 section 8.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1).

The clients still send a request's body immediately, even if you set
`Expect: 100-continue`. There is no wait-for-100 upload handshake or separate callback
for informational responses.

### `async::Reply` — the one-shot result

The legacy one-shot APIs (callback and coroutine) yield a `qb::http::async::Reply`, which pairs the request snapshot for that attempt with the server response. Normal preparation may add headers or compress the body; a failure may occur before transmission. The opt-in redirect overloads below return a separate `async::RedirectReply`.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1565-1568 -->
```cpp
namespace qb::http::async {
    struct Reply {
        Request  request;   // the attempt's request snapshot (moved in)
        Response response;  // the parsed response (or a synthesized error)
    };
}
```

The persistent clients (`qb::http1::Client`, `qb::http2::Client`, `qb::http3::Client`) yield a bare `qb::http::Response` instead, since the client already owns the request lifecycle.

### Timeouts are `qb::duration`, and zero means "no timeout"

Every connect and request timeout in the client surface is a `qb::duration`. The legacy one-shot helpers default to `qb::duration::zero()`, which means **no timeout** — not an immediate deadline. Pass a real duration to bound a call:

```cpp
using namespace std::chrono_literals;

auto first = co_await qb::http::GET(qb::http::Request{{"https://example.com/a"}}, 5s);
auto second = co_await qb::http::GET(qb::http::Request{{"https://example.com/b"}});  // no timeout
```

On all three persistent clients, `set_request_timeout()` affects only requests accepted after the call. Each request keeps its limit from its push through the final response, including time spent queued, connecting or retrying. Zero or less gives that request no limit. This applies to every batch member. A coroutine pushes when you first await it. Creating the awaiter starts no timer.

For example, to bound A and let B wait without a request deadline, set each limit before its push.

```cpp
using namespace std::chrono_literals;
client->set_request_timeout(250ms);
client->push_request(std::move(a), on_a);
client->set_request_timeout(0ms);
client->push_request(std::move(b), on_b);
```

A still has 250 ms from its push. The connection timeout applies independently.
<!-- src: qbm/http/src/qbm/http/1.1/client.h:349-355; qbm/http/src/qbm/http/2/client.h:652-658; qbm/http/src/qbm/http/3/client.h:607-613 -->

The persistent clients carry their own defaults: a 30-second connect timeout and a 60-second request timeout, both adjustable via `set_connect_timeout(qb::duration)` and `set_request_timeout(qb::duration)`. The persistent HTTP/1.1 client also takes the largest response body it accepts, `set_max_body_size(std::size_t)` (100 MiB by default, `qb::http::protocol_limits::MAX_BODY_SIZE`; 0 = none; Huly QB-1248): a response past it fails with a 502 whose error names the limit, a body that declares its length before a byte of it is read. The one-shot verbs read under the default, and fail past it the same way; the persistent client is the way past it. The connection's read cap (`QB_MAX_READ_BUFFER_SIZE`, 200 MiB) bounds a response whatever the limit -- one of declared or close-delimited length is held in the input buffer until it completes, a chunked one's decoded body is held to the same cap (Huly QB-1280) -- and a response it cut, under a limit of none or one raised past it, fails with a 502 that names that cap, not the limit. A response whose header or trailer section passes the raw octets its field limits allow fails with a 502 that names the section and its bound (Huly QB-1280). The HTTP/2 client takes the same setting, `set_max_body_size()` (100 MiB by default, 0 = none): a response past it has its stream reset and its request fails with a 502 whose error names the limit, the connection serving its other requests on (a stream reset, nothing to close). All three clients read their response body limit with `max_body_size()`. HTTP/3 keeps `max_http3_body_size()` as an alias. Its default is 64 MiB. Zero disables the limit.

### `verify_peer` — TLS certificate verification

For `https://` (and `wss://`, h2, h3) targets, `verify_peer` controls server-certificate chain and hostname verification. The legacy helpers and persistent clients default to `true`; the opt-in redirect overloads require an explicit argument. Passing `false` (or calling `set_verify_peer(false)`) disables verification and must only be used for trusted or self-signed endpoints. On the persistent clients, set it **before** connecting.

### Single-shot awaiters and the mono-thread model

The legacy coroutine entry points return `qb::http::async::awaiter<T>` (defined in [`coro.h`](../src/qbm/http/coro.h)). An awaiter is single-shot, non-copyable, and non-movable: you construct it as a prvalue from a factory and `co_await` it immediately. A `shared_ptr` alive sentinel guards against late callbacks if the awaiter is destroyed before the operation completes, and resumption is routed through `qb::io::async::coro_scheduler()`, so the continuation always runs on the I/O thread that started the call. This is the same mono-thread-per-listener contract as the rest of the framework — never share a client or drive its awaiters across threads.

`qb::http::run_sync(awaitable)` is a thin re-export of `qb::io::async::run_sync`. It pumps the *current* thread's event loop just enough to resolve one awaitable, without spawning threads or mutating the global scheduler. Use it from tests, `main`, or any synchronous bootstrap code.

### Driving a request from inside an actor

Inside a `qb::Main`, the "current thread's event loop" is a `VirtualCore`, which changes which of the three layers is correct — and makes one of them a defect:

| From | Use | Why |
|---|---|---|
| A **coroutine route handler** | `co_await qb::http::GET(req, timeout)` directly | The router already drove your body as a coroutine; the `ctx` shared pointer keeps the request alive across the suspension. |
| An **actor event handler** | `Actor::spawn`, then `co_await` inside it | A handler must return. Copy what the coroutine needs by value first, and answer through the context. |
| An **actor**, anywhere | **never** `run_sync` | It stops the `VirtualCore` — every actor and every connection on that core — until the awaitable resolves, with no diagnostic. |
| `main()`, a test, a CLI | `qb::http::run_sync(...)` | The thread it stops is yours. |

The awaiter these entry points return is **not cancellation-aware**: it registers no `on_cancel` hook, so `Actor::kill()` neither wakes nor unwinds a coroutine parked on an in-flight request. The timeout argument is what bounds it — and the default is `qb::duration::zero()`, meaning none. [An HTTP server is an actor](./00-http-in-an-actor.md#what-cancellation-means-here) owns that rule and its consequences for shutdown; [C++20 coroutines](https://github.com/isndev/qb/blob/main/readme/3_qb_io/coroutines.md#every-awaitable-and-what-cancellation-does-to-it) owns the framework-wide inventory it belongs to.

## Preparing a request

All three clients consume a `qb::http::Request`. Build it the same way regardless of protocol:

```cpp
#include <qbm/http/http.h>
#include <qb/io/uri.h>

// A GET with custom headers.
qb::http::Request get_req(qb::io::uri("http://api.example.com/data"));
get_req.set_header("X-API-Key", "your_api_key");
get_req.add_header("Accept", "application/json");

// A POST with a JSON body. DELETE is spelled DEL throughout the verb API.
qb::http::Request post_req(qb::http::method::POST,
                           qb::io::uri("http://api.example.com/submit"));
post_req.set_content_type("application/json");
post_req.body() = R"({"name":"test","value":123})";
```

The HTTP/1.1 one-shot and persistent clients fill in these standard headers for you:

- **Host** — set automatically from `request.uri()` by `qb::http::origin::authority`, the authority every protocol writes: an IPv6 literal between brackets without its zone identifier, the scheme's default port omitted (`http:80`, `https:443`; Huly QB-1064).
- **User-Agent** — defaults to `qb::http::default_user_agent` (`qb/<framework version>`, derived at compile time) if you do not set one.
- **Accept-Encoding** — the one-shot verbs overwrite this header with `accept_encoding()`. `http1::Client` keeps a value you supply. With `QB_HAS_COMPRESSION`, these HTTP/1.1 clients decompress `Content-Encoding` responses transparently.
- **Content-Length** — computed from the body for requests that carry one.
<!-- src: qbm/http/src/qbm/http/1.1/http.h:1650-1656,1760-1772; qbm/http/src/qbm/http/1.1/client.cpp:212-251,618-647; qbm/http/src/qbm/http/headers.cpp:321-326 -->

The HTTP/2 and HTTP/3 clients do not add `Accept-Encoding` or decode `Content-Encoding` responses for you. Set the negotiation header yourself, and decode a response explicitly when your application needs its plaintext body (`Body::uncompress` requires `QB_HAS_COMPRESSION`).
<!-- src: qbm/http/src/qbm/http/2/client.cpp:747-772,1481-1495; qbm/http/src/qbm/http/3/client.cpp:916-937,2137-2148; qbm/http/src/qbm/http/body.h:338-366 -->

For an HTTP/1.1 one-shot or persistent client built with `QB_HAS_COMPRESSION`, assign the **uncompressed** body and set `Content-Encoding: gzip`; the client compresses it once before sending. Do not call `request.body().compress("gzip")` first: that would add a second gzip layer while declaring only one. Without `QB_HAS_COMPRESSION`, these HTTP/1.1 clients remove `Content-Encoding` and send the body unchanged; do not rely on this path to send a precompressed request. For an HTTP/2 or HTTP/3 request, which does not have that HTTP/1.1 client compression step, compress the body yourself (when `QB_HAS_COMPRESSION` is available) before setting its `Content-Encoding`. See [Request and Response bodies](./02-body-deep-dive.md).
<!-- src: qbm/http/src/qbm/http/1.1/http.h:1720-1727; qbm/http/src/qbm/http/1.1/client.cpp:172-185 -->

## One-shot callback client (HTTP/1.1)

The short overloads check TLS truncation. For an explicit `tls_truncation` policy, pass both the timeout and `verify_peer` first.

The callback form is the native non-blocking API. You provide a callable taking `qb::http::async::Reply&&`. Network responses and failures invoke it on the I/O thread; a locally rejected scheme or missing SSL capability invokes it on the calling thread before the helper returns. The request owns the callable until it has been called: a temporary is moved in, one given by name is copied, and `std::ref(callable)` shares yours, to be kept alive until it has been called. A name whose copy may not be the same callable does not compile, and the message says what to write. `std::move(callable)` or `std::ref(callable)` for a type that does not copy, a `std::function`, a `mutable` lambda with a capture or an object whose call operator is not const; `std::ref(callable)` for a polymorphic class that is not `final`, a CRTP base or a class that shares itself.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1750-1773,1863-1881,1931-1936,2049-2051 -->
```cpp
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply&&>, void>
GET(Request request, _Func&& func,
    qb::duration timeout = qb::duration::zero(), bool verify_peer = true);
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply&&>, void>
GET(Request request, _Func&& func, qb::duration timeout, bool verify_peer,
    tls_truncation truncation);
// Same shape for POST, PUT, DEL, HEAD, OPTIONS, PATCH, and the generic REQUEST.
```

```cpp
#include <qbm/http/http.h>
#include <qb/io/uri.h>
#include <qb/io/async.h>

void handle(qb::http::async::Reply&& reply) {
    if (reply.response.status() == qb::http::status::OK) {
        std::cout << reply.response.body().as<std::string_view>() << '\n';
    } else {
        std::cerr << "failed: " << reply.response.status().code() << '\n';
    }
}

int main() {
    qb::io::async::init();  // one event loop per thread

    qb::http::Request req(qb::io::uri("http://api.example.com/data"));
    req.add_header("Accept", "application/json");

    using namespace std::chrono_literals;
    qb::http::GET(std::move(req), &handle, 5s);  // 5-second timeout

    qb::io::async::run();  // drive the loop until the call completes
    return 0;
}
```

Each supported one-shot request creates a heap-allocated session for one request/response and deletes it on completion or disposal — never stack-allocate or manually delete it. The transport selector compares URI schemes case-insensitively; qb-io also resolves default ports for portless mixed-case HTTP(S) URLs. An unsupported scheme is rejected locally with `BAD_REQUEST` (400); HTTPS when SSL is unavailable is rejected locally with `SERVICE_UNAVAILABLE` (503), without creating a session or opening a socket. Those local rejections can invoke a callback before the helper returns; the coroutine overload schedules its continuation normally. Other failures yield 503 when the connection cannot be opened -- `Response::failure` `client_errc::unavailable` whatever failed, a TLS handshake refused included, the cause named in the text: OpenSSL's reason ("certificate verify failed: ...") or the system's error (Huly QB-1284) --, `GATEWAY_TIMEOUT` (504) on timeout, `BAD_REQUEST` (400) when the request cannot be compressed or serialized (an unknown `Content-Encoding`, a raw space or control byte in the URI's query), and `BAD_GATEWAY` (502) when the session is disposed before a complete response — the peer closes early, the response is not HTTP, a read limit is hit. A response delimited by the connection close (no `Content-Length`, no `Transfer-Encoding`) is complete at the peer's clean end of the connection and delivered then: an EOF with no error, and over TLS one that follows the server's `close_notify` (RFC 9112 §8, §9.8) -- qb-io tells a TLS end without it as `qb::io::ssl::error::stream_truncated`, a fatal alert or a record the session refuses as OpenSSL's error, and the client decides on that error alone. Any other end cuts it -- a reset, the event loop's kill of the connection, a TLS close without `close_notify` -- and the answer is `BAD_GATEWAY` (502), its `text/plain` body naming what cut it (`HTTP/1.1 response cut by a connection error: ` and the system's message; Huly QB-1284). A FIN followed by a reset is told as the system tells it: delivered when the end of stream is read first, failed when the reset is -- on macOS the octets, then the reset, never the end of stream: failed; on Windows the octets, then the end of stream, as for a FIN alone: delivered (measured; only a reset ALONE drops what was not read there). A response of any framing a connection error cuts once its head was read is named the same way, and a request a connection error ends before any response is answered `Connection lost: ` and the error's message. Some servers end a close-delimited TLS response without `close_notify`: the overload of every verb that takes a `qb::http::tls_truncation` last, every argument given, called with `tls_truncation::ignore()`, tolerates `stream_truncated` -- and no other error -- and delivers such a response as complete -- whoever can close the TCP connection can then cut the body unseen, which is what RFC 9112 §9.8 guards against; a reset, any other error and the loop's kill still fail it. Every response the client makes itself carries `Response::failure`, a `std::error_code`: the system's error for a connection error (a reset: `std::errc::connection_reset`), a `qb::http::client_errc` otherwise (`refused` 400, `unavailable` 503, `timeout` 504, `body_limit`, `read_cap`, `connection_closed`, `protocol` 502, and on the HTTP/2 and HTTP/3 clients, which set it too, `not_processed`, `stream_reset`, `cancelled`); a response a server sent carries none. `unavailable` and `not_processed` are the only values of an application's request no server processed -- safe to send again, which `qb::http::safe_to_send_again(response.failure)` answers (false for any other value, another category, no failure); on the redirect follower's reply, a chain with an answered hop (`hops` not empty) ends with neither, `connection_closed` and the text naming the hop that failed -- `not_processed` also says that nothing of a response was received on the request's stream: a stream on which a response had begun and which a GOAWAY then places above its identifier fails `connection_closed`, the text saying a response had begun, and one the server refuses then (REFUSED_STREAM, H3_REQUEST_REJECTED) fails `stream_reset`, the code named (HTTP/2 and HTTP/3); every other failure of a request that was written may have been processed (`stream_reset`, `connection_closed`, a connection's error, `timeout`). Three can be of a request not written, each told by its status: `refused` (400), `cancelled`, and `timeout` of a request still queued -- HTTP/1.1 408 queued against 504 written; HTTP/2 and HTTP/3 give 408 for both, so the value alone does not tell them apart there. Test that value to tell the client's 502 from a server's: the body's text is for people, and a system message varies with the platform and, on Windows, the locale. The callback fires exactly once, whatever ends the session.
<!-- src: qbm/http/src/qbm/http/1.1/protocol/client.h:119-257; qbm/http/src/qbm/http/1.1/http.h:1798-1819 -->

For `REQUEST`, set `request.method()` yourself; the verb-named functions set it for you.

## One-shot coroutine client (HTTP/1.1)

Every verb is also overloaded to return an awaiter. These overloads are thin wrappers over the callback API — they allocate no extra thread or event loop, they only bridge the callback into `co_await`. Pass a callable after the request to use a callback. Omit the callable to get an awaiter. Both forms take an optional timeout and peer verification flag.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:2148-2153,2209 -->
```cpp
namespace qb::http {
    [[nodiscard]] async::awaiter<async::Reply>
    GET(Request request, qb::duration timeout = qb::duration::zero(),
        bool verify_peer = true);
    [[nodiscard]] async::awaiter<async::Reply>
    GET(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation);
    // Same shape for REQUEST, POST, PUT, DEL, HEAD, OPTIONS, PATCH.
}
```

From inside a coroutine, the call reads top to bottom — request out, response back, error handling is a plain `if`:

<!-- src: qbm/http/tests/system/coro/coro-client-http1.cpp:331-349 -->
```cpp
#include <qbm/http/http.h>
#include <qb/io/async/coroutine.h>

qb::io::async::task<void> fetch() {
    qb::http::Request req(qb::io::uri("http://api.example.com/data"));
    req.add_header("Accept", "application/json");

    using namespace std::chrono_literals;
    auto reply = co_await qb::http::GET(std::move(req), 5s);

    if (reply.response.status() == qb::http::status::OK) {
        // reply.request is this attempt's snapshot; reply.response is the processed reply.
        handle(reply.response.body().as<std::string_view>());
    }
    co_return;
}
```

To drive a single call from synchronous code, wrap it in `run_sync`:

<!-- src: qbm/http/src/qbm/http/coro.h:292-295 -->
```cpp
#include <qbm/http/http.h>

int main() {
    qb::io::async::init();

    qb::http::Request req(qb::io::uri("http://api.example.com/data"));
    auto reply = qb::http::run_sync(qb::http::GET(std::move(req)));

    if (reply.response.status() == qb::http::status::OK) {
        std::cout << reply.response.body().as<std::string_view>() << '\n';
    }
    return 0;
}
```

To skip TLS verification for a self-signed endpoint, pass the third argument:

<!-- src: qbm/http/src/qbm/http/1.1/http.h:2148-2153,2209 -->
```cpp
auto reply = qb::http::run_sync(
    qb::http::GET(std::move(req), qb::duration::zero(), /*verify_peer=*/false));
```

## Opt-in redirects (HTTP/1.1)

Include `<qbm/http/redirect.h>` explicitly. `RedirectOptions` is required as the final argument; `<qbm/http/http.h>` and the existing overloads continue to perform one attempt. The same opt-in forms exist for `REQUEST`, `GET`, `POST`, `PUT`, `DEL`, `HEAD`, `OPTIONS`, and `PATCH`:

```cpp
namespace qb::http {
    struct RedirectOptions {
        std::size_t max_hops = 5;
        bool allow_cross_origin = false;
        bool ignore_tls_truncation = false; // as the verbs' tls_truncation::ignore(); every hop (Huly QB-1284)
    };

    template <typename Completion>
    requires std::is_invocable_v<std::decay_t<Completion>&, async::RedirectReply&&>
    void GET(Request request, Completion&& complete, qb::duration timeout,
             bool verify_peer, RedirectOptions options); // all five arguments required

    [[nodiscard]] auto GET(Request request, qb::duration timeout,
                           bool verify_peer, RedirectOptions options); // all four required
}
```
<!-- src: qbm/http/src/qbm/http/redirect.h:26-44,255-264 -->

`ignore_tls_truncation` follows every hop, another origin included (with `allow_cross_origin`), exactly as `verify_peer` does: a caller that gives up the truncation check for a server gives it up for whatever origin that server redirects to (Huly QB-1284).

From inside a coroutine:

```cpp
#include <chrono>
#include <qbm/http/redirect.h>

auto reply = co_await qb::http::GET(
    qb::http::Request{qb::io::uri{"https://example.test/start"}},
    std::chrono::seconds{5}, true, qb::http::RedirectOptions{});
```

The callback takes `qb::http::async::RedirectReply&&` and is kept until it has been called: a temporary is moved in, one given by name is copied, whatever its class, `std::ref(callable)` shares the caller's object and `std::move(callable)` gives it. Final callback delivery is deferred until after the previous session's dispatch, including locally completed attempts. The coroutine form yields `async::RedirectReply`; destroying its awaiter prevents later attempts but does not cancel a session already started. Keep the originating listener running until completion: clearing or destroying it drops queued callbacks without invoking them and releases their captures. Exceptions from the final callback are contained by the listener's deferred drain.

Before the first reply, setup exceptions propagate to the caller. A recoverable preparation or startup exception on a later hop returns the preceding completed reply. Startup ownership is guarded, including a session that deletes itself during an inline completion. This is not a general resource-exhaustion guarantee: failure to enqueue deferred work remains fatal at the existing noexcept callback boundary.
<!-- src: qbm/http/src/qbm/http/redirect.h:98-181,193-219; qb/src/qb/io/async/listener.h:1082-1142,1441-1464,1907-1921 -->

`RedirectReply` derives from the unchanged `async::Reply` and adds `std::vector<Reply> hops`. Its inherited `request` and `response` are the terminal exchange. `hops` contains each exchange actually followed, in order, without repeating the terminal one; after at least one followed hop, `hops.front().request` is the first attempt's snapshot. Every snapshot has the legacy preparation state: it may include automatic headers and a compressed request body. It is not a pristine pre-preparation input copy.

| Policy | Behavior |
|---|---|
| Followable response | 301, 302, 303, 307 or 308 with exactly one usable Location value |
| Hop cap | `max_hops=5` allows five followed hops after the initial attempt; zero follows none. At the cap, the last reply is returned, including its 3xx; no synthetic 508 |
| Origin | Same-origin by default. `allow_cross_origin=true` permits a new origin and removes Authorization, Proxy-Authorization, Cookie, Origin and Referer, and clears the parsed cookie jar. Removed credentials are not restored on a later return hop |
| Downgrade | HTTPS to HTTP stops the chain, even with cross-origin enabled |
| Method and content | 301/302 turn POST into GET and drop content. 303 drops content and uses GET, except HEAD remains HEAD. 307/308 preserve method and logical body |
| Timeout | The supplied connect/inactivity timeout applies separately to every attempt; zero disables it. It is not a whole-chain deadline |

<!-- src: qbm/http/src/qbm/http/detail/redirect.cpp:233-270; qbm/http/src/qbm/http/redirect.h:147-169,193-219 -->

Location resolution preserves encoded octets, repeated/trailing slashes and an explicitly empty query. A relative Location is resolved against the preceding attempt. An absent fragment inherits the prior fragment; an explicit empty `#` clears it, and fragments stay out of the wire target. Missing or multiple Location values, invalid syntax or percent escapes, userinfo, scoped IPv6 and IPvFuture are not followed. A single empty Location is an empty URI reference and is still bounded by the hop cap. A forbidden target or next-attempt preparation failure returns the last completed reply through the usual one-shot response processing.

Each attempt receives a fresh copy of the logical request body, so replay does not compress an already-compressed snapshot. Body-dropping rewrites clear trailers and body/framing metadata; preserved-body rewrites recalculate Content-Length, and Host is rebuilt for the destination. Cross-origin permission can therefore also permit replaying a retained body to the new origin.

History retains complete request and response bodies. The cap bounds followed hops, not retained bytes: storage grows with actual followed exchanges rather than being reserved up front from `max_hops`. A very large cap permits a correspondingly large history.
<!-- src: qbm/http/src/qbm/http/redirect.h:26-44,147-169,193-219; qbm/http/src/qbm/http/origin.h:28-66,146-192; qbm/http/src/qbm/http/detail/redirect.cpp:64-112,123-151,161-229,233-270 -->

## Persistent client capability matrix

HTTP/1.1 `get_stats()` counts a response with a nonempty `failure` as failed. A 502 from the server with no client failure counts as successful.

**Callback batches with `push_requests`.** The return value and the callback answer different questions. Never resubmit the batch because the call returned `false`. Read each response at its request's index.

A member refused by the pending request limit gets a 503 and makes the call return `false`. Other members can still run. A validation error alone does not make the call return `false`. With a callback, the call otherwise returns `true` and an empty batch produces an empty vector. The callback runs once in request order, even after a limit refusal. For an empty or fully refused batch it can run inside the call or on the client's turn of the loop.

One exception applies during destruction. A push made inside the answer to a push the destructor refused returns `false` without calling its callback, even for an empty batch. Without a callback, a nonempty batch returns `false` and queues nothing, and an empty one returns `true`.

If the client is gone when you first await `push_requests`, each request gets a 503 with `client_errc::unavailable` at its original index.

The three persistent clients share the connect / `push_request` / `push_requests` shape but differ in transport, gating, and a few protocol-specific knobs:

| Capability | `http1::Client` | `http2::Client` | `http3::Client` |
|---|---|---|---|
| Compile gate | none¹ | `QB_HAS_SSL` | `QBM_HTTP_HAS_HTTP3` |
| Transport (ALPN) | TCP / TLS | TLS only (`h2`) | QUIC (`h3`) |
| Base URI scheme | `http://` or `https://` | `https://` only | `https://` only |
| Concurrency | one active request, rest queued | multiplexed streams | multiplexed streams |
| `set_max_concurrent_streams` | — | ✓ (default 100) | ✓ (default 100) |
| `set_max_pending_requests` | ✓ | ✓ | ✓ (default 10000) |
| `push_request_with_id` / `cancel_request` | — | — | ✓ |
| `set_max_body_size` | ✓ (default 100 MiB, 0 = none) | ✓ (default 100 MiB, 0 = none) | ✓ (default 64 MiB, 0 = none) |
| `set_auto_reconnect` | ✓ (default true) | ✓ (default true) | ✓ (default true) |
| `enable_auto_reconnect(RetryPolicy)` — backoff, cap, `on_retry` | — (immediate) | ✓ | — (immediate) |
| Connect / request timeout | 30s / 60s | 30s / 60s | 30s / 60s |
| `set_verify_peer` default | true | true | true |

¹ HTTP/1.1 itself needs no gate; only `https://` base URIs require `QB_HAS_SSL`.

## Persistent HTTP/1.1 client (`qb::http1::Client`)

When you make many requests to the *same origin*, the one-shot helpers reconnect every time. The persistent client keeps one TCP/TLS connection open, sends one active request at a time (queuing the rest), preserves batch order, and reconnects only when it is safe to do so.

The client must be owned by a `std::shared_ptr` — use `qb::http1::make_client`. Late transport completions cannot access a destroyed client. A client destroyed directly from its own callback is undefined behaviour, as in 3.3.0: let the callback own the last reference, or call `disconnect()` and destroy the client once the callback has returned. A Debug build of the module stops there and says so (Huly QB-1363). Destruction and an explicit `disconnect()` both report a pending connect's cancelled attempt to its observers, once: each hears `false`. A client with no shared owner cannot connect: its `connect()` returns `false`, and its callback hears `false`, once, inside the call.

<!-- src: qbm/http/src/qbm/http/1.1/client.h:126-228,262,280,285,311-317,353,410,423,429,567,574 -->
```cpp
namespace qb::http1 {
    std::shared_ptr<Client> make_client(std::string const& base_uri);
    std::shared_ptr<Client> make_client(qb::io::uri const& uri);

    class Client {
        // Connect (callback or coroutine).
        bool connect(ConnectionCallback callback);
        [[nodiscard]] qb::http::async::awaiter<ConnectResult> connect();
        void disconnect();

        // Single request (callback or coroutine).
        bool push_request(qb::http::Request request, ResponseCallback callback);
        [[nodiscard]] qb::http::async::awaiter<qb::http::Response>
            push_request(qb::http::Request request);

        // Ordered batch (callback or coroutine).
        bool push_requests(std::vector<qb::http::Request> requests,
                           BatchResponseCallback callback);
        [[nodiscard]] qb::http::async::awaiter<std::vector<qb::http::Response>>
            push_requests(std::vector<qb::http::Request> requests);

        void set_connect_timeout(qb::duration value) noexcept;  // default 30s
        void set_request_timeout(qb::duration value) noexcept;  // default 60s
        void set_auto_reconnect(bool value) noexcept;           // default true
        void set_max_pending_requests(std::size_t value) noexcept; // default 1024
        void set_ignore_tls_truncation(bool value) noexcept;       // default false
        [[nodiscard]] bool is_connected() const noexcept;
        [[nodiscard]] bool is_connecting() const noexcept;
        [[nodiscard]] std::tuple<std::uint64_t, std::uint64_t, std::uint64_t> get_stats() const noexcept;
        [[nodiscard]] std::size_t get_active_request_count() const noexcept;
        void set_verify_peer(bool value) noexcept;              // default true
        void set_max_body_size(std::size_t value) noexcept;     // default 100 MiB; 0 = none
        [[nodiscard]] std::size_t max_body_size() const noexcept;
    };
}
```

A typical coroutine flow — connect once, then fire requests against the same connection:

<!-- src: qbm/http/tests/system/http1/http1-client.cpp:816-827 -->
```cpp
#include <qbm/http/http.h>

auto client = qb::http1::make_client("http://api.example.com");

auto connected = qb::http::run_sync(client->connect());
if (!connected) {               // ConnectResult is bool-convertible
    std::cerr << connected.error_message << '\n';
    return;
}

qb::http::Request req(qb::io::uri("/items/42"));  // relative URI -> rewritten against base
auto response = qb::http::run_sync(client->push_request(std::move(req)));
```

Notes specific to the persistent HTTP/1.1 client:

- **Same-origin only.** A request whose absolute URI origin differs from the base URI is rejected with a `400` response. Relative request URIs are rewritten against the base origin.
- **Lazy connect.** You can `push_request` before `connect` completes; requests queue and flush once the connection is up.
- **Connection reuse.** A server-side connection counter shows whether two requests share a connection. `get_stats()` counts total, successful and failed requests.
- **Octets no request asked for** (Huly QB-1471). What the server writes behind a complete response, or on an idle connection, answers nothing (RFC 9112 §6.3, §9.2): the connection is retired, and `response.keep_alive` is false when they were read with a response. The next request was not written: it goes over a new connection, once, with its callback, its deadline and its place in the queue, or fails `client_errc::unavailable` with automatic reconnection off. Ends of line and TLS session tickets change nothing. The first request of a connection has no response before it: what the server writes as it accepts the connection, a `503` for instance, is its answer, and that connection is not kept. So each connection opened for a request answers one at least, and a server that writes on every connection draws no endless series of them. A response that arrives after the next request has begun to leave cannot be told from its answer. <!-- src: qbm/http/src/qbm/http/1.1/client.cpp:100-121,224-225,1009-1037 -->
- **TLS.** `https://` base URIs require `QB_HAS_SSL`.
- **A response delimited by the connection close** (no `Content-Length`, no `Transfer-Encoding`) completes at the peer's clean end of the connection alone -- an EOF with no error, and over TLS after the server's `close_notify`; a reset, the event loop's kill of the connection or a TLS close without `close_notify` fails the request with `502`, its body naming what cut it (Huly QB-1284). Such a response never keeps its connection. `set_ignore_tls_truncation(true)` gives up the truncation check alone, for a server that ends such a response without `close_notify` (off by default; a reset or an error still fails it), and a request a connection error ends with no cut to name fails `Connection lost: ` and the error's message. Each such response carries its `Response::failure`, as the one-shot verbs' do. A request queued behind the active one was never written: with automatic reconnection (the default), it waits for the next connection. If that attempt fails, the request gets `503`. Its own deadline can expire first (`408`). With `set_auto_reconnect(false)`, a queued request gets `503` and `client_errc::unavailable` when the connection ends. <!-- src: qbm/http/src/qbm/http/1.1/client.cpp:276-297,1425,1462-1468 -->

### Reentry from a response or failure callback

A closing response marks the client disconnected **before** its callback runs. The active response is delivered once; the queued remainder follows the normal reconnect policy, settled inside that close -- a connection asked for it with automatic reconnection on, each request failed with 503 with it off -- while the connection still reads retired, so a `connect()` awaited from one of those callbacks is answered at once (Huly QB-1246). A timeout or a lost connection, which keeps the queued remainder for automatic reconnection, settles it the same way, inside the close once the failed request's callback has run: a callback that turns automatic reconnection off -- a policy that gives up -- has it failed there, with 503 (Huly QB-1246). On disconnect, connect failure, or timeout, the old request and connect-callback cohort is detached before its notifications. A response a bound cut -- the body limit, qb-io's read cap -- fails the same way: its callback runs once the connection is retired, so a request it pushes is sent on a new connection -- or, with automatic reconnection off, refused at once with 503, as any work a disconnected client is given. Until 3.4 that one callback ran first, while the client still read connected: the request next in line -- one the callback pushed, or one already queued behind the cut one -- was written to the connection being closed and failed with it, 502 "Connection closed", whatever the reconnection policy (Huly QB-1248). A request submitted by one of those callbacks belongs to the next cycle and cannot be consumed by the old failure loop. Batch order, callback counts, and existing pending-request deadlines are preserved.

An HTTP/1.1 request now has one timeout from admission through the final response. A request that waited in the queue has that much less time for its answer. Expiry returns 408 while queued and 504 once sent.

An HTTP/1.1 connect timeout starts when the client accepts the attempt. It includes the wait for a previous close. Callbacks joining that attempt share its deadline.

If a callback requests `connect()`, the new attempt is accepted but starts only after the old callbacks and protocol/I/O dispatch have unwound. `is_connecting()` can therefore be true while `is_connected()` remains false. Work queued behind this explicit intent is admitted even with `set_auto_reconnect(false)`; without such an intent, a disconnected client with automatic reconnect disabled still rejects work with 503. A direct `disconnect()` outside callback dispatch releases the retired connection before returning. Callback exceptions remain contained, so one throwing old callback does not prevent the remaining old notifications.
<!-- src: qbm/http/src/qbm/http/1.1/client.cpp:419-439,497-552,581-598,952-971,1276-1322,1326-1360,1457-1553 -->

## Persistent HTTP/2 client (`qb::http2::Client`)

HTTP/2 is TLS-only with ALPN. The client advertises only `h2` and fails the connection if ALPN does not negotiate it — plaintext `h2c` is not supported, so `qb::http2::Client` requires `QB_HAS_SSL` and an `https://` base URI. It multiplexes concurrent requests over a single connection and preserves batch order.

A stream reset locally by the protocol is retired before its error callback runs. The
callback can cancel that same stream again or enqueue another request without a duplicate
notification or a reference to the retired stream.

Like every persistent client, it is non-copyable, non-movable, and must be owned by a `shared_ptr` via `qb::http2::make_client`.

<!-- src: qbm/http/src/qbm/http/2/client.h:109-113,497-676,726-751,1025,1032 -->
```cpp
namespace qb::http2 {
    struct ConnectResult {
        bool        ok{false};
        std::string error_message;
        explicit operator bool() const noexcept;
    };

    class Client {
        bool connect(ConnectionCallback callback);  // pass nullptr for fire-and-forget
        [[nodiscard]] qb::http::async::awaiter<ConnectResult> connect();
        void disconnect();

        bool push_request(qb::http::Request request, ResponseCallback callback);
        [[nodiscard]] qb::http::async::awaiter<qb::http::Response>
            push_request(qb::http::Request request);

        bool push_requests(std::vector<qb::http::Request> requests,
                           BatchResponseCallback callback);
        [[nodiscard]] qb::http::async::awaiter<std::vector<qb::http::Response>>
            push_requests(std::vector<qb::http::Request> requests);

        void set_connect_timeout(qb::duration timeout) noexcept; // default 30s
        void set_request_timeout(qb::duration value) noexcept; // default 60s
        void set_max_concurrent_streams(size_t max_streams);   // default 100
        void set_auto_reconnect(bool enable);                  // default true
        void enable_auto_reconnect(RetryPolicy policy = {}) noexcept;  // the backoff of the run
        void disable_auto_reconnect() noexcept;
        [[nodiscard]] bool is_reconnecting() const noexcept;
        [[nodiscard]] int  reconnect_attempts() const noexcept;
        void set_verify_peer(bool value) noexcept;             // default true
        void set_max_body_size(std::size_t value) noexcept;    // default 100 MiB; 0 = none
        [[nodiscard]] std::size_t max_body_size() const noexcept;
    };

    std::shared_ptr<Client> make_client(const std::string& base_uri);
}
```

The coroutine form connects lazily — `push_request` establishes the connection on first use, so you can `co_await` without calling `connect()` first:

<!-- src: qbm/http/tests/system/http2/http2-client-coro.cpp:214-218 -->
```cpp
auto response = qb::http::run_sync([]() -> qb::io::async::task<qb::http::Response> {
    auto client = qb::http2::make_client("https://api.example.com");
    qb::http::Request request{qb::io::uri("https://api.example.com/data")};
    co_return co_await client->push_request(std::move(request));
}());
```

Two cautions unique to the HTTP/2 client:

- **`connect(nullptr)` for fire-and-forget.** The callback `connect` has no default-argument overload, so the coroutine `connect()` stays unambiguous. Call `connect(nullptr)` when you do not need a connection callback.

  <!-- src: qbm/http/tests/system/http2/http2-client.cpp:539-543 -->
  ```cpp
  http2_client->connect(nullptr);  // queue requests now, flush on handshake
  ```

- **Same-origin only.** Cross-origin requests are rejected with `400 Bad Request` and the body `"HTTP/2 persistent client only accepts same-origin requests"`; a non-`https` request URI is rejected with `"HTTP/2 request URI must use https"`.

### Reconnection is a run with a backoff

A connection loss fails every outstanding request with a `503` whose body says why (`"Connection lost"`, `"Connection closed"`, `"Connection failed: ..."`), once. What the failure callbacks push back — the retry pattern — is what the automatic reconnection reconnects for. Bound that retry, by a count of attempts or by a deadline: a push made while the client is being destroyed is answered inside the push with a `503` (the destruction contract, below), and one pushed again from inside that answer is refused by the return value alone: a callback that pushes its request back every time it fails ends at its second push there (3.3.0 queued such a push, and destroyed it unanswered). In ordinary operation an unbounded retry spins, one push a loop turn. The reconnection itself is a **run** shaped by a `qb::http::RetryPolicy` (`qb::http2::RetryPolicy` is the same type, and so is `qb::redis::RetryPolicy`: all three are qb-io's `qb::io::reconnect_policy`): attempt 1 at once, attempt 2 after `initial_delay`, every further one after a wait multiplied by `multiplier` up to `max_delay`, each wait jittered by up to a quarter either way, `on_retry(attempt, next_delay)` told before each wait how many attempts have failed. `max_attempts` bounds the run: exhausted, the waiting requests get `503` with the body `"Reconnection attempts exhausted (N)"` and the client stays down until the next `connect()` — explicit, or the auto-connect of a request pushed afterwards — which starts a fresh run. A connection that comes up ends the run and resets its count, as do an explicit `connect()` and an explicit `disconnect()` — which also cancels the scheduled attempt and starts no run: the user asked out, the outstanding work fails with `"Connection closed"`, and only a request pushed afterwards (from that verdict's callback included) connects again, on its own, exactly as on the HTTP/1.1 client.

<!-- src: qbm/http/src/qbm/http/retry_policy.h:25; qbm/http/src/qbm/http/2/client.h:716-746 -->
```cpp
client->enable_auto_reconnect(qb::http2::RetryPolicy{}
                                  .with_initial_delay(100ms)   // before attempt 2; attempt 1 is immediate
                                  .with_multiplier(2.0)
                                  .with_max_delay(10s)
                                  .with_jitter(true)           // +-25 % on every wait
                                  .with_max_attempts(8)        // then "Reconnection attempts exhausted (8)"
                                  .with_on_retry([](int failed, qb::duration next) { /* log it */ }));
```

Two things the run guarantees, and that a hand-rolled retry cannot: every attempt fires from the client's own timer after the transport that dropped has been disposed — never from inside the handler that saw the failure — and a request pushed from a failure callback **queues** behind the scheduled attempt instead of connecting on its own. So do not call `connect()` from a failure callback to "retry faster": it resets the run (an explicit `connect()` is a fresh intent) and hands you back the immediate, unbounded reconnection the policy exists to replace. `set_auto_reconnect(false)` / `disable_auto_reconnect()` disarm the run (a scheduled attempt still fires); with it disarmed a push from a failure callback connects at once, as it always did. `is_reconnecting()` and `reconnect_attempts()` are the observable state.

For HPACK, streams, flow control, and GOAWAY handling, see [HTTP/2 protocol specifics](./17-http2-protocol.md).

## Persistent HTTP/3 client (`qb::http3::Client`)

HTTP/3 runs over QUIC. The entire `qb::http3` slice is compile-time gated behind `QBM_HTTP_HAS_HTTP3` — including its header — so guard any HTTP/3 code with that macro. Only ALPN `h3` is accepted, the base URI must be `https`, and (as with HTTP/2) requests must be same-origin.

<!-- src: qbm/http/src/qbm/http/3/client.h:159-163,492-501,537-582,584-622,888 -->
```cpp
#ifdef QBM_HTTP_HAS_HTTP3
namespace qb::http3 {
    class Client {
        bool connect(ConnectionCallback callback);
        [[nodiscard]] qb::http::async::awaiter<ConnectResult> connect();
        void disconnect();

        bool push_request(qb::http::Request request, ResponseCallback callback);
        [[nodiscard]] request_id push_request_with_id(qb::http::Request request,
                                                      ResponseCallback callback);
        bool cancel_request(request_id id,
                            std::string const& reason = "HTTP/3 request cancelled");
        bool push_requests(std::vector<qb::http::Request> requests, BatchResponseCallback callback);
        [[nodiscard]] qb::http::async::awaiter<qb::http::Response>
            push_request(qb::http::Request request);
        [[nodiscard]] qb::http::async::awaiter<std::vector<qb::http::Response>>
            push_requests(std::vector<qb::http::Request> requests);

        void set_max_concurrent_streams(std::size_t value) noexcept;  // default 100
        void set_max_pending_requests(std::size_t value) noexcept;    // default 10000
        void set_auto_reconnect(bool value) noexcept;                 // default true
        void set_max_body_size(std::size_t value) noexcept;           // default 64 MiB
        [[nodiscard]] std::size_t max_body_size() const noexcept;
        [[nodiscard]] std::size_t max_http3_body_size() const noexcept;
        void set_connect_timeout(qb::duration value) noexcept;        // default 30s
        void set_request_timeout(qb::duration value) noexcept;        // default 60s
        void set_verify_peer(bool value) noexcept;                    // default true
    };

    std::shared_ptr<Client> make_client(std::string const& base_uri);
}
#endif
```

The callback form, run-to-completion driven by the event loop:

<!-- src: qbm/http/tests/system/http3/http3-loopback.cpp:250-259 -->
```cpp
#ifdef QBM_HTTP_HAS_HTTP3
auto client = qb::http3::make_client("https://127.0.0.1:31943");
client->set_verify_peer(false);  // self-signed local endpoint; default is true

qb::http::Request request{qb::io::uri("/resource")};  // relative -> rewritten against base
client->push_request(std::move(request), [&](qb::http::Response res) {
    // runs on the I/O thread
});
// ... drive qb::io::async::run() ...
client->disconnect();
#endif
```

And the coroutine form with lazy connect:

<!-- src: qbm/http/tests/system/http3/http3-loopback.cpp:1308-1311 -->
```cpp
auto client = qb::http3::make_client("https://127.0.0.1:31992");
client->set_verify_peer(false);  // self-signed local endpoint; default is true
auto response = qb::http::run_sync(
    client->push_request(qb::http::Request{qb::io::uri("/h3-only")}));
```

The HTTP/3 client adds two capabilities the others lack:

- **`push_request_with_id` / `cancel_request`** — submit a request and keep a `request_id` so you can cancel it later. A cancelled request completes with a `CLIENT_CLOSED_REQUEST` response.
- **`set_max_body_size`** — caps the reassembled response body (default 64 MiB); a larger response resets the stream instead of buffering unbounded data.

Request callbacks always run exactly once: on success with the server `Response`, or with a synthesized error (`SERVICE_UNAVAILABLE` on shutdown/disconnect, `REQUEST_TIMEOUT` on timeout, `BAD_GATEWAY` on stream close, `CLIENT_CLOSED_REQUEST` on cancel). A null callback is rejected — `push_request` returns `false` and `push_request_with_id` returns `0`. A request the pending-request cap refuses gets its `503` through the callback and `push_request` returns `false`; `push_requests` returns `false` when the cap refused at least one member — the HTTP/1.1 and HTTP/2 clients answer the same.

For the QUIC transport and the dual-stack (h2 + h3) server, see [HTTP/3 protocol](./19-http3-protocol.md).

## A client kept in static storage, at process exit

`exit()` -- and the return from `main` -- destroys the main thread's thread-locals before the objects with static
storage, and the event loop of qb-io (`listener::current`) is a thread-local. A client held by a `static`
`std::shared_ptr`, or a WebSocket client declared `static`, is therefore destroyed after the loop it ran on, where
nothing can be registered, armed or resumed any more: a request for the loop there stops the process on a line that
names it (qb's [coroutines](https://github.com/isndev/qb/blob/main/readme/3_qb_io/coroutines.md) page, "What outlives
a thread's listener"). The HTTP/1.1, HTTP/2 and HTTP/3 clients, the one-shot verbs and the WebSocket clients end
without asking for it (Huly QB-1246).

The three persistent clients -- `qb::http1::Client`, `qb::http2::Client`, `qb::http3::Client` -- are destroyed under
one contract, at process exit as anywhere else:

- **Every request in flight or queued hears once**, with `503` and the client's own text: "Connection closed"
  (HTTP/1.1), "Client destroyed" (HTTP/2), "HTTP/3 client destroyed" (HTTP/3).
- **Every `connect()` still waiting hears `false`, once.**
- **A request pushed from one of those callbacks is answered inside the push**, with `503`, alone or in a batch:
  nothing queued, no connection started for it and no deadline armed -- whatever `set_request_timeout()` such a
  callback calls. On HTTP/1.1 and HTTP/3 a request pushed from inside *that* answer is refused by the return value
  alone (the paragraph below).
- **A `connect()` called from one of those callbacks is refused by its return value alone**: it returns `false`, and
  its callback is never called.
- **What one of those callbacks throws is logged -- where the build has a logger -- and goes no further**: the callbacks after it still run.
- **The connection is closed with the client.**

The others end this way:

- **The one-shot verbs.** The session of a request in flight is the loop's, and goes with it -- when the process exits
  and when the thread that sent the request ends: its connection is closed and its callback is released WITHOUT being
  run. It is the one case where a one-shot callback never hears.
- **The WebSocket clients** (`ws::Client`, a class of your own over `ws::WebSocket`, `ws::coro_client`). The transport
  is closed with the client, with no Close frame, and a destructor says nothing: no `disconnected`, no `closed`, no
  `error`. A `disconnect()` before the exit ends the same way; its `disconnected` event comes from the loop, so it is
  heard when a pass of the loop follows the call and never when the process ends first.
- **A coroutine parked on a client** -- on `push_request()`, on a one-shot `GET`, on `ws.receive()` -- is destroyed
  with the loop, before the client: it is not resumed, and the client's destructor finds nobody to complete.

The peer of each connection reads a clean end of stream when the client had read everything the peer sent; closed
with bytes of its peer still unread, a TCP connection is reset, here as anywhere.

The callbacks a destructor runs are your code running after the loop: they must ask nothing of it -- no
`qb::io::async::callback`, no coroutine, no new client. Pushing the request again from there, the retry pattern, is
answered inside the push with a `503` and arms nothing. A request pushed from inside *that* answer is refused by the
return value alone -- `push_request()` returns `false` and its callback is never called --, on the three clients: a
callback that pushes the request again every time it fails ends at its second push.
Two ends are qb-io's rule, not this module's. `exit()` called from the callback of a response leaves an HTTP client
alive: the dispatch that called the callback holds the client and never unwinds, so only the static pointer is
destroyed and the connection is closed by the end of the process. A WebSocket client, which nothing shares, is
destroyed even then. And `exit()` called from a coroutine makes the thread's scheduler abandon the coroutines it owns
and say so on one line of stderr.
<!-- src: qbm/http/src/qbm/http/1.1/client.cpp (Client::~Client, Client::disconnect, Client::push_request); qbm/http/src/qbm/http/2/client.cpp (Client::~Client, Client::push_request); qbm/http/src/qbm/http/3/client.cpp (Client::~Client, Client::admit_request); qbm/http/src/qbm/http/detail/client_callback.h (contained, notify); qbm/http/src/qbm/http/1.1/http.h (async::session, on_loop_teardown) -->

## Pitfalls

- **A `qb::duration` timeout of zero means "no timeout," not "fail now."** Always pass an explicit duration when you need a deadline, e.g. `5s`. Leaving the default `qb::duration::zero()` lets a stalled call wait indefinitely.
- **`connect()` returning `false` means nothing started.** A client with no shared owner is told so through the callback too, once, inside the call: `false`, on an HTTP/1.1 or HTTP/2 client always, on an HTTP/3 client whose attempt cannot start. A client being destroyed refuses by the return value alone: the callback is never called. With an owner, an HTTP/3 attempt that cannot start -- a name that resolves to no address (one with AAAA records only, for a URI that names it: the family is IPv4), a UDP socket that cannot be opened or bound, an address the network refuses at once -- is a connection that failed: `connect()` returns `true` and the callback hears `false` on a later turn of the loop, as on the two other clients. Given a callback, every other `connect()` returns `true` and the callback hears the outcome -- at once only when the client is already connected. Given none, `connect(nullptr)` returns `true` the same way, with one exception: the HTTP/1.1 client returns `false` for it while an attempt is already under way, as there is nothing to queue. So a callback that dials again on `false` is never called from inside the `connect()` it makes, on a client a `std::shared_ptr` owns; bound its attempts all the same. The coroutine `connect()` is the one form that does not wait for a close: awaited from a callback of one, on any of the three clients, it completes `false` without waiting for an attempt ("... connection is closing") -- an answer the client gives by itself, heard on its turn of the loop, which a `run_sync()` runs --, since what it would wait for is, after most of them, heard only once that callback returns -- a `run_sync()` of it there blocked, or got a connection the close then ended; after the others it got the next attempt's outcome, and one rule now covers them all. A coroutine another loop resumes there -- the pump of a `run_sync()` nested in such a callback -- is answered the same: the rule reads what the client is doing, not who awaits. The coroutine `push_request()` and `push_requests()` are answered the same way on the three clients: awaited from a callback of a close they complete `503` without waiting for a connection ("... connection is closing"). A close is, on the three clients, every close and every failure of a connection or an attempt -- `disconnect()`, a response or a read that ends its connection, a connection lost or closed by the server, an error GOAWAY or the end of a graceful GOAWAY's drain on HTTP/2, an attempt that failed or timed out.
- **Bound every retry, and space the attempts.** A callback that pushes its request back at once at every failure is a retry with no bound and no delay. Give it a count of attempts or a deadline, and a delay between two (a timer, a backoff). On a client of any protocol built without `make_client()` (no shared owner), a request the client refuses at once is answered inside the push, so such a callback is called from inside its own push, one frame deeper each time, until the stack overflows. On a client `make_client()` built it is not called from inside its own push (next item), but it spins: one push a loop turn for as long as what refuses the request lasts.
- **One queue of answers, heard on the client's turn.** Each of the three clients keeps the answers it owes in one queue, oldest first, heard by its own turn of the loop and by its destructor. An answer the client gives by itself -- a refusal known at once (another origin, the pending bound, a target that cannot be sent, a request that cannot be written or submitted, one the connection cannot take on HTTP/2, no connection with automatic reconnection off on HTTP/1.1, a `disconnect()` under way or a server's GOAWAY on HTTP/3, a batch whose members are all refused), `connect()` on a client that is connected, an empty batch, a cancellation on HTTP/3, a coroutine push completed at once, the `false` of a coroutine `connect()` awaited during a close, what a `disconnect()` the program calls ends (the requests it fails, the `connect()` it gives up), what a connection lost under a push's own submission ends on HTTP/3 -- is given inside the call only when no callback of this client is on the stack and nothing is owed; otherwise it joins the queue. An answer the loop brings -- a response, a timeout, a failure, a close -- is given directly when nothing is owed, and joins the queue behind what is. A turn hears what was owed as it started; what those callbacks push waits for the next turn. A callback that pushes its request back at every failure is therefore called once a loop turn, never from inside its own push. The rule is each client's own: a callback of one client that pushes to another gets that other's refusal inside the push. Every answer is heard exactly once, in the order the client came to owe it, and from the destructor when no turn comes: it hears what is still owed first, in order, and an answer that comes meanwhile takes its place behind what is owed, whether the loop brings it -- a callback the destructor runs ran the loop -- or the client gives it by itself -- such a callback called `disconnect()`. A request has one outcome: its answer, or the exception that left its own push before any answer, never both -- on HTTP/2 and HTTP/3 a push lets through what the callback of another request throws when the push answers it on its way, and on HTTP/3 what cuts its submission short: it takes back what it was pushing, still sends what waited behind the request whose callback threw, then lets the exception go on; the HTTP/1.1 client logs what a callback throws. What a callback the loop brought throws -- a response, a failure, a timeout, a close -- is contained by the three clients, logged where the build has a logger (*A callback should not throw*, below), and costs nothing else: the other requests are answered, the connection stays. With callbacks that run no loop turn of their own, no callback of a client is called inside another one of the same client: nesting is exactly one outside the destructor, which answers inside the push a request pushed from a callback it runs. A callback that runs the loop -- `qb::io::async::run()`, `run_once()`, `run_until()`, `run_sync()` -- receives inside that loop whatever the client owes, its own refusals included: one that pushes a refused request back and then runs the loop recurses once per refusal. To relaunch without nesting, push back and return. No request leaves a timer armed behind it: on the HTTP/1.1 and HTTP/3 clients each owns the timer of its timeout, and its answer -- a response, a refusal, a failure, a close -- stops it first; the HTTP/2 client arms one timeout, for the nearest deadline of what it still holds. The coroutine `push_request()` and `push_requests()` awaited from a callback of a close complete `503` on the three clients ("... connection is closing") without waiting for a connection -- what they would queue waits for one that cannot start before that callback returns --, as an answer the client gives by itself: the loop turn of a `run_sync()` hears it.
- **A callback should not throw.** What a callback throws when the loop brought it -- a response, a failure, a timeout, a close, the hook of a retry policy -- is contained by the client, on the three clients: the other requests are answered, the close runs to its end, the reconnection is asked, the connection and the process live. It is logged at WARN ("exception escaped an HTTP/2 client callback; contained", then what it says) where the build has a logger: with `QB_WITH_LOGGING`, the default, in qb's log -- `./qb.1.log`, or the file `qb::io::log::init()` names -- unless `qb::io::log::setLevel()` raised the level past WARN; with `QB_STDOUT_LOGGING` in its place, on the standard output; a build with neither writes nothing. Nothing else hears it. On all three clients, `disconnect()` logs callback exceptions and continues delivering the remaining answers. What a callback throws on HTTP/2 or HTTP/3 under a push that answers another request on its way or under `cancel_request()` on HTTP/3 still reaches the caller. A push sends what waited behind the request whose callback threw, a cancellation resets its stream and submits what waited for it. The first exception is the one that goes on: what one more callback throws under the same call is dropped. A push that throws has that exception for its one outcome: what it was pushing is taken back and, from there on, never answered, wherever it had got to -- still queued, sent (its stream is reset, with `RST_STREAM(CANCEL)` on HTTP/2 and `H3_REQUEST_CANCELLED` on HTTP/3, which frees it for what waits; a response that still comes is dropped), or refused with that answer not yet heard (Huly QB-1246: on HTTP/2 the same exception stalled a queue or ended the process, by the frame that carried the answer).
- **Never stack-allocate a persistent client.** `qb::http1::Client`, `qb::http2::Client`, and `qb::http3::Client` all rely on `enable_shared_from_this`; construct them with `make_client` and hold the `shared_ptr`. A stack instance corrupts the `weak_from_this()` captures in their timers and callbacks.
- **Do not drive a client or its awaiters across threads.** The whole client surface is single-thread-per-listener. Every `push`, `connect`, `cancel`, awaiter resumption, and callback runs on the I/O thread that owns the transport.
- **One-shot sessions delete themselves.** The free-function HTTP/1.1 sessions are heap-allocated and self-deleting. Never `delete` the result or capture a pointer to one.
- **HTTP/2 callback `connect` needs an explicit argument.** Write `connect(nullptr)` for fire-and-forget — there is no zero-argument callback overload, by design, so the coroutine `connect()` resolves unambiguously.
- **Persistent clients are same-origin.** A cross-origin request is rejected with `400`, not silently re-pointed. Build a separate client per origin, or use the one-shot helpers for ad-hoc cross-origin calls.
- **A request field that cannot be sent refuses its request.** A field HTTP/1.1 cannot write -- a name that is not a token, a value with CR, LF, NUL, another control byte but HTAB, or DEL, either past its length bound -- refuses its request on the three clients, in its header section or its `trailers()`: `400`, "HTTP/2 request header field `x-probe` cannot be sent: its value carries LF". So does a field of `trailers()` a trailer section must not carry (`content-length`, `host`, `te`, ...): `400`, "... request trailer field `content-length` cannot be sent: a trailer section must not carry it ...". A request's `trailers()` are sent, and judged, only with chunked framing on HTTP/1.1 -- a request with a `content-length`, or with no body, sends none of them, and none of them refuses it -- and always on HTTP/2 and HTTP/3. Nothing of a refused request is written, the connection stays, the other requests are served. A connection-specific field (`connection` and what it names, `keep-alive`, `transfer-encoding`, `upgrade`, a `te` other than `trailers`...) is left out by HTTP/2 and HTTP/3, as a translating intermediary removes it, and a value with SP or HTAB at its edges is sent without them -- what an HTTP/1.1 receiver reads. (Huly QB-1191: HTTP/2 dropped such a field and sent the request without it; HTTP/3 refused it `503`; HTTP/1.1 refused it `400` naming no field. Huly QB-1246: HTTP/2 and HTTP/3 refused a field a trailer section must not carry `503`.)
- **Percent-encode what a query carries.** `qb::io::uri` keeps a query as written. The three persistent clients refuse where it is pushed, `400`, a request whose query carries SP, a control byte or DEL, whose URI failed to parse (such a byte in its path), or whose path and query are longer together than `qb::http::protocol_limits::MAX_URL_LENGTH`: "HTTP/2 request URI cannot be sent: the query carries SP, a control byte or DEL; percent-encode it". Nothing is written, the connection stays and the other requests are served (Huly QB-1246: such a query ended an HTTP/2 connection and every request on it, and reached the wire on HTTP/3).
- **Feature gates are real.** `qb::http2::Client` needs `QB_HAS_SSL`; `qb::http3::Client` needs `QBM_HTTP_HAS_HTTP3` (its header `#error`s otherwise). Guard HTTP/3 code paths accordingly.
- **`verify_peer` defaults to `true`.** Disable it only for trusted or self-signed endpoints, and on the persistent clients set it before `connect()`.

## See also

- [HTTP/2 protocol specifics](./17-http2-protocol.md) — HPACK, streams, multiplexing, and flow control.
- [Enabling HTTPS (SSL/TLS)](./18-https-ssl-tls.md) — certificates, ALPN, and `verify_peer`.
- [HTTP/3 protocol](./19-http3-protocol.md) — QUIC transport, the nghttp3 adapter, and the dual-stack server.
- [WebSocket](./20-websocket.md) and [WebSocket coroutines](./21-websocket-coroutines.md) — persistent bidirectional conversations, when a one-request client is not enough.
- [Request and Response bodies](./02-body-deep-dive.md) — body access, compression, and content types.

---

Previous: [Error handling strategies](./13-error-handling.md) · Next: [HTTP message parsing](./15-http-parsing.md)

Return to [Index](./README.md)
