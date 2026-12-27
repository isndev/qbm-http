# HTTP/3 over QUIC

> **Audience:** Adopter · **Status:** stable · **Verified-against:** qbm-http @ qb 3.3.0 (C++20 default, C++23 supported)

`qb::http3` delivers native HTTP/3 — a same-origin async client, a Router-integrated server, and a dual-stack wrapper — layered on the qb-io QUIC transport and `libnghttp3`, and gated behind the `QBM_HTTP_HAS_HTTP3` build macro.

**Prerequisites:** [HTTPS & SSL/TLS](./18-https-ssl-tls.md), [HTTP/2 Protocol](./17-http2-protocol.md), [Async HTTP Client](./14-async-http-client.md) — **See also:** [Routing Overview](./03-routing-overview.md), [Request Context](./10-request-context.md)

## Summary

HTTP/3 runs HTTP semantics over QUIC (UDP), not over TCP. Inside `qbm/http`, the `qb-io` layer provides a generic QUIC transport — connections, bidirectional and unidirectional streams, flow-control credit, stream reset — with no knowledge of requests, responses, QPACK, or routing. The HTTP/3 framing and QPACK state machine live in `libnghttp3`, wrapped by `qb::protocol::http3::connection<Owner>`. On top of that sit three public surfaces:

- `qb::http3::Server<Session>` — a native HTTP/3 server that reuses the same `Router`, `Context`, middleware, `Request`, and `Response` types as the rest of the module.
- `qb::http3::Client` — a persistent, same-origin async client that connects with ALPN `h3` and multiplexes requests over one QUIC connection.
- `qb::http::dual_stack_server<...>` — a convenience wrapper that runs an HTTP/2 (TCP+TLS) server and an HTTP/3 (QUIC) server against one shared route table.

```mermaid
flowchart TB
    subgraph Surfaces["public surfaces · gated by QBM_HTTP_HAS_HTTP3"]
        Cl["qb::http3::Client"]
        Sv["http3 server<br/>Router-integrated"]
        DS["dual_stack_server<br/>HTTP/2 + HTTP/3, shared routes"]
    end
    Surfaces --> H3["qb::protocol::http3::connection&lt;Owner&gt;<br/>HTTP/3 framing + QPACK · libnghttp3"]
    H3 --> QUIC["qb-io QUIC transport<br/>connections · bidi / uni streams · flow control · reset"]
    QUIC --> UDP["UDP — not TCP"]
```

Everything in this page is behind one compile-time gate. Read the build section first.

## Build requirement: `QBM_HTTP_HAS_HTTP3`

HTTP/3 is optional and triple-gated. The entire `3/` tree — client, server, dual stack, protocol adapter — is compiled and visible **only** when all three conditions hold at qb configure time:

| Requirement | Source of truth |
| --- | --- |
| `QB_HAS_SSL` (OpenSSL detected) | derived upstream from OpenSSL discovery; exposed `PUBLIC` to consumers |
| `QB_HAS_QUIC` (qb-io QUIC transport, itself requiring SSL) | `qb/cmake/qbDependencies.cmake` |
| `libnghttp3` discoverable by `find_package(Nghttp3 QUIET)` **and new enough** | `qbm/http/cmake/FindNghttp3.cmake` |

"New enough" is checked by API, not by version number: the module requires `nghttp3_tstamp`,
`nghttp3_conn_read_stream2` and the `nghttp3_rand` callbacks field to be present in the header,
because `3/protocol/connection.h` uses all three. A libnghttp3 that has the header and the
library but not those — Debian's 1.8.0, for instance — leaves HTTP/3 **off** with a status
message naming what is missing, rather than switching HTTP/3 on and then failing to compile.

<!-- src: qbm/http/CMakeLists.txt:90-112,190-192; qbm/http/cmake/FindNghttp3.cmake:23-102 -->

Detection lives in one place: `qbm/http/cmake/FindNghttp3.cmake`, which the module appends to `CMAKE_MODULE_PATH` and *also* installs, so `find_package(qbm-http)` re-runs the exact same module. It consults `pkg-config` for hints only, then resolves the header and the library with `find_path` / `find_library` — so a `libnghttp3` installed without a `.pc` file is still found — and publishes an `UNKNOWN IMPORTED` target `Nghttp3::nghttp3` carrying the absolute library path. That absolute path is what survives export intact; the link *directories* an inline `pkg_check_modules` target would carry do not.

When all three are present, `qbm/http`'s CMake sets `QBM_HTTP_HAS_HTTP3`, adds `Nghttp3::nghttp3` to the module's link dependencies, appends `src/qbm/http/3/client.cpp` to the module sources, and — critically — defines `QBM_HTTP_HAS_HTTP3=1` **`PUBLIC`** on the `qbm-http` target so the `#ifdef` gate in `<qbm/http/http.h>` resolves the same way in your code as in the library:

```cmake
# qbm/http/CMakeLists.txt
if(QBM_HTTP_HAS_HTTP3)
    target_compile_definitions(qbm-http PUBLIC QBM_HTTP_HAS_HTTP3=1)
endif()
```

If any requirement is missing, the module still builds normally — HTTP/1.1, and (with SSL) HTTP/2 and WebSocket — but `QBM_HTTP_HAS_HTTP3` is never defined, and `<qbm/http/http.h>` does not include the `3/` headers. Including a `3/` header in that configuration is a hard error by design:

```cpp
// qbm/http/src/qbm/http/3/client.h:19-21 — and an equivalent guard in http3.h, dual_stack.h, protocol/connection.h
#ifndef QBM_HTTP_HAS_HTTP3
#error "HTTP/3 support is not enabled. Build qbm/http with QBM_HTTP_HAS_HTTP3."
#endif
```

> `qbm/http` is a **compiled** library (it registers with `qb_register_module` and a `SOURCES` list), not header-only. `src/qbm/http/3/client.cpp` is one of its translation units. Guard any HTTP/3-specific application code with `#ifdef QBM_HTTP_HAS_HTTP3` so it degrades cleanly on builds without QUIC or nghttp3.

### Integration

Consume the module the standard way; the QUIC/SSL feature macros flow to you through the `PUBLIC` link:

```cmake
add_subdirectory(qb)                                 # the framework
qb_load_modules("${CMAKE_CURRENT_SOURCE_DIR}/qbm")   # discovers qbm/http

add_executable(app main.cpp)
target_link_libraries(app PRIVATE qbm::http)         # PUBLIC deps: qb::core, qb::io, vendored llhttp
```

Because module dependencies link `PUBLIC`, the `QB_HAS_SSL=1` / `QB_HAS_QUIC=1` defines and the `QBM_HTTP_HAS_HTTP3=1` define reach your target — that is what makes the `#ifdef` gates in `<qbm/http/http.h>` resolve correctly in your own sources.

```cpp
#include <qbm/http/http.h>   // umbrella; pulls in qb::http3 when QBM_HTTP_HAS_HTTP3 is defined
```

## Concepts

These terms recur throughout the API. They map directly to the protocol adapter and the QUIC transport.

- **ALPN `h3`** — the only application protocol this slice offers or accepts over QUIC. A handshake that negotiates anything else is failed by the client and closed by the server with `H3_GENERAL_PROTOCOL_ERROR` (`0x0101`), a connection's code (Huly QB-1267: `0x010c`, `H3_REQUEST_CANCELLED`, which cancels a request stream, RFC 9114 §8.1).
- **QUIC endpoint** — `qb::io::async::quic::endpoint`, the qb-io base class that both `Client` and the HTTP/3 server inherit. It provides the connection and stream primitives; it is the one polymorphic node in the HTTP tree.
- **bidirectional stream** — a QUIC stream carrying one request/response exchange, keyed by its `stream_id`. `MessageBase::stream_id` carries this QUIC stream id on HTTP/3 (it is `0` on HTTP/1.1 and carries the frame stream id on HTTP/2).
- **control / QPACK streams** — three local unidirectional streams (HTTP/3 control + QPACK encoder + QPACK decoder), opened, bound and first written once per connection by `bind_local_streams()`, asked at the connection's start through the engine's one table, `bind_own_streams()`, with the peer's credit as the transport tells it before anything is opened (RFC 9114 §6.2: the peer MUST allow three). A credit of 1 or 2 is the peer's violation: the connection is closed `H3_GENERAL_PROTOCOL_ERROR` (`0x0101`) with nothing opened. With a credit of 0, of three or more, or none told, the streams are opened, and any failure -- an open refused, nghttp3's refusal, an allocation, their first write -- is this side's, `H3_INTERNAL_ERROR` (`0x0102`): a 0 is also what qb-io reads for a connection whose close was read before its start, so a peer that allows none, or a backend that tells no credit, is closed `0x0102`. A refused connection never exists above it: the server's `on(connected)` and `on(connection_closed)` hooks hear nothing of it, no session is made, no handler runs, one line is logged at the debug level; the client's connect is told `false` once, the cause named (`HTTP/3 control and QPACK streams could not be opened: ...`), what was queued fails `503` `unavailable` (safe to send again), and nothing reconnects for it: one connect per `connect()` or push. A transport that fails under that first write fails the connect through its own close, told once, and nothing of the dead attempt is marked connected. The engine is `bound()` only once all of it succeeded.
- **critical streams** — a control or QPACK stream the peer closes -- it resets its own, or stops this side's -- is a connection error: closed `H3_CLOSED_CRITICAL_STREAM` (`0x0104`, RFC 9114 §6.2.1, RFC 9204 §4.2), the client failing what was in flight `protocol`, the server ending the connection's sessions; a drain does not wait for its deadline on it.
- **a client's cancellations** — a request the client gives up -- its `RESET_STREAM`, or a `STOP_SENDING` alone -- before any work was done (no buffered response handed, no streamed one ended) and less than two seconds after its dispatch (one whole second) is a premature cancellation; past 100 of them on a connection, with them more than half of its requests, the server closes it `H3_EXCESSIVE_LOAD` (`0x0107`, RFC 9114 §8.1, §10.5) at once, by the rule and the constants of its HTTP/2 guard. No `GOAWAY` comes first: the client cannot tell which of its requests were processed. What the server resets or stops itself -- by any of its members, `reset_stream()` and `stop_stream()` called on it included -- is never counted, nor a cancellation two seconds or more after the dispatch, or once the answer was handed. A client that cancels most of its requests young is cut once past 100 -- a deadline under two seconds against a slow handler, a type-ahead that aborts each previous query --; one that lets most of them complete is not. Once the server asks a connection's close -- by `close_http3_connection()` or its own `close_connection()` (0 names the sole peer) or `close()`, this rule, an ALPN refusal, a connection error it raises --, nothing more of it is served: no request read after it is dispatched, no client stop told, no answer handed after it told sent. A close the transport itself decides -- its send queue overflowing, a protocol error it raises -- is known to the server when it is told, at the end of the batch: what that batch had read is still dispatched (Huly QB-1288).
- **generation** — the connections a QUIC endpoint holds until one of three ends: each connection's own close; its listener's own close (connection 0), which ends them all -- told after each peer's close, or alone where qb-io could not queue those --; a replaced backend (`set_backend()` on a live endpoint, or a start after a close), which ends them with no close told (`dispatch(backend_replaced)`). The server clears a connection's state at its own close, and every connection's at the two others (`end_generation()`): sessions cancelled as their own close cancels them, engines reaped, the graceful shutdown's entries and its notice timer dropped -- a `listen()` again counts connection ids from 1, and a new connection never meets a former engine. `close()` tells the listener's close first: the sessions are cancelled there, before `on(connection_closed)` for connection 0. The client's connection ends with a replaced backend too: nothing is told inside `set_backend()`, the client is not connected from there, a `connect()` waits, and on its next turn the requests in flight fail `connection_closed`, those queued `unavailable`, each once (`end_replaced_connection()`); when that turn cannot be scheduled -- an allocation fails -- the end is owed, paid by the first of a call of the program's on the client (a push, `connect()`, `disconnect()`), a request's timeout, an event the loop delivers to it, its destruction -- with none of them a request in flight waits.
- **pseudo-header** — a header beginning with `:` (`:method`, `:scheme`, `:authority`, `:path`, `:status`). Pseudo-headers must precede all regular headers; violations close the connection with `NGHTTP3_H3_MESSAGE_ERROR`.
- **same-origin** — the `Client` is bound to one origin (scheme + host + port). Requests to a different origin are rejected with `400 Bad Request`; it is not a general-purpose URL fetcher.

All HTTP/3 work is **event-loop affine**: the client and server have no internal locking and run entirely on the qb-io thread that drives them (`qb::io::async::run(...)`). Push/connect/cancel calls and the response callbacks all run on that one I/O thread.

The HTTP/3 adapter returns QUIC receive credit as it processes body DATA, so requests and responses can grow beyond the initial per-stream window. It accounts for DATA separately from HTTP/3 framing and returns connection credit for bytes discarded by a refused stream. The inherited `set_settings(qb::io::quic::settings)` lets a client or server choose receive windows before `connect()` or `listen()`; the defaults are 1 MiB per stream and 16 MiB per connection.

## Server

An HTTP/3 server is constructed with `qb::http3::make_server()`. It exposes the same `Router` as every other server in the module, so routes, middleware, controllers, and contexts behave identically — the transport is the only thing that differs.

```cpp
// src: qbm/http/tests/system/http3/http3-loopback.cpp:222-235 (adapted)
#include <qbm/http/http.h>

#ifdef QBM_HTTP_HAS_HTTP3
qb::io::async::init();

auto server = qb::http3::make_server();

server->router().get("/ping", [](auto ctx) {
    ctx->response().status() = qb::http::status::OK;
    ctx->response().set_header("x-protocol", "HTTP/3");
    ctx->response().body() = "pong-h3";
    ctx->complete();
});
server->router().compile();

// QUIC listener: scheme is https, transport is UDP/QUIC, ALPN is fixed to {"h3"}.
server->listen(qb::io::uri("https://0.0.0.0:4433"), "cert.pem", "key.pem");
#endif
```

`make_server<Session>()` returns a `std::unique_ptr<qb::http3::Server<Session>>`; `make_server()` defaults to `DefaultSession`. `listen(uri, cert, key)` forwards to the QUIC endpoint with ALPN locked to `{"h3"}` and returns `true` on a successful bind. The server is then driven by the surrounding qb-io event loop.

Custom sessions follow the same CRTP shape as HTTP/2:

```cpp
// src: qbm/http/tests/system/http3/http3-loopback.cpp:85-94
class CustomHttp3Session;
using CustomHttp3Server = qb::http3::Server<CustomHttp3Session>;

class CustomHttp3Session
    : public qb::http3::use<CustomHttp3Session>::session<CustomHttp3Server> {
public:
    using Base = qb::http3::use<CustomHttp3Session>::session<CustomHttp3Server>;

    explicit CustomHttp3Session(CustomHttp3Server& server)
        : Base(server) {}
};
```

You can also subclass the server itself to add `on(...)` hooks for QUIC `connected` / `connection_closed` events — the server `dispatch` overrides invoke `static_cast<Derived&>(*this).on(ev)` when that method exists.

**A streamed response** (`ctx->begin_stream()`, [the context's stream](./16-advanced-topics.md#streaming-a-body-as-it-is-produced-begin_stream), Huly QB-86) streams here too: the session of a request stream offers the `streaming_session` hooks. The header section is submitted at `begin_stream()` with an `nghttp3_data_reader` over the pieces the producer will write -- their bytes copied into blocks that stay where they are until the peer acknowledges them, since nghttp3 keeps the vectors the reader hands out until then; the reader answers `NGHTTP3_ERR_WOULDBLOCK` with nothing to hand out and each `write()` resumes the stream (`nghttp3_conn_resume_stream`), so a piece leaves as the QUIC stream's credit allows, as DATA frames. `end()` submits the response's trailer section when it has one (`nghttp3_conn_submit_trailers`), then the reader reports EOF after the pieces still waiting and the stream ends (FIN). Backpressure is the peer's acknowledgement: `pending()` is what was written and not yet acknowledged, and `drain()` resumes as the acknowledgements come (the connection's three-argument `on_http3_stream_acked`). A head with neither `content-length` nor `transfer-encoding` is `end_of_stream` framed, no coding added. The QUIC stream closing under a producer (a reset, `STOP_SENDING`, the connection ending) cancels the stream and its context; an application `cancel()`, an `abort()` or a declared length not reached resets the stream, `H3_REQUEST_CANCELLED`, the connection serving on. No `content-length` is made for a streamed response: a body a `PRE_RESPONSE_SEND` hook leaves in it is not what the stream carries, and is not sent (Huly QB-1284). The answer to a HEAD is whole at its head, and its exchange over there.

**An answer without content is its header section alone** (Huly QB-1284). The body and the trailers a handler left in a `204` or a `304` are not sent, nor those of the answer to a HEAD, whose `content-length` tells what the GET would carry; a `204` declares no length at all (RFC 9110 §8.6). Sent, they made a malformed message, for which a client closes the connection. An informational status answers no request: a response that ends with a `1xx` resets its stream, `H3_REQUEST_CANCELLED`.

**Memory refused to an answer leaves no client waiting** (Huly QB-1284). An answer the engine has is written whole: what the QUIC transport refuses of it -- a chunk, its end -- the server asks again on its next turns, a millisecond later, then less often, up to a tenth of a second apart, until it is taken. Refused before that -- its header section, the copy of its body --, an answer made through its context resets the stream, `H3_REQUEST_CANCELLED`, and the request is cancelled; `begin_stream()` throws it on, a `write()` throws it with the piece not taken (`written()` tells), and `session << response` throws it with the stream as it was, to be answered again: a second answer on a stream that has one is refused, and the first goes on. A reset the transport refuses is asked again too.

On HTTP/1.1, HTTP/2 and HTTP/3, `session.set_stream_high_watermark(bytes)` sets the value for new streams. `session.stream_high_watermark()` returns the configured bytes. Read `stream->high_watermark()` for the effective value. Zero selects 1 MiB. A finite write cap limits it to half the cap, with a minimum of one byte.

**What a connection hands its transport is bounded** (Huly QB-1284). qb-io keeps what it is given until the peer acknowledges it, and closes a connection that passes `settings::max_pending_stream_bytes` (16 MiB by default) or `settings::max_pending_stream_frames` (4096 sends). The HTTP/3 engine of the server and of the client counts what each stream has there and stays under both, with the values in force when the connection started (where a value says none, `0`, the default one): a body of any size, or many at once, leaves as the acknowledgements make room. A stream that has its part waits in the engine and goes on in its turn. A stream takes no more of the common room than it leaves free, a little over a quarter of the whole when it is alone; each of the streams the connection allows at once (`max_streams_bidi`) keeps a part of its own, so a peer that reads one response and not another still gets the first; the control and QPACK streams keep a reserve. A body answered whole waits in the engine, in the copy it made; a streamed one reads the wait in `pending()`, and its producer is told to wait -- `needs_drain()` -- as long as the stream waits for room, however little it wrote: small pieces fill the 4096 sends long before a watermark of bytes. `drain()` and `on_drain()` resume once QUIC took what waited.
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:1730,1765,2921,2967,2993,3030,3072; qbm/http/src/qbm/http/3/http3.h:529,556,608,626,658,685,697,1856,2038,2074 -->

The server reads every request under its limits (`set_request_limits`, Huly QB-94; the `qb::http::protocol_limits` constants by default, with a 64 MiB body; 0 = none): a `:path` past the target limit is answered `414`, a regular field's name or value past its limit, or a section with more regular fields than the count limit, `431` once the section ends -- once the request is known well-formed: a malformed one still refuses its stream whatever limit it also passes (a field over the limits is judged before it is dropped, and a `content-length` is checked against the body when the stream ends with its header section or with a trailer section; Huly QB-1197: such requests were answered `431`, `414` or `413`) --, and a body past the body limit (`set_max_body_size` sets it alone) `413` -- a declared `content-length` once its header section is read, or the DATA that passes it. Each answer goes out on the stream, then STOP_SENDING with `H3_NO_ERROR` asks the client to stop sending the rest (RFC 9114 §4.1.1): the answers HTTP/1.1 and HTTP/2 give (Huly QB-168, QB-94; a reset, a client's 502, until 3.3). An answer the client cannot take -- past the `SETTINGS_MAX_FIELD_SECTION_SIZE` it advertised -- falls back to a reset, `H3_REQUEST_CANCELLED`, the stream's read side shut all the same (Huly QB-1204). nghttp3 bounds one field before these limits -- a name at 256 bytes, a value at 64 KiB, by the length they decode to (a Huffman-coded string at 8/5 of its encoded length) -- with a connection error (`H3_INTERNAL_ERROR`, 1.18.0 measured) -- and what this module sends is held to the name bound: a request or a response carrying a name nghttp3 would refuse, past 256 bytes or Huffman-coded past 160 (`sent_field_name_fits()`: names of `a` are served up to 256 bytes, of `n` up to 213, of `x` up to 182), is refused before anything is submitted, as one past the other field bounds is (Huly QB-1210: names up to `MAX_HEADER_NAME_LENGTH`, 1024 bytes, were sent, and the peer closed the connection) --, but not a field section: it does not enforce the 1 MiB the connection advertises as `SETTINGS_MAX_FIELD_SECTION_SIZE`, the bound HTTP/2 puts on a header list -- the default limits keep a section below it, so it binds where the limits are raised (Huly QB-1203: it was 64 KiB, and a section of 0.7 MiB within the default limits, which HTTP/2 serves, was answered `431`; the client refused to send it, the server to send such a response, and a client that read one discarded it). The connection does (Huly QB-1196: sections of 72 KiB to 800 KiB, past the 64 KiB then advertised, were delivered): it counts each section as RFC 9114 §4.2.2 does -- every field's name and value and 32 bytes, pseudo-headers included -- and past 1 MiB a field is over the limits, judged then dropped, a request answered `431` once known well-formed and a response discarded -- which a client's fixed limits never let a response reach -- its stream reset with `H3_REQUEST_CANCELLED`, as for a field over the client's limits or a body past its cap: the response is not malformed, "a client can discard responses that it cannot process" (RFC 9114 §4.2.2, §8.1; Huly QB-1204: `H3_MESSAGE_ERROR`). An interim (1xx) response's section is counted on its own and its fields go with it: they used to join the final response's. A field is read in place and copied once, when it is kept -- a field dropped for the limits is never copied -- and a header section's fields move into the message once it is read (a trailer section's are copied there), the section then released, without allocating, and a section read builds none of the views nghttp3 needs to send one: a stream keeps one copy of its section while its body comes (Huly QB-1203: each field was copied twice before it was judged, a dropped one included, and the section was kept beside the message's copy until the stream closed). A request's `:authority` is held to the value bound, `MAX_HEADER_VALUE_LENGTH`, as a `host` field standing for it is -- received, it is bounded by nghttp3's 64 KiB alone -- and the regular fields of either message to `MAX_HEADERS_COUNT`, counted as the receiving side reads them, the pseudo-headers aside (`make_request_headers()`, `make_response_headers()`; Huly QB-1266: an authority of 300 000 bytes was submitted, and a request's four pseudo-headers and a response's `:status` were counted, 96 and 99 regular fields sent at most where 100 are read). What a connection sends is held to the bound its peer advertises in turn -- "an implementation that has received this parameter SHOULD NOT send an HTTP message header that exceeds the indicated size" (§4.2.2): a request or a response whose header or trailer section passes the peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` is refused by `submit_request()` or `submit_response()` before anything is queued (the client answers the caller `503`, the server resets the stream); until the peer's SETTINGS arrive the bound is unknown, unlimited (§7.2.4.1). Huly QB-1204: the client sent the server a section of 64 KiB and a byte, which the server then refused.
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:1611,1679-1692,1906-1907,1952,1258,2119,2883,3117-3120,1889,1969,2155 -->

<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:1635-1658 -->
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:1916,1925-1940,1978,2031 -->
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:1916,1925-1940,1978,2031 -->

## Client

`qb::http3::make_client(uri)` returns a `std::shared_ptr<qb::http3::Client>` bound to one `https://host:port` origin. The client requires the `https` scheme (the constructor throws `std::invalid_argument` otherwise) and only ever serves same-origin requests. Its API mirrors the HTTP/2 client: explicit or implicit connect, callback requests, batch requests, cancellation, and coroutine awaiters. The host may be a name: the client resolves it when it connects, into every address of the family the URI names (IPv4 for a host name, IPv6 for a bracketed literal), and dials them in turn. The resolution is blocking, like the TCP clients' (the HTTP/1.1 and HTTP/2 clients resolve inside qb-io's connector the same way), and the connect timeout covers it: a lookup that outlasts the timeout fails the `connect()` with nothing dialled. A `connect()` is bounded by the connect timeout, or by QUIC's idle timeout when that is shorter: QUIC's own handshake bound follows the connect timeout for each attempt (the attempt's time and a second more, as curl's ngtcp2 backend takes its from the connect timeout), so a lone address that does not answer is no longer given up at ten seconds of thirty, and the QUIC settings the program made are left as they are -- the idle timeout among them (`settings().idle_timeout`, thirty seconds by default, as the connect timeout, whose timer is due first), which ends an attempt that hears nothing, "QUIC idle timeout"; with no connect timeout the endpoint's handshake timeout, ten seconds by default, is the bound. An address leaves its place to the next, without a word to the callbacks, when it does not answer in its share of the connect timeout (what is left over the addresses left, two seconds at least), when QUIC gives it up, or when the network refuses its first datagram. An address whose server answers and is refused -- by TLS, or by the peer -- ends the `connect()`: a refusal is an answer. There is no fallback across families: a name that has AAAA records only resolves to no address, so name the IPv6 literal. The name stays the one sent as SNI and checked against the certificate. An attempt that cannot start -- a name that resolves to no address, no UDP socket, a lone address the network refuses at once -- is heard through the `connect()` callback on a later turn of the loop, never inside the call.

### Callback request

`push_request` connects lazily on the first request, multiplexes over the live QUIC connection thereafter, and invokes the callback on the I/O thread when the response (or an error response) is ready.

The QUIC `max_streams_bidi` setting limits client-initiated streams open at once, not the total requests one connection can serve. For a request stream delivered through ngtcp2's `stream_open` callback, qb's native backend returns one bidirectional slot on close; ngtcp2 renews implicitly opened streams itself. In the loopback test, 130 sequential requests complete on one connection under the default 100-stream quota. A request past the server's credit (`endpoint::bidirectional_streams_left()`) waits in the client's queue -- its request timeout answers it 408 `timeout`, "while pending", the pending-work cap counts it, a GOAWAY or a close fails it 503 `unavailable` -- and is sent when qb-io tells the credit raised (`event::stream_limit_raised`: the initial credit after `connected`, then each MAX_STREAMS). A QUIC backend that does not tell its credit (`local_streams_left()` with no value) gates nothing: the open is tried. An open the transport still refuses fails that request alone, 503 `unavailable`, "HTTP/3 request stream not opened" and the transport's reason -- nothing of it was written --; the connection goes on and `push_request()` does not throw.
<!-- src: qb/src/qb/io/quic.cpp:1709,2439-2466; qbm/http/tests/system/http3/http3-loopback.cpp:1439-1501 -->

```cpp
// src: qbm/http/tests/system/http3/http3-loopback.cpp:237-248 (adapted)
auto client = qb::http3::make_client("https://127.0.0.1:4433");
client->set_verify_peer(false);   // self-signed dev certificate only

qb::http::Request request{qb::io::uri("https://127.0.0.1:4433/ping")};
client->push_request(std::move(request), [](qb::http::Response res) {
    // res.status(), res.body(), res.headers()
});
```

`push_request(request, callback)` returns `false` when the callback is null, and when the pending-request cap refuses the request — its callback has then already received the `503`, as with the HTTP/1.1 and HTTP/2 clients. Every other error is delivered *through* the callback, and `push_request` returns `true` as a synthesized `Response`: a missing host or wrong scheme yields `400`, an exceeded pending-request cap yields `503`, and connection-establishment / transport failures also yield `503 Service Unavailable` (`handle_connection_failure` → `fail_all_requests` synthesize `SERVICE_UNAVAILABLE` for every outstanding request).

### Coroutine request

The awaiter overloads integrate with the module's coroutine layer (`#include <qbm/http/http.h>` already pulls in `coro.h`):

```cpp
// src: qbm/http/src/qbm/http/3/client.h:498,557,582
qb::http::async::awaiter<ConnectResult>            connect();
qb::http::async::awaiter<qb::http::Response>       push_request(qb::http::Request request);
qb::http::async::awaiter<std::vector<qb::http::Response>>
                                                   push_requests(std::vector<qb::http::Request> requests);
```

```cpp
auto result = co_await client->connect();   // ConnectResult: { bool ok; std::string error_message; }
if (result) {
    auto response = co_await client->push_request(
        qb::http::Request{qb::io::uri("/ping")});  // relative URI resolves against the bound origin
}
```

`ConnectResult` is explicitly convertible to `bool` (`true` when `ok`). For tests and scripts, `qb::http::run_sync(client->push_request(...))` drives the loop until the awaiter completes and returns the `Response`.

### Batch requests

**Callback batches with `push_requests`.** The return value and the callback answer different questions. Never resubmit the batch because the call returned `false`. Read each response at its request's index.

A member refused by the pending request limit gets a 503 and makes the call return `false`. Other members can still run. A validation error alone does not make the call return `false`. With a callback, the call otherwise returns `true` and an empty batch produces an empty vector. The callback runs once in request order, even after a limit refusal. For an empty or fully refused batch it can run inside the call or on the client's turn of the loop.

One exception applies during destruction. A push made inside the answer to a push the destructor refused returns `false` without calling its callback, even for an empty batch. Without a callback, a nonempty batch returns `false` and queues nothing, and an empty one returns `true`.

If the client is gone when you first await `push_requests`, each request gets a 503 with `client_errc::unavailable` at its original index.

`push_requests` issues a vector of requests concurrently over independent QUIC streams and completes once with the responses in submission order:

```cpp
// src: qbm/http/tests/system/http3/http3-loopback.cpp:713-721 (adapted)
std::vector<qb::http::Request> requests;
requests.emplace_back(qb::io::uri("/item/1"));
requests.emplace_back(qb::io::uri("/item/2"));

client->push_requests(std::move(requests), [](std::vector<qb::http::Response> res) {
    // res[0], res[1] in submission order
});
```

The members are admitted one by one, in order, exactly as `push_request` admits a single request: an invalid member completes with its `400`, and a member that would take the queued + active count past `set_max_pending_requests` completes with a `503` — both at their index, before any state is allocated for them. <!-- src: qbm/http/src/qbm/http/3/client.cpp:1160-1171, qbm/http/src/qbm/http/3/client.h:558-575 -->

### Cancellation

Queue a request with an id and cancel it while pending or active:

```cpp
// src: qbm/http/src/qbm/http/3/client.h:544,551
auto id = client->push_request_with_id(request, callback);
client->cancel_request(id, "cancelled by application");
```

Cancellation of an active request sends a QUIC stream reset with the HTTP/3 application error code `NGHTTP3_H3_REQUEST_CANCELLED` (`0x010c`) and completes the callback with status `CLIENT_CLOSED_REQUEST` (499). `cancel_request` returns `false` if the id is unknown. What the callback of the cancelled request throws reaches the caller of `cancel_request`, once the stream has been reset and the request that waited for it submitted. The same `REQUEST_CANCELLED` reset is used when the client abandons a request stream for any other reason — a request that fails to submit, or one that hits its timeout (`src/qbm/http/3/client.cpp`), per RFC 9114 §4.1.

A stop of a request stream is heard when it arrives, where qb-io's QUIC backend tells it (the native one built on ngtcp2 1.24.0 or later): the server cancels a request whose client stopped reading its response as it cancels one whose client reset its half -- its context reads cancelled, a streamed response's producer told, the stream given up both ways, what the client still sends on it dropped --, and the client takes a server's stop of its upload -- an early answer, RFC 9114 §4.1.1 -- as no failure: the rest of the body is given up, the answer read whole. Built on an older ngtcp2, the stop is known at the stream's close.

### Tuning

All setters are `noexcept` and take effect on subsequent connects/requests:

| Method | Default | Notes |
| --- | --- | --- |
| `set_verify_peer(bool)` | `true` | set `false` only for self-signed dev certs |
| `set_max_concurrent_streams(std::size_t)` | `100` | concurrent in-flight requests |
| `set_max_body_size(std::size_t)` | 64 MiB | caps response bodies (0 = none). Read it with `max_body_size()` or `max_http3_body_size()`. A larger body resets the stream |
| `set_connect_timeout(qb::duration)` | 30 s | Future connects only. Zero or less means no connect deadline: QUIC's handshake timeout is then the one bound. |
| `set_request_timeout(qb::duration)` | 60 s | Future requests only. Zero or less means no request deadline. |
| `set_auto_reconnect(bool)` | `true` | |

Each request keeps its timeout from its push through the response, including time waiting for stream credit, a
connection or a retry. This applies to each member of a batch. A coroutine pushes at the first await. Changing
the timeout later cannot shorten, extend or cancel a deadline already set.
<!-- src: qbm/http/src/qbm/http/3/client.h:607-613; qbm/http/src/qbm/http/3/client.cpp:1007-1020,1172-1180,1921-1989 -->

`get_stats()` returns `{total, successful, failed}` request counts; `get_active_request_count()` and `get_base_uri()` round out the read-only surface.

## Trailers

HTTP/3 trailers follow the HTTP/1.1 and HTTP/2 contract (Huly QB-1073): the message's `trailers()` -- or, the older way, the fields its `Trailer` header announces -- leave in the HTTP/3 trailer section after the body, rather than in the leading header block, which gains a `trailer` field naming `trailers()` when the message announces nothing itself:

```cpp
ctx->response().trailers().set_header("x-checksum", checksum);
ctx->complete();
```

The adapter builds and checks the trailer section before it submits anything: a field the one trailer list forbids (`qb::http::detail::is_forbidden_trailer_field`) refuses a field of `trailers()`, and stays in the header block when only announced -- HTTP/3 refused that message, after its headers were queued. An announced field the message does not set, or an empty body, no longer refuses it either.

Incoming trailers are in the message's `trailers()`, and, for 3.x, in its headers too; a trailer section carrying a forbidden field -- `host` and `te` included, which HTTP/3 accepted there -- refuses the stream.
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:594-629,2283-2302,2835-2905 -->

A field a request's `connection` header names leaves in neither section, as on HTTP/2 (RFC 9110 §7.6.1, RFC 9114 §4.2): `make_trailer_block()` leaves it out of the trailer section, the announcement composed for `trailers()` does not name it, and a section whose every field is nominated is no trailer section -- the request ends after its body (Huly QB-1202: the trailer section carried it).
<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:595-596,567,3108-3114 -->

## Dual stack

HTTP/2 and HTTP/3 use **different transports** — TCP/TLS for HTTP/1.1 and HTTP/2, UDP/QUIC for HTTP/3 — so they cannot share a socket. `qb::http::make_dual_stack_server()` runs both servers behind a single route facade, registering each route on *both* routers. It returns a `std::unique_ptr<qb::http::dual_stack_server<...>>`.

```cpp
// src: qbm/http/tests/system/http3/http3-loopback.cpp:5872-5882 (adapted)
auto server = qb::http::make_dual_stack_server();

server->router().get("/shared", [](auto ctx) {
    // Same handler, both protocols; detect which one served the request:
    const bool over_h3 = ctx->request().major_version == 3;
    ctx->response().status() = qb::http::status::OK;
    ctx->response().set_header("x-version", over_h3 ? "h3" : "h2");
    ctx->response().body() = over_h3 ? "shared-over-h3" : "shared-over-h2";
    ctx->complete();
});
server->router().compile();   // compiles BOTH routers

// listen() takes two distinct URIs — TCP/TLS first, then UDP/QUIC — plus one cert/key pair.
server->listen(qb::io::uri("https://0.0.0.0:443"),   // TCP/TLS: HTTP/2 (with HTTP/1.1 fallback)
               qb::io::uri("https://0.0.0.0:443"),   // UDP/QUIC: HTTP/3
               "cert.pem", "key.pem");
```

The facade exposes the same `get/post/put/del/patch/options/head/add_route` verbs as a normal router, but it is *not* a full `Router`: it forwards each registration to both underlying routers and offers `compile()`. Reach the real per-protocol routers and servers through `http2_server()` and `http3_server()` for protocol-specific tuning.

Important behaviors to design around:

- `listen()` `start()`s the **HTTP/2** server internally but does **not** start the HTTP/3 server — the QUIC endpoint is driven by the surrounding qb-io event loop. `listen()` returns `true` only when both listeners bind, and it is **all-or-nothing**: if one stack binds but the other fails (for example TCP comes up but the QUIC UDP port is taken), it rolls back the side that came up and returns `false` — you never end up with one stack silently listening while `listen()` reports failure.
- The two sides close independently: `close_http2()`, `close_http3()`, or `close()` (both). Closing one transport does not imply the other.

## Lifecycle and graceful shutdown

A `qb::http3::Server` owns a QUIC endpoint. Each QUIC connection owns one nghttp3 connection adapter; each request stream maps to a lightweight session/context pair routed through the normal `on(...)` / router / context machinery.

`graceful_shutdown()` shuts down every connection open now in the two phases of RFC 9114 §5.2 (Huly QB-91). The notice -- a `GOAWAY` naming the largest stream id -- tells the client to open no more requests while those it sent stay valid; after two of that connection's smoothed round trips (at least 1 ms; an older custom backend without a per-connection estimate falls back to aggregate RTT), the final `GOAWAY` names the first request the server has not read, and nghttp3 rejects any at or above it with `H3_REQUEST_REJECTED`, safe to retry. A connection closes when its last request stream has **closed** — after the handler has answered *and* the peer has acknowledged the response — so a response on its way is delivered rather than cut by the `CONNECTION_CLOSE` (since 3.2; before, the close could overtake a response the QUIC send queue was still holding), and once the peer has acknowledged the control stream that carries the `GOAWAY`, so the client cannot miss it; it closes with `H3_NO_ERROR`. Until 3.3 the two `GOAWAY`s left back to back, which gave the requests already on their way no round trip, and the close could overtake the final one, with the code 0, which is no HTTP/3 code. The call returns at once: keep pumping the loop until the connections are gone. The UDP endpoint stays able to accept new clients until you call `close()`, and a connection made after the call is served.

Every request stream the connection keeps a state for counts, from its first byte to its close -- an upload still under way included, and one the final GOAWAY rejects --, and the connection closes at the close of the last of them, whoever tells it -- the transport at once, or a close the connection parked under one of its calls and replays as that call unwinds -- and however the call under which it is told ends, by a return or by an exception: the connection tells the server a stream's close (`on_http3_stream_closed()`, which asks nothing) and then asks it whether the shutdown can end (`on_http3_stream_released()`) once nghttp3 has returned from the call that closed the stream; nothing of the server runs inside that call (Huly QB-1284).

`drain(deadline, on_drained)` is the call that stops the server, with the contract of the HTTP/1.1 and HTTP/2 servers' (Huly QB-91): every connection open now shuts down in the same two phases, the final `GOAWAY` at the deadline at the latest, and `on_drained` runs once, on the server's loop -- `drain_outcome::drained` when no connection is left, `drain_outcome::deadline` when the deadline came first, after each connection still open is sent its final `GOAWAY` and closed. A connection that completes its handshake during the drain, or after it, serves nothing: before a request stream is read it is sent a `GOAWAY` naming stream 0, so a request it sent in its first flight is rejected -- never handed to the router -- and the client knows it may retry every one elsewhere; it closes once that `GOAWAY` is acknowledged. The native listener rejects new Initial packets during drain without allocating a connection (Huly QB-1098). The stream-0 GOAWAY path remains necessary for a handshake already in progress and for older custom backends that do not support admission control. The endpoint stays bound until `close()`. `dual_stack_server::drain()` drains both stacks with one deadline and reports once, `deadline` when either met it.

Each noticed connection keeps its own final-GOAWAY due time; one server timer is rearmed to the earliest due peer. The noticed connections are kept in the order of those times: a firing reads the connections due at it and the earliest of the others, and the final GOAWAYs go in that order. A later call does not postpone an existing notice, and drain caps each delay at its deadline. When per-connection estimates are available, a fast peer need not wait for the slowest connection's RTT. This is scheduling behavior, not a measured native throughput claim. A handler that throws under the steps those timers take -- the `on(connection_closed)` hook as the deadline closes a connection, a final `GOAWAY`'s send -- and under a streamed response's abort, which a producer's own turn reaches, is logged there, at WARN: the other connections are still closed and `on_drained` still runs; it went on into a `noexcept` frame and ended the process. `drain()` and `graceful_shutdown()` are each one call of the server's endpoint: what a handler throws under a notice's send is logged too, once every connection has its notice and the timers are armed -- from the middle of the notices, it left the later connections un-noticed and a drain that never reported (Huly QB-1283). `drain(0)` runs the deadline's own steps at once, with the same log. So neither throws once it has begun: a `std::bad_alloc` from one of them says that nothing has, and that it can be called again (Huly QB-1284). The head of a streamed response is one call of the endpoint too: what a handler under its sends throws goes on once the head left -- a HEAD's request completed, another's cancelled and its stream reset -- and a head whose own work throws (an allocation, a send the backend refuses) is reset by its session, its request cancelled, before that exception goes on.
<!-- src: qbm/http/src/qbm/http/3/http3.h:62-83 (each step contained), :889-906,838-950,1083-1100,1151-1155,1281-1293,1427-1510,1706-1708, :1031-1111 (drain_deadline_reached, the deadline's steps); qbm/http/src/qbm/http/3/protocol/connection.h:2620-2640,2652-2654,2681-2687,2769-2816; qbm/http/src/qbm/http/3/dual_stack.h:322-355 -->

```cpp
server->graceful_shutdown();   // two GOAWAYs per connection; in-flight requests are answered
// ... later ...
server->close();               // tear down the UDP endpoint
```

On the **client** side, a server-initiated GOAWAY sets an internal shutdown flag. A request in flight on a stream at or above the GOAWAY's identifier was not processed and will not be (RFC 9114 §5.2): it fails at the GOAWAY, `503`, `client_errc::not_processed` -- safe to send again --, and one below it goes on to its answer (Huly QB-1284). Its pending-request callbacks run with `503 Service Unavailable`, and new same-origin requests are rejected with `503` while shutdown is in progress. If one of those callbacks calls `client->disconnect()` during the native HTTP/3 read, `is_connected()` becomes false at once. GOAWAY can still invoke other pending-request callbacks during that read; destruction of the protocol, QUIC close and failure of still-active requests wait until the read returns. A `connect(callback)` asked during that interval is accepted and waits: its handshake starts once the read has returned and the close has run, and its callback hears that attempt's outcome, never inside the call (Huly QB-1246; it heard `false` there, and a callback that dials again on `false` called itself without end). New requests are refused, `503` -- heard on the client's turn of the loop when one of its callbacks pushes them --, and the explicit close itself starts no automatic reconnect.
<!-- src: qbm/http/src/qbm/http/3/client.cpp:424-466,702-896,989-996,1113-1135,2082-2134,2212-2275; qbm/http/tests/system/http3/http3-loopback.cpp:2059-2157 -->

An ordinary `disconnect()` also marks the client down before it invokes failure callbacks. New requests from those callbacks are refused, `503`, until the close finishes: the refusal is heard on the client's turn of the loop, not inside the push, so a callback that pushes back at every failure is never called from inside its own push (bound such a retry all the same, and give it a delay: it spins otherwise, one push a turn). With callbacks that run no loop turn of their own, no callback of a client is called inside another one of the same client: nesting is exactly one outside the destructor. A callback that runs the loop -- `qb::io::async::run()`, `run_once()`, `run_until()`, `run_sync()` -- receives inside that loop whatever the client owes, its own refusals included: one that pushes a refused request back and then runs the loop recurses once per refusal. To relaunch without nesting, push back and return. A `connect()` from one of them is accepted and starts once the close has finished, so its callback hears the new attempt's outcome -- its connect timeout counted from the moment it was asked, for that wait and the attempt together --; a `disconnect()` before the attempt starts gives it up, and its callback hears `false` from that close. A connection lost during a read is torn down when the read returns, and a `connect()` asked in between waits for that teardown the same way -- and is given up the same way by a `disconnect()` made from a failure callback of that teardown: `disconnect()` never starts a `connect()` asked before it; one its own callbacks ask starts at its end. The coroutine `connect()` is the exception: awaited from a callback of a close or of a failure -- a connection lost or closed by the server, an attempt that failed or timed out --, it completes `false` without waiting for an attempt, "HTTP/3 connection is closing" -- an answer the client gives by itself, heard on its turn of the loop, which a `run_sync()` runs. The attempt it would wait for cannot start before a close's callback returns, and most failures -- a connection lost or closed by the server, a failed handshake -- run their callbacks inside the endpoint's dispatch, which delivers an attempt's `connected` only once it has returned: a `run_sync()` of it there would never return. The three that do not -- an attempt's timeout (run from a timer), an attempt that cannot start (heard on a later turn of the loop), and a request whose submission, made outside the endpoint's dispatch, closed its connection -- answer the same: one rule for every close and failure. A `connect()` whose attempt cannot start -- its host resolves to no address, its UDP socket cannot be opened or bound, the network refuses the first datagram of its last address -- returns `true`, and its callback hears `false` on a later turn of the loop, "Unable to start QUIC connection"; a `WARN` line says what could not start. A client with no shared owner returns `false` instead, its callback called inside the call. A callback may release the last external `shared_ptr` to the client: event dispatch keeps the object alive through the endpoint's outer handler and releases it on a later loop turn. Explicit cancellation of an active request likewise retains the client through its callback and stream reset. The pending-request drain keeps the client alive too and rechecks the live protocol and connection before each submission, including after a failed submission calls user code.
<!-- src: qbm/http/src/qbm/http/3/client.h:168-194; qbm/http/src/qbm/http/3/client.cpp:37-102,702-896,1056-1086,1233-1668,2151-2170,2212-2275,2278-2331; qbm/http/tests/system/http3/http3-loopback.cpp:2159-2186,2192-2248,6601-6637 -->

If the QUIC transport closes synchronously while submitting a queued request, the client completes that request with `503` even though it has left the pending queue and has not yet entered the active registry. A submission that an exception cuts short ends the connection before the exception goes on, and gives its request one outcome. The close is the one the submission deferred -- the transport lost under it, a `disconnect()` called there -- or, with none, the client's own, "HTTP/3 submission cut short by an exception": the engine hands its bytes to the transport before it is told how many went, an exception between the two makes it write them again, and a peer that advertises a QPACK dynamic table then reads an encoder instruction twice. Cut short inside the program's own `push_request()`, `push_requests()` or `co_await` for that request, the exception is that outcome: what the call pushed is taken back -- a whole batch, its members already in flight included --, no callback is called and no awaiter completed. Cut short where the loop submits, or under a call made for another request, the request hears `503`, once, as any refusal the client gives by itself: inside that call, or on the client's turn when a callback of this client is on the stack or something is owed. The other requests the connection carried fail once each. An exception that cuts no submission short leaves a push the same way: when the callback of a request the engine refuses under that push throws, the push takes back what it pushed, unanswered, and the connection stays. The reset of a stream the client abandons -- for a refusal, a cancellation, a timeout -- has a `try` of its own: one that cannot be written takes no answer away and does not stop the pass behind it. This notification still runs if an old request's failure callback throws during teardown. What a callback the loop brought throws -- a response, a failure, a connection that comes up, fails or is lost, a server's GOAWAY, a timeout, a refusal where the loop submits, the client's turn -- is contained by the client where it calls that callback and logged at WARN ("exception escaped an HTTP/3 client callback; contained") where the build has a logger (`QB_WITH_LOGGING`, the default, or `QB_STDOUT_LOGGING`; [A callback should not throw](./14-async-http-client.md) says where the line goes): the other callbacks are called, the request behind is submitted, and the connection stays -- a response's callback that threw ended it, through the engine's callback, and failed what waited behind. On all three clients, `disconnect()` logs callback exceptions and continues delivering the remaining answers. A push takes back what it pushed -- queued, in flight (its stream is then reset with `H3_REQUEST_CANCELLED`, as a cancellation resets it, which frees it for what waits; an answer that still comes finds no request) or refused with that answer not yet heard -- and still submits what waited behind the request whose callback threw; `cancel_request()` resets its stream and submits what waited for it. What one more callback throws under the same call is dropped. What else throws under nghttp3's native callback path -- an allocation -- becomes a protocol callback failure.
<!-- src: qbm/http/src/qbm/http/3/client.cpp:298-390,702-896,1233-1668,1671-1748,1771-1874; qbm/http/src/qbm/http/3/protocol/connection.h:1705-1716; qbm/http/tests/system/http3/http3-loopback.cpp:5270-5350,5351-5396,5397-5486 -->

The connection's output pump, `drain()`, is one call of the QUIC endpoint that owns it (`endpoint::call_scope`, qb Huly QB-1283): what an endpoint handler throws while it hands nghttp3's bytes to the transport is held until nghttp3 has been told how many bytes went, then goes on -- thrown from inside the send, it left between the two, and nghttp3 wrote the same bytes again, which on the QPACK encoder stream is an instruction the peer reads twice. A stream reset the transport refuses (a cancellation, a refusal, a timeout) is logged at WARN and asked again: nothing more of its request leaves meanwhile, no answer is lost, and the pass behind it still runs (Huly QB-1284).

<!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:3179-3209 (drain, one call), :740-759 (the owner's call scope); qbm/http/src/qbm/http/3/client.cpp:2031-2035 (a refused reset, asked again) -->

If starting the QUIC connection fails, the connect timer expires, or the peer closes the connection, the client closes the old transport before reporting the failure. Old requests are retired before connection callbacks run, so work those callbacks queue belongs to a new attempt. On retry, qb-io refreshes the endpoint's internally owned native backend, binds its existing I/O watcher to the new UDP socket and starts it again.
<!-- src: qbm/http/src/qbm/http/3/client.cpp:513-589,1727-1768,1891-1911,2161-2209; qb/src/qb/io/async/quic/endpoint.h:1965-1985,2197-2268 -->

If you disconnect while a connection attempt is still pending, that attempt's connection callbacks receive one failure. Its timeout is tied to the attempt it was armed for; if you connect again with a longer timeout, the cancelled attempt's timer does not end the new handshake.
<!-- src: qbm/http/src/qbm/http/3/client.cpp:513-559,702-896,1671-1748,1891-1911; qbm/http/tests/system/http3/http3-loopback.cpp:5194-5232 -->

## Limits and guards

HTTP/3 enforces the same safety posture as HTTP/1.1 and HTTP/2, plus QUIC-specific guards:

- **ALPN** must negotiate `h3`; otherwise the client fails the connection and the server closes it with `H3_GENERAL_PROTOCOL_ERROR` (`0x0101`) -- reachable when the base endpoint's `listen()` offers more than h3, since `http3::Server::listen()` offers h3 alone and qb-io closes a handshake that negotiated nothing (Huly QB-1267: the stream code `0x010c`).
- **Request limits** are the server's (`set_request_limits`, `set_max_body_size` for the body alone); a request over one is answered `414`, `431` or `413`, then STOP_SENDING(`H3_NO_ERROR`), and an over-cap response -- a body or a field past the client's limits, or more fields than they allow -- resets its stream with `NGHTTP3_H3_REQUEST_CANCELLED` on the client, instead of buffering (Huly QB-1204: a field or a section reset it with `NGHTTP3_H3_MESSAGE_ERROR`).
- **Header and message validation** is strict, in two tiers. What this module checks beyond nghttp3 -- more than `MAX_HEADERS_COUNT` fields, a field value over `MAX_HEADER_VALUE_LENGTH`, a request method it does not know, a `:scheme`, `:authority` or `:path` from which `qb::http::origin::request_uri()` composes no URI (a path byte the URI parser refuses, an `:authority` such as `a:b:c` or `h:99999`, pass nghttp3), a CONNECT request -- one without `:scheme` and `:path`, which nghttp3 lets through, or a `connect` with them (RFC 9114 §4.4; the server opens no tunnel, and HTTP/1.1 alone routes an authority-form CONNECT; Huly QB-1177: such a `connect` reached the router as a CONNECT on an ordinary path) --, a `host` field that does not name `:authority` (RFC 9114 §4.3.1, which nghttp3 does not compare; Huly QB-1177) or, without `:authority`, one that is no authority (`:443`, `a:b:c`, `example.test:99999`, `[127.0.0.1]` pass nghttp3; Huly QB-1195), a `trailer` field inside the trailer section -- refuses that **stream** with `NGHTTP3_H3_MESSAGE_ERROR` (RFC 9114 §4.1.2): a stream reset the client side settles as a `502`, the router never sees the message, and the other exchanges multiplexed on the connection keep flowing. What nghttp3's own validator rejects first -- pseudo-headers out of order, missing, duplicated or unknown (a request needs `:method`/`:scheme`/`:path` and an `:authority` or a `host` field, neither empty, one `host` at most -- 1.18.0 measured; a response a numeric `:status`), an uppercase or otherwise invalid field name, a field name over 256 bytes or Huffman-coded over 160 (its QPACK decoder's caps, below this module's `MAX_HEADER_NAME_LENGTH`), a connection-specific field, a `content-length` that is not a number or that the body does not match, a pseudo-header among the trailers, a `CONNECT` (in capitals, as nghttp3 matches it) carrying `:scheme` or `:path` -- comes back from `nghttp3_conn_read_stream2` as a negative read, by the library's contract a **connection** error after which only `nghttp3_conn_del` is legal: the connection closes, with the H3 error code nghttp3 infers (`H3_MESSAGE_ERROR`) as the QUIC application error code. A regular field whose value nghttp3 finds invalid -- a control byte but HTAB, or SP or HTAB at either end, which RFC 9110 §5.5's field-content excludes (RFC 9114 §4.2) -- is neither refused nor delivered: nghttp3 removes it, and the message reaches this module without it (1.18.0 read). This module refuses such a value itself (`is_valid_incoming_header_field()`, the stream refused), which only a nghttp3 that delivers one reaches, and never sends one: a request's value leaves without the SP and HTAB at its edges, a control byte in it refuses the request `400`, naming the field, and a response is refused (Huly QB-1191: one was sent; then a request left without the field). A `host` field nghttp3's authority check refuses -- a byte outside its table: `@`, a space, `"`, `<`, `>`, `\`, `^`, a backtick, `{`, `|`, `}`, `/`, `?`, `#`, a control byte, a byte at or past 0x80 -- is removed the same way, with no callback this module could hook (1.18.0 read: `NGHTTP3_ERR_REMOVE_HTTP_HEADER`): beside `:authority`, `host: user@evil.test` leaves the request served with `:authority`'s authority and no `Host`, where HTTP/2 refuses it; of two `host` fields without `:authority`, the one nghttp3 keeps names the authority, where HTTP/2 and HTTP/1.1 refuse two; alone, it leaves no authority, which nghttp3 refuses. (Huly QB-1195: this page said such a `host` was refused.) Without `:authority`, the request's one `host` field names its authority (RFC 9114 §4.3.1; Huly QB-1195: the server required `:authority` and refused such a request), read and composed as `:authority` is (`qb::http::origin::request_uri()`), and `header("Host")` gives it; a request that names neither is malformed, whatever its scheme -- qb composes no URI without an authority. A field over the field limits is judged first by the rules that need no other field -- one this module refuses in a header section, one a trailer section must not carry, a stream refused as within the limits (Huly QB-1197: it was dropped unread, the request answered `431`) -- then dropped; a `host` field of the header section over them is judged as it arrives -- against `:authority`, or as an authority without it -- and counted, and a `content-length` is parsed and its number kept, neither field kept (Huly QB-1196: the first `host` and one `content-length` were kept whole, up to nghttp3's 64 KiB a value, while the stream lived): one that stands for `:authority` is answered `431` once the request is known well-formed (a `host` that is no authority, or a malformed `:path`, still refuses the stream), one beside `:authority` that names another authority refuses the stream (it was answered `431` unread), and a second one stays malformed. A `content-length` a stream ended by its header section or by a trailer section contradicts refuses the stream before any `414`, `431` or `413`; a stream whose end comes in a later read than its header section is not known malformed when that section ends: it is answered then, and its read side shut (`shut_refused_read()`, `nghttp3_conn_shutdown_stream_read`), so what still arrives on it -- the rest of a body, its end -- is discarded, never judged; a refused stream likewise (Huly QB-1204: nghttp3 closed the connection for the mismatch at the stream's end, every stream with it). What follows in the very read that answered or refused the stream -- a DATA frame, empty or carrying a body shorter than declared, or a reserved one, then the end -- nghttp3 (1.18.0) still reads, and judges as any stream it finds malformed: a connection error. <!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:2229-2231,2236-2258,1916-1941,320-324,336-340,414-416 -->
- **Connection-specific fields** never cross an HTTP/3 header section (RFC 9114 §4.2). Received, nghttp3 refuses one first; a response carrying `te`, a request's field alone, is refused on its stream by the client with `H3_MESSAGE_ERROR` ("Clients MUST NOT accept a malformed response", §4.1.2), as the HTTP/2 client refuses it (Huly QB-1204: nghttp3 1.18.0 and this client delivered it). A response that carries one, or any `te`, is refused by `submit_response()` (`is_forbidden_h3_header()`), and the server resets its stream with `H3_REQUEST_CANCELLED`, as for any response it cannot submit: the request was not malformed, the server abandons its response (RFC 9114 §4.1.1; Huly QB-1241: `H3_MESSAGE_ERROR`); its `host` field is sent, as HTTP/1.1 and HTTP/2 send it (Huly QB-1189: it was dropped). A request leaves without it, as an HTTP/2 client's request does -- no connection-specific field, `te` only as `trailers`, no `host` (`:authority` names the authority), none its `connection` header names, a field left out being dropped as an intermediary translating an HTTP/1.1 message drops it --, a value with SP or HTAB at its edges leaves without them, and a field HTTP/1.1 cannot write (`qb::http::detail::sendable_field_name()`, `sendable_field_value()`) refuses the request, `400`, naming the field, before a stream is opened for it: nghttp3 never sees it (`prepare_request()`, then `submit_prepared()`; [A request field that cannot be sent](./14-async-http-client.md); Huly QB-1191: it was dropped); its `content-length` is the one its body gives, a declared one left out. A field name a peer's nghttp3 cannot decode (`sent_field_name_fits()`, Huly QB-1210) or more than `MAX_HEADERS_COUNT` fields still refuses the request, `503`: a peer's nghttp3 takes a field past its own bounds for a connection error; a value past `MAX_HEADER_VALUE_LENGTH` is one HTTP/1.1 cannot write. Huly QB-1191: any `te` was sent, and a peer's nghttp3 closed the whole connection for `te: gzip`; then such a request, `connection: keep-alive` copied from an HTTP/1.1 message, a value with a CR and a `content-length` its body contradicts each failed the request whole, which HTTP/2 sent. <!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:508,514-516,518,525-526,529,541,547-548,555 -->
- **Pending-request cap** bounds the client's queued + active requests; over-cap requests fail fast with `503`.
- **Timeouts, cancellation, stream reset, connection close, and graceful shutdown** all complete outstanding callbacks — no request hangs silently.
- **A response its peer does not take is given up after 30 s** (`qb::http3::constants::STREAM_IDLE_TIMEOUT`, HTTP/2's bound; Huly QB-1304): once nothing of it was handed to QUIC, and nothing of it acknowledged, for that long, its stream is reset with `H3_REQUEST_CANCELLED` and the connection serves on. In 3.3.0 it was kept as long as the connection lived. Only output that waits for the peer counts, a FIN alone included: neither a request its handler has not answered, nor a streamed response whose producer has nothing to say, is timed. A peer that takes a byte within each 30 s keeps its response; [`set_min_rate()`](./16-advanced-topics.md) holds a streamed one to a rate. QUIC sends in the order it is handed: a response handed behind others, or that waits for the room they hold, moves with them until QUIC has delivered as many bytes as it held of them when this one last moved. A request that is not complete is reset the same way once no octet of its body came for 10 s (`STREAM_INCOMPLETE_TIMEOUT`, HTTP/2's too; 3.3.0 waited): a body that moves is served, however slowly, and a header section, which brings no octet of a body, has those 10 s to end. One timer per connection sweeps its streams every 5 s (`CLEANUP_INTERVAL`) while request streams are open, so a stream is reset within about a period of its bound; `http3_sweep_streams(now)` on the server runs one sweep of every connection, for a test that steps the time or an application that wants one now. <!-- src: qbm/http/src/qbm/http/3/protocol/connection.h:74,77,79 (the bounds), :1498-1505 (whose turn), :1519-1543 (the timer), :3292-3355 (the sweep); qbm/http/src/qbm/http/3/http3.h:1562-1578 -->
- **An answer made for a request whose stream has closed keeps nothing** (Huly QB-1305). A program may answer after its client cancelled, through the session it kept or by the server's `send_response()`: `*session << response` then sends nothing, and `send_response()` returns `false`. 3.3.0 kept the response and its body as long as the connection lived. A stream that closes whole under its handler drops the `503` of the cancelled request the same way; one whose client ended its half alone, or stopped the server's, still takes it. <!-- src: qbm/http/src/qbm/http/3/http3.h:489-490 (the session), :2009 (the server), qbm/http/src/qbm/http/3/protocol/connection.h:3441-3444 -->
- **Inactivity is QUIC's.** A connection closes once no packet arrived for the QUIC idle timeout (`qb::io::quic::settings::idle_timeout`, 30 s by default, the transport's `max_idle_timeout`), and every packet restarts it. A body sent slowly but steadily is served, as on HTTP/1.1 since its inactivity timeout restarts at each read of a body (Huly QB-1248). Measured: one DATA byte every 5 s for 75 s, answered `200`; a request begun 25 s after a response, its body 5 s later, answered `200`; an idle connection closed at 29.9 s. The residual is the class HTTP/1.1 accepts for a body sent at one byte per timeout, here a byte within each 10 s. Its memory stays under the body limit, its streams under `max_streams_bidi` (100 per connection), the connections under `max_connections` (4096).

## Pitfalls

- **Do not include `3/` headers on a non-HTTP/3 build.** Every header in `3/` is a hard `#error` unless `QBM_HTTP_HAS_HTTP3` is defined. Gate HTTP/3 application code with `#ifdef QBM_HTTP_HAS_HTTP3`. `<qbm/http/http.h>` already does this for you.
- **The client is single-origin.** A request whose URI resolves to a different scheme, host, or port than the client's base URI fails with `400`. Use one client per origin. (Relative request URIs resolve against the bound origin, which is the idiomatic call.)
- **Exceptions do not escape protocol callbacks.** nghttp3 invokes the adapter across a C ABI; every callback runs under a guard that converts any C++ exception into `NGHTTP3_ERR_CALLBACK_FAILURE` — a clean stream/connection failure, not a propagated throw. Handlers reached from these callbacks must not rely on exceptions unwinding out of the protocol layer.
- **CSPRNG failure is fail-closed.** If OpenSSL `RAND_bytes` fails inside the nghttp3 rand callback, the process calls `std::abort()` rather than hand predictable material to QUIC. This is intentional.
- **`dual_stack_server::listen` does not start HTTP/3.** It starts the HTTP/2 server but relies on the qb-io loop to drive the QUIC endpoint. Make sure a loop is running (`qb::io::async::run(...)`), or no HTTP/3 traffic moves.
- **Move a `dual_stack_server` before it listens, not after.** Its moves keep the route facade bound to the server that owns the stacks; the moved-from server holds no stack and may only be destroyed or assigned to. <!-- src: qbm/http/src/qbm/http/3/dual_stack.h:227-253 -->
- **An IPv6 origin is written with brackets on the wire.** `:authority` carries an IP literal between brackets with the port after them (`[::1]:8443`), for an absolute request and for a relative one completed from the client's base URI; `uri().host()` keeps returning the bare literal a socket wants. It is `qb::http::origin::authority`, the authority every protocol writes: the scheme's default port (`:443`) and an IPv6 zone identifier are left out. <!-- src: qbm/http/src/qbm/http/origin.cpp:121-155, qbm/http/src/qbm/http/3/protocol/connection.h:658,668, qbm/http/src/qbm/http/3/client.cpp:904-906 -->
- **`router()` on the dual stack registers on both protocols.** There is no per-protocol routing through the facade; reach `http2_server().router()` / `http3_server().router()` directly if you need divergent route tables.
- **An HTTP/3 server or client is not destroyed inside one of its own handlers.** Both ARE QUIC endpoints (`qb::io::async::quic::endpoint`): destroyed inside one of its own handlers or calls -- a route handler, an `on(...)` hook, a request's or a connect's callback -- an endpoint stops the process with one line of qb-io's on stderr (qb-io since 3.4; it was a use-after-free). Hand the destruction to `qb::io::async::defer()`, or keep a shared owner across the dispatch. A client made by `make_client()` does it itself: it holds itself through each of its dispatches, so its last `shared_ptr` may be dropped there, and lets go on the loop's next turn. A `Client` the application owns otherwise (by value, static) and a server are held by nothing there.
- **Keep QUIC affinity.** The HTTP/3 v1 surface does not expose server push, and a request stream stays on its owning listener thread. Fan CPU/business work out through actors or application queues and post the response back to the owning listener — do not move QUIC streams between threads.

## Interop testing

The in-tree integration suite (`tests/system/http3/`) covers handshake, routing, bodies, batches, concurrency, cancellation, trailers, limits, malformed-length handling, graceful shutdown, and dual-stack regression against HTTP/1.1, HTTP/2, and coroutines. It skips when TLS test certificates are unavailable.

External interop is optional and auto-detected or env-configured; each external command is bounded by a test-side timeout and skipped when the tool is absent:

| Variable / tool | Purpose |
| --- | --- |
| Homebrew `curl --http3-only` (auto on macOS) or `QB_HTTP3_CURL` | curl-driven interop |
| `QB_HTTP3_NGHTTP3_CLIENT=/path/to/nghttp3-client` | nghttp3 reference client |
| `QB_HTTP3_H3SPEC=/path/to/h3spec` | h3spec conformance |
| `QB_HTTP3_EXTERNAL_SERVER_URL=https://host:port/path` | run `qb::http3::Client` against a live server |
| `QB_HTTP3_EXTERNAL_INSECURE=1` | accept self-signed external endpoints |
| `QB_HTTP3_EXTERNAL_EXPECT_STATUS` / `QB_HTTP3_EXTERNAL_EXPECT_BODY` | external assertions |

## See also

- [HTTP/2 Protocol](./17-http2-protocol.md) — the TLS-only sibling transport and the dual-stack partner
- [HTTPS & SSL/TLS](./18-https-ssl-tls.md) — certificate setup shared by HTTP/2 and HTTP/3
- [Async HTTP Client](./14-async-http-client.md) — callback and coroutine client patterns
- [Routing Overview](./03-routing-overview.md) · [Request Context](./10-request-context.md) — the Router and Context types reused unchanged by HTTP/3

---

Previous: [HTTPS & SSL/TLS](./18-https-ssl-tls.md)
Next: [WebSocket](./20-websocket.md)

---

Return to [Index](./README.md)
