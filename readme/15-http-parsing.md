# HTTP message parsing and framing

> **Audience:** Contributor · **Status:** stable · **Verified-against:** qbm-http @ qb 3.3.0 (C++20 default, C++23 supported)

How raw bytes off a qb-io socket become a `qb::http::Request` or `qb::http::Response`: the llhttp-backed `qb::http::Parser`, the `qb::protocol::http` framing layer that drives it, and the security limits that gate every message.

**Prerequisites:** [Core concepts](./01-core-concepts.md) for `Request`/`Response`/`Headers`, and [the message body deep dive](./02-body-deep-dive.md) for `qb::http::Body` over `qb::allocator::pipe<char>`. **See also:** [Advanced topics](./16-advanced-topics.md) for pipelining, [WebSocket](./20-websocket.md) for the post-upgrade frame protocol, and the doc map [`README.md`](./README.md).

## What this page covers

This is the HTTP/1.1 parsing internals. You almost never call any of it directly — the server router, the async client functions, and `http1::Client` all sit on top of it. Read this when you are writing a custom transport, debugging a framing edge case, or need to understand exactly which messages the parser rejects and why.

Two types do the work, both in the `1.1/protocol/` headers:

- `qb::http::Parser<MessageType>` (`src/qbm/http/1.1/protocol/base.h`) — a thin C++ wrapper around the vendored **llhttp** C parser. It owns parser state and the in-progress message.
- `qb::protocol::http::base<IO_Handler, Trait>` (same file) — a `qb::io::async::AProtocol` that frames a byte stream into discrete messages, with `server<IO_Handler>` and `client<IO_Handler>` specializations (`src/qbm/http/1.1/protocol/server.h`, `src/qbm/http/1.1/protocol/client.h`).

HTTP/2 and HTTP/3 do **not** use this parser. HTTP/2 framing lives under `2/protocol/` (HPACK + RFC 9113 frames, see [HTTP/2 protocol specifics](./17-http2-protocol.md)); HTTP/3 framing is delegated to nghttp3 under `3/protocol/` (see [HTTP/3](./19-http3-protocol.md)). This page is HTTP/1.1 only.

This module is a **compiled library**, not header-only — the parser templates are header-defined, but the vendored llhttp C sources (`qbm/http/not-qb/llhttp`) are compiled into `qbm::http` itself. See [Core concepts](./01-core-concepts.md) for the integration recipe.

## The llhttp dependency

`Parser` wraps **llhttp**, the parser that powers Node.js. Its C sources are vendored under `qbm/http/not-qb/llhttp` and built as an `OBJECT` library target named `llhttp`, whose objects are part of libqbm-http: no llhttp archive is built, linked, exported or installed, so packaging qbm-http never collides with a system llhttp's `libllhttp` file. That target has **no public include directory**. Its single public header lives with the module's own headers, at `qbm/http/src/qbm/http/vendor/llhttp.h`.

<!-- src: qbm/http/CMakeLists.txt:64,188; qbm/http/not-qb/llhttp/CMakeLists.txt:8,58 -->

```cmake
# qbm/http/CMakeLists.txt — llhttp is a build dependency of qbm-http,
# not a header you pull in yourself.
add_subdirectory(not-qb/llhttp)                            # an OBJECT library
target_sources(qbm-http PRIVATE $<TARGET_OBJECTS:llhttp>)  # its objects live in libqbm-http
```

This is a **fork**, not a swappable dependency, so `qbm::http` owns the name rather than publishing it: the vendored copy renames llhttp's public symbols from the upstream `llhttp_*` prefix to a `http_*` prefix — the parser handle is `http_t`, the settings struct is `http_settings_s`, error codes are `http_errno_t`, and the entry points are `http_init` / `http_execute` / `http_resume`. A system llhttp cannot substitute for it, and conversely an installed `qbm-http` must not drop a file called `llhttp.h` on a consumer's include path. The vendored parser is upstream llhttp 9.5.0 with those names; `THIRD-PARTY-NOTICES` lists everything that differs, none of it a line of the parser itself, and `not-qb/llhttp/vendor.py` writes the copy from a release. On x86-64 with GCC or Clang it is compiled twice, once with SSE4.2, and `http_execute` takes that one on a processor that has it, so a build for any x86-64 reads long fields with it too; MSVC and `clang-cl` compile the first alone. Hence the `vendor/` location and the spelling `<qbm/http/vendor/llhttp.h>` (`types.h`), which resolves through the same `qbm/` include root as every other qbm header, in the build tree and in an installed tree alike. It is pulled in transitively via `<qbm/http/http.h>` and used directly by `src/qbm/http/1.1/protocol/base.h`. The `http_method` and `http_status` enums that back `qb::http::Method` and `qb::http::Status` are the same llhttp enums (see [Core concepts](./01-core-concepts.md)).

Its functions also link under their own names: the `http_` prefix is Node's older http_parser's too, and two names are shared outright (`http_should_keep_alive`, `http_errno_name`), so every function the fork defines links as `qb_` + its upstream name — `http_execute` is `qb_llhttp_execute` in the archive. The vendored header declares them under those names and gives each its `http_` spelling as an inline function, so source keeps writing `http_execute`; it defines no macro for them, and a program's own member or function of the same spelling is left alone (Huly QB-1284). `qbm-http-test-unit-llhttp-link-names` links an http_parser stand-in beside qbm-http and checks both run their own code, and `qbm-http-test-unit-llhttp-symbols` fails on any exported `http_*` left unrenamed (Huly QB-1139).

llhttp is event-driven: you feed it bytes with `http_execute`, and it invokes callbacks as it crosses each boundary of the message (message-begin, URL, status, header field, header value, headers-complete, body, message-complete). `Parser` registers a fixed `static const http_settings_s` table and translates those callbacks into mutations on the message it is building.

## `qb::http::Parser<MessageType>`

`Parser` is templated on the message type and lives in `namespace qb::http`:

<!-- src: src/qbm/http/1.1/protocol/base.h:205,238-239,914-915,935-936,1070-1071,1087-1088,1106-1107 -->

```cpp
#include <qbm/http/http.h>

template <typename MessageType>      // qb::http::Request or qb::http::Response
struct qb::http::Parser : public http_t {
    http_errno_t parse(const char *buffer, std::size_t size);  // feed bytes
    void         reset() noexcept;                             // clear state for a new message
    void         resume() noexcept;                            // continue after the headers pause
    [[nodiscard]] MessageType &get_parsed_message() noexcept;  // the in-progress message
    [[nodiscard]] bool         headers_completed() const noexcept;
};
```

`MessageType` selects the parsing mode through `MessageType::type` (`HTTP_REQUEST` or `HTTP_RESPONSE`), so the same code parses requests on the server and responses on the client. `Parser` derives from `http_t` itself, so the llhttp fields it sets — `content_length`, `error_pos`, `status_code`, `http_major`/`http_minor` — are members you read directly off the parser after `parse()` returns.

### The parsing contract

- **`parse()` is incremental.** Call it repeatedly with successive byte ranges; the parser keeps state across calls. A return of `HPE_OK` means "consumed everything, need more data."
- **The parser pauses at end-of-headers.** The `on_headers_complete` callback returns `HPE_PAUSED` *by design*, so `parse()` returns `HPE_PAUSED` and `headers_completed()` flips to `true` the moment the header block is complete. This lets the framing layer inspect the headers (content length, transfer encoding, upgrade) before committing to read the body.
- **`resume()` clears the pause** so the next `parse()` continues into the body. Call it only after `headers_completed()` is true.
- **`reset()` returns to a clean state** for the next message. It re-initializes llhttp, placement-constructs a fresh `MessageType` (it deliberately avoids assigning into a moved-from message — `onMessage()` moves the message out before resetting), and clears the body buffer and all bookkeeping.
- **`on_message_complete` returns `1`,** which surfaces as `HPE_CB_MESSAGE_COMPLETE`. The framing layer keys off that specific code on the body/resume path (see below).

```mermaid
flowchart TD
    F["parse(bytes) — incremental feed"] --> CB["llhttp callbacks:<br/>message-begin · URL / status · header field / value"]
    CB --> HC{"headers complete?"}
    HC -- "no (HPE_OK, need more)" --> F
    HC -- "yes → HPE_PAUSED" --> INSPECT["framing layer inspects headers<br/>content-length · transfer-encoding · upgrade"]
    INSPECT --> RES["resume() → parse() continues into the body"]
    RES --> MC{"message complete?"}
    MC -- no --> RES
    MC -- "yes (HPE_CB_MESSAGE_COMPLETE)" --> DONE["onMessage() moves the message out → reset()"]
    DONE --> F
```

Here is the contract exercised directly, taken from the test suite:

<!-- src: tests/unit/http1/http1-parse-limits.cpp:140-148 -->

```cpp
#include <qbm/http/http.h>
using namespace qb::http;

Parser<Request> parser;
std::string raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

// Header-only request: the parser pauses at end-of-headers.
assert(parser.parse(raw.data(), raw.size()) == HPE_PAUSED);
assert(parser.headers_completed());
assert(parser.content_length == 0u);   // no framing field — see "Body framing" below
```

And fragmented input — the case the framing layer is built around — reassembles correctly:

<!-- src: tests/unit/http1/http1-parse-limits.cpp:204-221 -->

```cpp
Parser<Request> parser;
// A single header split across five parse() calls.
parser.parse("GET / HTTP/1.1\r\nHost: h\r\nX-Cus", 30);   // HPE_OK
parser.parse("tom-Hea",                                7);   // HPE_OK
parser.parse("der: value-",                           11);   // HPE_OK
parser.parse("part-1",                                 6);   // HPE_OK
parser.parse("part-2\r\n\r\n",                        10);   // HPE_PAUSED

assert(parser.get_parsed_message().header("X-Custom-Header") == "value-part-1part-2");
```

### Callbacks and message construction

`Parser` registers a fixed callback table (`static const http_settings_s inline settings`); the callbacks that carry meaning are these. You do not call them — they are the bridge between llhttp's event stream and the `Request`/`Response` you get back.

| llhttp callback | What `Parser` does |
| --- | --- |
| `on_url` | (requests only) Sets `msg.method()` from the parser's method and appends URL bytes into an owning buffer. Tolerates a URL split across calls. |
| `on_url_complete` | (requests only) Reads the target into `msg.uri()` once it has ended, by its form (RFC 9112 §3.2), through `qb::http::origin::request_target_uri()` -- in place, with `qb::io::uri`'s readers, never through a uri built apart and moved in (two moves of its strings and its query map, 830 instructions a request on g++ 14): an origin-form target (`/path?query`) with `qb::io::uri::read_origin_form()`, so `//a/b` is the path `//a/b` and the authority is `Host`'s, never the `a` a URI reference names; an absolute-form one with `qb::io::uri::read_absolute_form()`, a URI with a host and no userinfo; the authority-form of a CONNECT request, and only of it, with `qb::io::uri::read_authority_form()`; the asterisk-form of an OPTIONS request, and only of it, as `*`. The path of either of the first two may hold `[`, `]` and `|`, which a browser sends unencoded (`qb::io::is_request_path_character()`, Huly QB-1187). Any other target -- a fragment, `*` for another method, a path byte a request path may not hold (`/a^b`, `/a{b}`, `/a\b` sent raw) -- fails the message with the refusal 400 (Huly QB-1177), and a target the uri cannot store, its copy or its query map, with 503 (Huly QB-1248): one with a byte the parser refuses reached the route of the empty path, a fragment the route of its path, a GET `*` a 404. A request line llhttp refuses at or just after its target (`?x`; `HPE_INVALID_URL`) is answered 400 the same way by the protocol's `fail_message()`, where the connection closed on silence. |
| `on_status` | (responses only) Sets `msg.status()` from `parser->status_code`. |
| `on_header_field` / `on_header_value` | Accumulate the current name/value pair into owning `std::string`s; on the next field, push the completed pair into `msg.headers()`. Multiple values for one name are stored as a vector. A value ends at its last octet that is no whitespace: llhttp drops the spaces and tabs before it, the parser those after it (RFC 9112 §5, Huly QB-1186), in a header section and a trailer section alike. |
| `on_headers_complete` | Flushes the last header pair, sets `msg.major_version`/`minor_version`, validates transfer encoding and a request's `Host` field (see below), sets a bodyless response's length to 0, sets `msg.upgrade` and `msg.keep_alive`, then **returns `HPE_PAUSED`**. The parser fills the raw header map only: the typed `content_type()` derives from the raw `Content-Type` header on its first read, on every framing path — the Content-Length, empty, HEAD and close-delimited paths never reach `on_message_complete` — and a message nobody asks never parses it. |
| `on_body` | Appends body bytes into an internal `qb::allocator::pipe<char>` (`_chunked`), enforcing the chunk and total-body limits. |
| `on_message_complete` | Moves the accumulated body into `msg.body()` (the body adopts the buffer, `Body::operator=(pipe<char> &&)`) and returns `1`. |

`msg.keep_alive` is computed here from llhttp's `http_should_keep_alive`; it is the HTTP/1.x persistence decision and is ignored by HTTP/2 and HTTP/3 (those set `stream_id` instead — see `message_base.h`).

> **Header callbacks APPEND across `http_execute` calls — the header block really is fed incrementally.** `on_header_field` / `on_header_value` append into `_last_header_key` / `_last_header_value` and clear only on a field↔value transition, committing each completed pair into `msg.headers()` exactly once; `on_url` accumulates through `_url_buffer` the same way. A name or value split across any number of `parse()` calls therefore reassembles correctly, which is what lets the framing layer feed only the newly-arrived bytes (next section). Do not re-feed the whole buffer to "protect" a split header: that is the O(n²) shape this design replaced. <!-- src: qbm/http/src/qbm/http/1.1/protocol/base.h:1372-1381 -->

## The framing layer: `qb::protocol::http::base`

`qb::protocol::http::base<IO_Handler, Trait>` is a `qb::io::async::AProtocol`. A protocol's job in qb-io is to answer one question — *does the input buffer hold a complete message yet, and if so how big is it?* — via `getMessageSize()`, and then to hand that message to the I/O component via `onMessage()`. See the [protocol interface](https://github.com/isndev/qb/blob/main/src/qb/io/async/protocol.h) for the full contract.

The two specializations are:

<!-- src: src/qbm/http/1.1/protocol/server.h:45-46; src/qbm/http/1.1/protocol/client.h:48-49 -->

```cpp
namespace qb::protocol::http {
    template <typename IO_Handler>
    class server : public base<IO_Handler, qb::http::Request>  { /* parses requests  */ };

    template <typename IO_Handler>
    class client : public base<IO_Handler, qb::http::Response> { /* parses responses */ };
}
```

Both are wired in by the server/client session types as `using protocol = qb::protocol::http::server<IO_Handler>;` (and `::client`). You normally reach them through `qb::http::make_server` or `http1::make_client`, never by hand.

### `getMessageSize()` — framing in three phases

`getMessageSize()` is called on the hot path every time bytes arrive. It runs the parser against the *unconsumed* portion of the I/O input pipe (`_io.in()`) and returns the size of one complete message, or `0` (`IProtocol::kNoMessage`) when more data is needed. A server's io is told what a read brought of a request -- its first byte, a piece of its body not yet complete -- through `http1_request_progress()`, and restarts its inactivity timeout (Huly QB-1248; [inactivity timeout](./16-advanced-topics.md)): never inside a header section, which has the timeout from its first byte.

<!-- src: src/qbm/http/1.1/protocol/base.h:714,893,1288-1295,1359-1361,1401-1442,1444-1452,1454-1479,1502-1510,1569-1576 -->

**Phase 1 — headers.** While `headers_completed()` is false, it feeds **only the bytes that arrived since the last call**, and none past the section's raw bound or the connection's read cap, whichever is lower — `parse(buf + header_parsed, bound - header_parsed)`, see [the limits](#security-limits-and-rejected-messages) — and returns 0 immediately when nothing is new (`total <= header_parsed`). If that returns `HPE_OK` (headers still incomplete), it refuses a section that has passed its bound, or that takes the whole of the connection's read cap unended (431, Huly QB-1435), or records `header_parsed = total` and returns 0, keeping llhttp's incremental state rather than resetting it; the header callbacks append across calls, so a split name or value still reassembles. Cost is therefore **linear** in header bytes. (It formerly reset the parser and re-fed the whole buffer on every arrival: O(n²) in the header size with the *peer* controlling the segmentation — a 793 KB header block delivered in 64-byte segments cost ~1.5 s of parsing on a single-threaded `VirtualCore`, i.e. a remote CPU denial of service from one legal request. Do not reintroduce it.) If the parse ends without the headers completing and without `HPE_OK`, the message failed: a request refused for a limit or for its target is handed to the session, which answers it 414, 431, 413 or 400 (`fail_message()`, Huly QB-168, QB-94, QB-1177); anything else marks the protocol `not_ok()`. Once the parser pauses (`HPE_PAUSED`), `body_offset` is computed from `error_pos` (llhttp's absolute "where I stopped" pointer) relative to `begin()`, and `header_parsed` is cleared.

**Phase 2 — HEAD / bodyless responses.** On the client side, if the I/O handler exposes `http1_response_body_forbidden()`, it is asked once, when each response begins (`header_parsed == 0` in phase 1), and its answer handed to the parser (`_body_forbidden`, protected, which the protocol's parser type exposes). When it is true (a response to a HEAD request, where the server sends headers describing a body that is not actually transmitted), framing stops at the end of the headers and returns the header size. This is detected with a `requires`-expression, so handlers that do not opt in are unaffected. The parser reads the declared length of a HEAD's response as none, as for `1xx`, `204` and `304`, so a response to HEAD that declares past `max_body_size` is delivered, its status and header section with it, its body empty, and a kept-alive connection serves the next request. The parser refused it at the end of the header section, before the handler was asked, and the client lost the response and the connection, though no body was coming (Huly QB-1248).

**Phase 3 — body.** With headers in hand:

- **Chunked** (`Transfer-Encoding` present): `resume()` the parser and feed the post-header bytes. `HPE_CB_MESSAGE_COMPLETE` means the final chunk arrived — return the size of what the input still holds of the message, or 1, its last octet, when that size, framing counted, is past the read cap (the rest is dropped from the input first, Huly QB-1435); a `204` or a `304` that names a coding completes there at once, at its header section, llhttp ending it by its status (Huly QB-1248). `HPE_OK` means the message has not ended: llhttp has read every byte it was handed and keeps no pointer into them, and the parser holds the decoded body and fields, so the protocol drops them all from its input (`in().reset()`) and returns 0 — the header section, the chunk framing and the trailer section alike (Huly QB-1280). A read of the trailer section restarts no timeout: the section has the inactivity timeout once, from its last chunk. Anything else refuses the message (`fail_message()`): a server's session answers it, any other protocol is marked `not_ok()`.
- **Content-Length** (the common case): a length the connection's read cap cannot hold behind the header section — one no buffer can follow, when the cap is none — is refused first, 413 (`refuse_past_read_cap()`, Huly QB-1280). Otherwise the message is complete once `_io.in().size() >= body_offset + content_length`: the bytes in the input buffer are **copied** into the body's owning pipe (`keep_body()`) before the total size is returned, and an allocation that fails there refuses the message, 503. Until then return 0 and keep accumulating. A close-delimited response's body is copied the same way when the connection ends (`flush_eof()`).
<!-- src: qbm/http/src/qbm/http/1.1/protocol/base.h:1502-1514; qbm/http/src/qbm/http/body.cpp:723-725 -->

When `getMessageSize()` returns a non-zero size, qb-io consumes exactly that many bytes and calls `onMessage()`. If the protocol marks itself `not_ok()`, the framework disconnects the connection; a request a server's session answers with a refusal does not, and the session closes once that answer has left.

### `onMessage()` — dispatch

`server::onMessage` and `client::onMessage` are the dispatch step. Both are declared `noexcept` -- qb-io's `AProtocol::onMessage()` is not, and its read loop would end the connection with `handler_error` on what an override lets out (Huly QB-1283) -- so each wraps cookie parsing in a `try/catch` — a `Cookie` header over 16 KiB (the one refusal of the request parser, which drops a malformed pair and keeps the others) or a malformed `Set-Cookie` is logged and ignored rather than escaping to `std::terminate`. `std::bad_alloc` is neither: a request whose cookies there is no memory for is answered `503`, a response fails with `std::errc::not_enough_memory` (Huly QB-1284). The HTTP/2 and HTTP/3 servers parse the request's cookies under the same `try` before routing; the HTTP/2 server called the parser outside it until Huly QB-1174, and one request with a cookie name over 1024 bytes terminated the process. They then **move** the parsed message into the I/O handler and reset the parser:

<!-- src: src/qbm/http/1.1/protocol/server.h:77-106 -->

```cpp
void onMessage(std::size_t) noexcept final {
    auto &request_obj = this->_http_obj.get_parsed_message();
    try {
        request_obj.parse_cookie_header();          // may throw — contained here
    } catch (std::bad_alloc const &) {
        this->refuse_complete_message(qb::http::status::SERVICE_UNAVAILABLE); // not judged without its cookies
        return;
    } catch (const std::exception &e) {
        LOG_HTTP_WARN("Failed to parse Cookie header: " << e.what());
    } catch (...) {
        LOG_HTTP_WARN("Failed to parse Cookie header: unknown exception");
    }
    this->_io.on(std::move(request_obj));            // hand off to the session/router
    this->_http_obj.reset();                          // ready for the next message
}
```

Because the message is *owned* (header strings and a `Body` pipe, not views into the socket buffer), the handler may move it into a long-lived structure — the shared `Context`, a middleware chain, or a coroutine frame — and it stays valid after the socket read that produced it. The retired `server_view` / `client_view` variants used view semantics and could not satisfy that requirement; the qb-io input pipe may `memmove` or reallocate between reads. See [the request context](./10-request-context.md) for how ownership flows through the async pipeline.

After `_io.on(...)`, server sessions apply pipelining and keep-alive: while a response is in flight, further requests queue up to `max_pipelined_requests` (default 128); exceeding the cap disconnects with `DisconnectedReason::ByProtocolError`, and a request that finds no memory to queue in disconnects with `DisconnectedReason::Undefined`. When the parser-computed `keep_alive` is false (or the session overrides it), the server closes after `ResponseTransmitted`. See [Advanced topics](./16-advanced-topics.md).

## Body framing and the normalization rules

`on_headers_complete` settles the body length before a body byte is read, and rewrites a declared one only where the status or the method leaves no body:

<!-- src: src/qbm/http/1.1/protocol/base.h:703-720,785-787,882-888,890-892,1288-1295,1454-1457,1559-1567,1624-1631 -->

- **Header-only requests.** llhttp starts every message at a length of 0 and writes a declared length alone, so a request with no framing headers has an empty body (RFC 9112 §6.3) with no rewriting. A declared length is the peer's, 2^64-1 included, and meets the body limit like any other (Huly QB-1280).
- **Bodyless responses.** Responses with a `1xx`, `204`, or `304` status, and a response to HEAD the protocol names (`_body_forbidden`, phase 2 above; RFC 9110 §9.3.2), force `content_length = 0` regardless of any declared `Content-Length` header (RFC 9112 §6.3): no body limit, no reserve (Huly QB-1248). The test suite asserts this for both `304 Not Modified` and `204 No Content`. A response to HEAD is also marked `F_SKIPBODY` -- llhttp's own mark of one, which llhttp sets only when `on_headers_complete` returns 1, where this parser pauses -- so `http_should_keep_alive()` computes its keep-alive as for a message that ends at its header section: one with neither `Content-Length` nor `Transfer-Encoding` keeps its connection (RFC 9112 §6.3), unless it says `Connection: close` or is HTTP/1.0 without `keep-alive`. Unmarked, its keep-alive was computed as for a body delimited by the connection's close, and the persistent client retired a connection it could keep (Huly QB-1248). The mark changes nothing else here: the protocol frames such a response at its header section and resets the parser, which never runs past it. Every `1xx` is marked too (Huly QB-1248): a client handles an unknown one as interim (RFC 9110 §15.2), and llhttp, which ends `100`, `102` and `103` by their status and completes a `101` to leave for the upgrade, ended no other `1xx` at its header section when the parser was resumed on one naming `chunked`; a `101` still leaves for the upgrade, its `upgrade` flag set before the mark, and a `1xx` was already kept alive by its status.
- **Reservation.** When the body length is known and within `MAX_BODY_SIZE`, a `Parser` driven directly reserves its body buffer for that many bytes, at most `MAX_BODY_RESERVE_HINT` (64 KiB: the length is the peer's word) — one allocation instead of repeated growth when it reads the body (`resume()`, then `parse()`). The protocol, server and client, copies a `Content-Length` body from its input buffer instead and never writes that buffer, so its parser reserves nothing (`_reserve_declared_body`, turned off once when the protocol's parser is built; Huly QB-1248): before, a declared length past 4 KiB grew that buffer, up to the cap, and the connection held it until a chunked body took it over, and a declared body after a chunked one allocated a buffer it never wrote (8 KiB in 3.3.0). Only a chunked body is read into it, and `on_message_complete` moves it into the message. So from a connection's second chunked body (from the second body on, for a `Parser` driven directly) the buffer is null, and `Parser::body_buffer()` gives it the pipe's initial buffer when the first write fits there (Huly QB-1248: the first write took 8 KiB for a body of a few octets). `body_buffer()` tests the buffer in line and calls `restore_body_buffer()` (out of line, on the unlikely branch) only when it is null, and a declared length of 0 makes no call: a message whose buffer is there, or that declares 0, pays a compare; a body that finds the buffer null pays the call with the allocation it makes anyway.

## Security limits and rejected messages

The parser is hardened against framing attacks. Its limits are a `qb::http::request_limits` value -- the server's own, `set_request_limits()`, read when each request begins; their defaults are the constants of `namespace qb::http::protocol_limits` (`src/qbm/http/1.1/protocol/base.h`), `max_chunk_size` apart, which is 0, and 0 in any of them means no limit of that kind. Each is enforced *during* parsing: a message over one fails -- `HPE_USER`, or llhttp's own code after a callback it checks itself (`HPE_CB_HEADERS_COMPLETE`, `HPE_CB_URL_COMPLETE`, `HPE_CB_HEADER_VALUE_COMPLETE`, `HPE_CB_CHUNK_HEADER`) -- with the reason the parser gave it, which `http_get_error_reason()` reads (llhttp wrote its own reason over the parser's after those callbacks, `User callback error` among them, until 3.4: Huly QB-1279), and records the status that answers it as the parser's `refusal_status()` -- `414 URI Too Long` for the target, `431 Request Header Fields Too Large` for a field name, a field value or the number of regular fields of a section, `413 Content Too Large` for a chunk or the body. The server's session answers it with `Connection: close`, after every request received before it, then the connection closes after that delivery (Huly QB-168, QB-94); until 3.3 every breach but the body's closed the connection with no answer, against constants.

<!-- src: src/qbm/http/1.1/protocol/base.h:52-70 -->

| `request_limits` field | Default constant | Value | Enforced on | Answer |
| --- | --- | --- | --- | --- |
| `max_url_length` | `MAX_URL_LENGTH` | 8 KB (8192) | request URL/target | 414 |
| `max_header_name_length` | `MAX_HEADER_NAME_LENGTH` | 1 KB (1024) | each field name | 431 |
| `max_header_value_length` | `MAX_HEADER_VALUE_LENGTH` | 8 KB (8192) | each field value | 431 |
| `max_headers_count` | `MAX_HEADERS_COUNT` | 100 | fields per section -- the header section, then the trailer section on its own | 431 |
| `max_chunk_size` | none | none: what the body may still take | a single chunk of a request, by the size its chunk-size line declares | 413 |
| `max_body_size` | `MAX_BODY_SIZE` | 100 MB | declared `Content-Length` and accumulated body (`set_max_body_size` sets it alone) | 413 |

**A section's raw octets.** The limits above count names, values and fields; whitespace before a value, separators and empty lines before a start line are octets too. A section may take, for each field its limits allow, a name, a value and four octets (the colon, a space, the CRLF), then the CRLF that ends it and, for a header section, the target's limit and 64 octets (`section_bound()`): 930258 octets for a header section under the defaults, 922002 for a trailer section. A section within its field limits fits. Past the bound a request is answered 431 and a response fails, its client's error naming the section and its bound. A field limit of none gives a section no bound of its own: the connection's read cap is what holds it (Huly QB-1280).

**A chunked body's framing** is held to fixed rules, those of Go's `net/http` (Huly QB-1280). A chunk's size line — its size, its extensions, its CRLF — is 4096 octets at most, counted while it is in progress. Its size has 16 hexadecimal digits at most, leading zeros included. And each line's octets join a debt that its chunk's credit — 16 octets and twice the chunk's size — pays down, to 0 and no further: past 16 KiB the body is refused. Past a rule a request is answered 400 and a response fails, before the chunk limit or the body's bound (413) is applied to that chunk. Each rule is a function of the message's octets alone: the answer is the same wherever the reads cut them. A body streamed an octet at a time is inside the rules.
A request whose framing llhttp refuses -- a `Content-Length` that is no length (past 2^64-1, not a number, given twice or beside `Transfer-Encoding`), a `Transfer-Encoding` that has no value (Huly QB-1463), or that names `chunked` twice or not last, a chunk size llhttp refuses (not hexadecimal, or past 2^64-1) -- is answered `400 Bad Request` the same way, and so is one whose trailer section carries a field it must not (RFC 9112 §6.3, §7.1); until 3.4 each closed the connection with no answer (Huly QB-1248). So is any other request llhttp refuses as malformed -- its method, its version string, a field line, a line or a chunk not ended by CRLF, bytes that are no HTTP -- with no status of its own (RFC 9112 §2.2; until 3.4 it closed the connection with no answer, Huly QB-1248): only the header section's pause and an upgrade's are no refusal, and an io that cannot answer closes. A `Content-Length` given twice is refused even when the values agree (`1` and `1`, `1, 1`), a deliberate deviation from the "unless" of §6.3, which lets a recipient take the single value: llhttp, Node.js and nginx refuse it too, so no two parsers in a chain can disagree on the length. So is a `Transfer-Encoding` that ends in an empty list element (`chunked,`, `chunked ,`), a deliberate deviation from RFC 9110 §5.6.1.2, which lets a recipient ignore one: Transfer-Encoding is the field request smuggling plays on, and a value two parsers could read differently is refused. The refusal is llhttp's, which marks a body chunked only when `chunked` ends the field (`HPE_INVALID_TRANSFER_ENCODING`, no status of the parser's own: qb's own scan reads `chunked` last and passes it), and the rule above answers it `400`; a leading empty element, `,chunked`, leaves `chunked` last and is read as chunked (Huly QB-1248).

The body limit is checked twice: once against the declared `Content-Length` *before* any body buffer is reserved (so an oversized declaration is rejected before allocation), and again against the running total as body bytes arrive. The body's bound is that limit or, when the limit is higher or none, what the connection takes of a message: the protocol reads it as each message begins (`read_cap()`: the lower of the io's read cap, `max_read_buffer_size()`, and of its own bound on a message, `max_message_size()`, both of which a tcp session of qb-io's tells; an io that tells neither has none) and gives it to the parser as the body's ceiling (`set_body_ceiling()`, `body_bound()`), so a chunked body, whose input is released as it is read, is held to it too, and a declared length the cap cannot hold behind its header section is refused where that section ends (Huly QB-1280). A request's chunk is checked by the size its chunk-size line declares, when the line ends (`on_chunk_header`), before a byte of it is read, once the line's own rules (above) are settled: against what the body's bound leaves, and against `max_chunk_size` when the program sets one (Huly QB-1421; it was 16 MiB by default, compared until 3.4 with each piece read); a response's chunk is held by the body limit alone, as nothing is sized from a chunk's size and a client sets no limit of its own. qb's serializers write a whole chunked body as one chunk, which the chunk serializer writes as frames of 64 KiB, so a qb server whose chunk limit is at least 64 KiB takes what a qb client writes. Until 3.4 the chunk limit was compared with each piece of the body the parser was handed, which a reader hands no larger than a read (64 KiB on the server), so it stopped no chunk there, and it refused a `Content-Length` body a `Parser` driven directly was handed in one piece larger than it (Huly QB-1248). Whatever the limit, the protocol hands the refused request to the session (`http1_refuse_request`), which answers it once every request received before it is answered, and drops what the client sends meanwhile. The limits are read from the server when a request begins (the session's `http_request_limits()` hook), so a new value applies to the next request. The HTTP/2 and HTTP/3 servers take the same `request_limits` and give the same answers (Huly QB-94). On the client, the parser refuses a response that declares past the limit too (413), and the protocol fails (`not_ok()`: the request fails, the connection is dropped), but for a response to HEAD, which declares the length a GET's would have and has no body (RFC 9110 §9.3.2): the client's parser reads it as none (Huly QB-1248). A `Parser` driven directly, which nobody tells about the request, refuses it.

<!-- src: src/qbm/http/1.1/protocol/base.h:154-171,366-368,718-720,738-745,759-762,977-981,1024-1026; src/qbm/http/1.1/http.h:823-828,841-846,1096-1098 -->

Five rules go beyond size limits, all in `on_headers_complete`:

<!-- src: src/qbm/http/1.1/protocol/base.h:300-317,667-698,708-709 -->

- **The version.** A request whose major version is not 1 fails the message with the refusal `505 HTTP Version Not Supported` (RFC 9110 §15.6.6), answered as a target that names no resource is, before the `Host` rule and before a body byte. llhttp reads two such versions: HTTP/0.9 -- a request line with no version, ended by CRLF and read with the field lines that follow it, or `HTTP/0.9` written out (a line with no version that ends in LF alone is refused by llhttp, and answered `400`: Huly QB-1463) -- and `HTTP/2.0`, which is no text protocol. Until 3.4 both were served as HTTP/1.x: `GET /admin` followed by an empty line with no version and no `Host` (the `Host` rule below exempts a version below 1.1), `GET / HTTP/2.0` with a `Host` as HTTP/1.1. qbm-http's HTTP/2 is TLS with ALPN only; an HTTP/2 client's cleartext openings keep their HTTP/1.1 answers: the prior-knowledge preface `PRI * HTTP/2.0` is refused 400 for its target `*` (on_url_complete, before the version is read), and an `Upgrade: h2c` request is an HTTP/1.1 request, served as one. A preface whose target names a resource (`PRI /x HTTP/2.0`) passes the target's check, and llhttp stops at its `SM` line, before any field, with a code of its own (`HPE_PAUSED_H2_UPGRADE`): it is answered 400 as any request llhttp refuses (above; until 3.4 the connection closed with no answer, Huly QB-1248).
- **Request smuggling.** A message carrying both `Transfer-Encoding` and `Content-Length` is rejected -- a request answered `400 Bad Request`, then the connection closed (RFC 9112 §6.1). This is the classic TE.CL / CL.TE smuggling vector. llhttp refuses it at the second of the two field lines (`"Content-Length can't be present with Transfer-Encoding"`, or the reverse), before `on_headers_complete`, whose own check (`"HTTP Transfer-Encoding with Content-Length is forbidden"`) is what a lenient llhttp would reach.
- **Transfer-Encoding allowlist.** Only a single `chunked` token is accepted. Any other value — `gzip, chunked`, a second encoding, anything non-`chunked` — is rejected (`"Unsupported HTTP Transfer-Encoding"`): a request is answered `501 Not Implemented` when a coding other than `chunked` precedes a final `chunked` -- one the server does not implement (RFC 9112 §6.1) -- and `400 Bad Request` otherwise, its length unknowable (§6.3), then the connection closes. `chunked` named twice is `400`, never that `501`: applied twice it is no framing (§6.1). llhttp refuses both shapes of it for a request, on one field line or on two, before the scan is reached, and the scan's own verdict is `400` as well -- it was `501`, reachable only behind an llhttp told to let every coding through, which qb never sets (Huly QB-1248). A `CONNECT` request that names any coding is answered `400` too: it has no content (RFC 9110 §9.3.6). Until 3.4 one that named `chunked` was routed at the end of its header section, as a `CONNECT` with no content is, and what followed was read as the next request of the connection -- a request written right behind the header section, where a peer that reads the coding sees a chunked body, was served; one that named `gzip, chunked` was answered `501` (Huly QB-1248). A `CONNECT` that declares a `Content-Length` other than 0 is answered `400` as well, for the same reason: until 3.4 that many octets were read as its content, so a request written behind its header section was swallowed, where llhttp -- and any peer that ends a `CONNECT` at its header section -- reads the next request (Huly QB-1248). A `Content-Length` of 0 declares no content and is accepted. The exception is a response to HEAD (`_body_forbidden`), a `204` or a `304`, which is accepted whatever coding it names (a field with no value names none, and llhttp refuses it on every message: Huly QB-1463): a response to HEAD and a `304` may carry the one the origin would have applied (RFC 9112 §6.1), a `204` that names one breaks §6.1, and all three end at their header section whatever their fields say (§6.3), so nothing follows to decode (Huly QB-1248; the client refused them, and lost the response and its connection). Every `1xx` passes too: it ends at its header section (§6.3), and the parser marks it `F_SKIPBODY` (above), so llhttp ends it there when the protocol resumes the parser. A `1xx` that named a coding other than `chunked` alone was refused, whatever its status; one that named `chunked` was read as a chunked body once the protocol resumed the parser -- the final response's status line taken for a chunk size, the request failed with its connection -- unless llhttp ended it by its status (`100`, `102`, `103`) or completed it to leave for the upgrade (`101`) (Huly QB-1248). A response with a body is held to `chunked`, which is all qb decodes. `Transfer-Encoding` beside `Content-Length` is refused on every message, by llhttp at its field line. The check scans the field lines in place over views, allocating nothing (Huly QB-1248): it split them into a vector of strings, two allocations or more for every message that named a coding.
- **HTTP/1.0 with `Transfer-Encoding`.** HTTP/1.0 defines no transfer coding, and a peer that sends one over it may place the end of the message elsewhere: a recipient treats the framing as faulty and closes the connection after processing the message (RFC 9112 §6.1). The message is processed -- a `chunked` body is read as one, any other coding refused as above -- and its `keep_alive` is false whatever `Connection: keep-alive` says: `on_headers_complete` clears llhttp's keep-alive flag on every message that carries the field, a request's or a response's, and every version but HTTP/1.1 reads that flag. The server closes after its answer and the client retires the connection after the response, one to HEAD or a `204` included. An interim response is such a message too: after `HTTP/1.0 100 Continue` that names a coding, the persistent client retires the connection once the final response is delivered, whatever that one says. The session's keep-alive override keeps no such connection either (`qb::http::internal::session::keep_alive()`, described with the session). `Transfer-Encoding` beside `Content-Length` is refused on HTTP/1.0 as on HTTP/1.1. Until 3.4 such a request kept its connection when it asked to, and a request pipelined behind it was served (Huly QB-1248). Other servers settle the same message differently: nginx answers it `400`, Go's `net/http` ignores the field on an HTTP/1.0 message; qb follows the wording of §6.1.
- **The `Host` field** (RFC 9112 §3.2, Huly QB-1186). An HTTP/1.1 request carries one — an HTTP/1.0 request may carry none —, no request carries two field lines of it, and its value is empty (a target URI with no authority) or an authority `qb::http::origin::is_request_authority()` accepts: a reg-name or an IPv4 address, or an IPv6 literal, and an optional port no greater than 65535. Anything else fails the message with the refusal `400`, answered as a target that names no resource is. An origin-form target's authority *is* that field (§3.3); an absolute-form target (§3.2.2), and CONNECT's authority-form (§3.3), names its own and the field is ignored — still required and checked, it then reads the target's authority as the client wrote it, so `header("Host")` names one authority, whichever form the target had; an HTTP/1.0 request with such a target that sends no `Host` has none, and its URI names the authority.

<!-- src: src/qbm/http/1.1/protocol/base.h:413-504,596,676,700-702 -->

<!-- src: src/qbm/http/1.1/protocol/base.h:268-285 -->

No exception leaves a callback. llhttp is C and calls each callback from its own frames, which an exception must not unwind: every callback is `noexcept`, and one that fails to allocate -- storing the target, a field line, the `Host` value an absolute-form target rewrites, a chunk, a trailer field -- refuses the message with `503 Service Unavailable`, answered as any refusal (another exception, which none of them throws today, would be `500`). Until 3.4 the exception unwound through llhttp to the protocol's `noexcept` `getMessageSize()` and terminated the process. Reading the target itself goes through `qb::io::uri`'s readers, `noexcept` as every parse of a uri is: an allocation failure there still terminates, inside qb's code.

These are exercised directly against `Parser`:

<!-- src: tests/unit/http1/http1-parse-limits.cpp:61-178 -->

```cpp
Parser<Request> parser;

// Oversized URL → rejected (not HPE_OK).
std::string big_url = "GET /" + std::string(protocol_limits::MAX_URL_LENGTH + 1, 'x') + " HTTP/1.1\r\n\r\n";
assert(parser.parse(big_url.data(), big_url.size()) != HPE_OK);

// TE + CL → smuggling defense.
parser.reset();
std::string smuggle = "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n";
assert(parser.parse(smuggle.data(), smuggle.size()) != HPE_PAUSED);

// "gzip, chunked" → not on the allowlist.
parser.reset();
std::string bad_te = "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
auto err = parser.parse(bad_te.data(), bad_te.size());
assert(err != HPE_OK && err != HPE_PAUSED);
assert(std::string_view(http_get_error_reason(&parser)) == "Unsupported HTTP Transfer-Encoding"); // QB-1279
```

## Serialization (the reverse direction)

Parsing turns bytes into objects; serialization is the inverse, and it is **not** part of `Parser`. It is a `qb::allocator::pipe<char>::put<>` specialization for each message type, declared in `request.h` / `response.h` and defined in `request.cpp` / `response.cpp`:

<!-- src: qbm/http/src/qbm/http/request.h:429; qbm/http/src/qbm/http/response.h:632; qbm/http/src/qbm/http/request.cpp:435-437; qbm/http/src/qbm/http/response.cpp:442-444 -->

```cpp
template <>
qb::allocator::pipe<char> &
qb::allocator::pipe<char>::put<qb::http::Request>(const qb::http::Request &r);

template <>
qb::allocator::pipe<char> &
qb::allocator::pipe<char>::put<qb::http::Response>(const qb::http::Response &r);
```

These write the request line / status line, the headers, and the body to the output pipe — `out() << response_obj;` is how a session emits a response. Both carry the version of the connection, not the message's: `HTTP/1.0` for a message set to 1.0, `HTTP/1.1` for any other (`qb::http::detail::http1_version()`), so a request or a response received over HTTP/2 or HTTP/3 (2.0, 3.0) and forwarded over HTTP/1.1 goes out as `HTTP/1.1`, where it went out as `HTTP/2.0` or `HTTP/3.0` until 3.4 -- a request a qbm-http server answers 505, a status line no HTTP/1.1 client parses. The status line carries the code's reason phrase (`HTTP/1.1 404 Not Found`, `Status::str()`), and header names go out in lower case (`content-type: ...`), the form `Headers` keys them by. They add a `Content-Length` header when one is absent and the body is non-empty — never a `Host` field, which every client of the module sets itself and which a request written by hand needs to reach a qbm-http server (Huly QB-1186) —, and they enforce the same `protocol_limits`: serializing a message whose body, headers, or estimated wire size exceeds the limit throws `std::length_error`. Each writes a COMPLETE message: a chunked body ends with its last-chunk `0\r\n\r\n`, an empty one included. The request serializer also refuses, before writing anything, a request-target byte the request line cannot carry — SP, HTAB, CR, LF, NUL, any other control, DEL: `qb::io::uri` keeps the raw bytes of a query, so percent-encode them — a method llhttp does not name (a default-constructed `Request` has none), and a URI that failed to parse; an empty path is sent as `/` (RFC 9112 §3.2.1). Every refusal comes before the first byte is written, so the pipe keeps the messages queued before a refused one. A chunked message's announced trailer fields (its `Trailer` header), then its `trailers()`, are written after the last chunk instead of in the header section, and the parser stores every field of a received trailer section in the message's `trailers()` -- and, for 3.x, in its headers too (Huly QB-1073) — the HTTP/2 and HTTP/3 contract — refusing a message whose trailer section carries a field that frames, routes or manages the connection (Huly QB-1067). See [the message body deep dive](./02-body-deep-dive.md) for how the body is laid out in the pipe.

`out << qb::http::MessageHead{msg}` writes the start line and the header section and nothing after them — no body, no last-chunk — with the same validation. The HTTP/1.1 server session serializes every `HEAD` response that way, whatever framing headers it carries, and it is the head to write before a body you stream yourself as `Chunk`s.

<!-- src: qbm/http/src/qbm/http/message_base.h:394-400; qbm/http/src/qbm/http/request.h:439; qbm/http/src/qbm/http/response.h:642 -->

## After the upgrade: WebSocket

The HTTP/1.1 parser handles only the *opening* handshake of a WebSocket connection — the HTTP `GET` upgrade request and the `101 Switching Protocols` response. Once the connection calls `switch_protocol` with `qb::http::ws::protocol<IO_>` and it succeeds, the same socket is parsed as RFC 6455 frames by an entirely different protocol (`qb::protocol::ws_internal::base`), not by `qb::protocol::http::base`. The framing rules, limits, and state machine for that phase are covered in [WebSocket](./20-websocket.md).

## Pitfalls

- **Feed only new bytes to an incremental parser.** The header-field and header-value callbacks append fragments across `http_execute` calls. A custom driver passes each newly arrived range once, keeps parser state between reads, and never re-feeds bytes already consumed; the framing layer does the same with `header_parsed`. Replaying the whole input buffer would duplicate parsed data and restore the old quadratic work. Reset only between messages or after an error.
<!-- src: qbm/http/src/qbm/http/1.1/protocol/base.h:588-641,1401-1442 -->
- **A `Parser` may be copied or moved mid-message.** It keeps no pointer to itself — its callbacks find it through the `http_t` llhttp executes — so a copy continues the parse into its own message and leaves the source alone, at any phase.
- **`reset()` before reuse, always.** A `Parser` carries the previous message's state until reset. The framing layer resets after every `onMessage()`; a hand-rolled loop must too. `reset()` is also what makes the parser usable after an error.
- **`content_length == 0` does not mean "no `Content-Length` header."** A request with no framing headers has a length of 0, and the parser sets a `1xx`/`204`/`304` response's to 0 even when a (misleading) `Content-Length` header was present. Read the body, not the raw header, to know what arrived.
- **The parsed body owns its bytes before `onMessage`.** Inside `getMessageSize()`, the body's bytes are copied into its pipe (`keep_body()`). `onMessage()` moves that owning message to the handler. Do not keep a reference to `get_parsed_message()` across `parse()`, `reset()`, or message delivery.
<!-- src: qbm/http/src/qbm/http/1.1/protocol/base.h:1509-1514,1559-1567; qbm/http/src/qbm/http/body.cpp:723-725; qbm/http/src/qbm/http/1.1/protocol/server.h:77-106 -->
- **The limits are the server's.** `set_request_limits()` (and `set_max_body_size()` for the body alone) is read when each request begins; 0 means none, and the defaults are the `protocol_limits` constants, but for `max_chunk_size`, 0. With a limit of none, or one higher, the connection's read cap (`QB_MAX_READ_BUFFER_SIZE`, 200 MB) is the body's bound, and a request past it is answered 413 (Huly QB-1280); the session leaves the transport's generic message cap (`QB_MAX_MESSAGE_SIZE`) to the protocol, which states its bounds and answers a breach -- a body at the default cap plus its header section was past it, and was cut with no answer (Huly QB-168). A session that lowers it (`set_max_message_size()`) has it for every body, answered 413, whether one read brings the message or several: a declared one must fit behind its header section, a chunked one is held to it alone, its header section apart (Huly QB-1380). A header section past it, or not ended within it, is answered 431 (Huly QB-1435). The HTTP/2 and HTTP/3 layers keep their own framing limits (`qb::http2::protocol_limits`, nghttp3's), and their servers take the same `request_limits` with the same answers (Huly QB-94); a client reads responses under the defaults.
- **This is HTTP/1.1 only.** Neither `Parser` nor `qb::protocol::http::base` is involved in HTTP/2 (`2/protocol/`) or HTTP/3 (`3/protocol/`) framing; what the three share is `request_limits` and its defaults. Do not reason about h2/h3 framing from this page.

## See also

- [Core concepts](./01-core-concepts.md) — `Request`, `Response`, `Headers`, `Method`/`Status`, and the build/integration recipe.
- [HTTP message body deep dive](./02-body-deep-dive.md) — `qb::http::Body` over `qb::allocator::pipe<char>`, chunks, and compression.
- [Advanced topics and best practices](./16-advanced-topics.md) — pipelining, keep-alive, and performance.
- [HTTP/2 protocol specifics](./17-http2-protocol.md) and [HTTP/3](./19-http3-protocol.md) — the other framing layers.
- [WebSocket](./20-websocket.md) — the RFC 6455 frame protocol the connection switches to after the upgrade.
- The doc map: [`README.md`](./README.md).
