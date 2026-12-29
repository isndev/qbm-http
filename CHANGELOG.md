# Changelog

All notable changes to the qbm-http module are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the module tracks the qb framework's
[Semantic Versioning](https://semver.org/). Framework-wide policy is in the qb
[VERSIONING](https://github.com/isndev/qb/blob/main/VERSIONING.md) document.

## [Unreleased]

### Added

- **The HTTP/3 client answers `max_body_size()`, as the two others do (Huly QB-1284).** It is the limit
  `set_max_body_size()` sets: 64 MiB by default, zero for none. `max_http3_body_size()`, its only name in 3.3.0, still
  answers.

- **The end of a connection carries its error, a response an HTTP client made itself carries the failure it was made
  for, and the HTTP/1.1 clients can give up the TLS truncation check (Huly QB-1284).** `Response::failure`, a
  `std::error_code`, is empty for a server's response. One the client made holds the error that cut the connection
  (`std::errc::connection_reset`, `qb::io::ssl::error::stream_truncated`) or a `qb::http::client_errc`. Test it, not the
  text. `qb::http::safe_to_send_again(failure)` is `true` only when no server processed the request.
  `qb::http::event::disconnected` gains `error_code` and `message`; reason 0, `ByUser`, is also the peer's end: read
  `error_code`. The event is 224 octets, was 4; a `Response` is 24 larger. A body delimited by the close fails over TLS
  without `close_notify` (under Changed). To accept it: `set_ignore_tls_truncation()`, `tls_truncation::ignore()` as a
  verb's last argument, `RedirectOptions::ignore_tls_truncation`. An HTTP/1.1 response whose `Content-Encoding` cannot
  be decoded is 502, was 400. `ws::CloseResult::clean` is new. Structured bindings of these structs must name every
  member.

- **A response body streams on HTTP/2 and HTTP/3 too, and `qb::http::sse` writes Server-Sent Events over the stream on
  every protocol (Huly QB-86).** There, `Context::begin_stream()` (the HTTP/1.1 entry below) sends DATA frames. Without
  a `Content-Length`, the framing is `stream_framing::end_of_stream`, and a `Transfer-Encoding: chunked` is dropped.
  `pending()` also counts what the HTTP/2 windows hold back, and what an HTTP/3 peer has not acknowledged. An `abort()`
  or a cancellation resets the stream alone. An HTTP/2 server's HTTP/1.1 connection buffers. `ctx->begin_sse(options)`
  or `qb::http::sse::begin(ctx, options)` returns an `sse::Stream`, or `nullptr` where the response cannot stream, then
  answered 500, or the request is over. Write with `send()`, `send_async()`, `comment()`, `retry()`; finish with
  `end()` or `abort()`. `heartbeat(interval)` keeps a quiet stream alive: set it below the session's inactivity timeout
  (60 s by default) and HTTP/3's QUIC idle timeout (30 s). Also new: `sse::last_event_id(request)`, `sse::format`,
  `comment_line`, `retry_line`. See `readme/16-advanced-topics.md`.

- **A streamed static download its client stops taking is ended at an idle deadline, 60 s by default, and under a
  minimum rate when one is set (Huly QB-1212).** A static file over `stream_threshold` now streams (under Changed).
  When none of its waiting bytes is accepted for `StaticFilesOptions::stream_idle_deadline`, it is ended as by
  `abort()`: the connection closes on HTTP/1.1, the stream alone is reset on HTTP/2 and HTTP/3. The clock runs only
  while bytes wait, so a slow but steady client finishes. Change it with `with_stream_idle_deadline()`; zero disables
  it. `with_stream_min_rate(bytes_per_second, window)` also ends a download accepted more slowly than that over a
  sliding window (`stream_min_rate`, 0 for none, `stream_min_rate_window`, 10 s). On a stream of your own both are off:
  set them at any time with `ResponseStream::set_idle_deadline()` and `set_min_rate()`, read them with
  `idle_deadline()`, `min_rate()`, `min_rate_window()`, `accepted()`. A floor also cuts a slower producer, if bytes
  always wait.

- **A streamed body is coded on the fly: `CompressionMiddleware` sets a content coding on the stream `begin_stream()`
  creates, so a static file over `stream_threshold` leaves compressed when the client accepts it (Huly QB-1208).** Put
  `CompressionMiddleware` before the handler or the static files. It codes a stream when the client accepts a coding
  the build has, for a compressible type, but never a range, a head with a `Content-Encoding`, a declared length under
  `min_size_to_compress` or an HTTP/1.0 request. The head then has `Content-Encoding`, `Vary: Accept-Encoding`, a weak
  `ETag`, no `Content-Length` and no `Accept-Ranges`. `written()` and `streamed_bytes()` count the bytes before coding.
  A body read whole changes too: a 206 is no longer compressed, and a compressed answer has a weak `ETag` and no
  `Accept-Ranges`. To set a `qb::http::stream_filter` of your own, call `Context::set_stream_coding()` in a
  `PRE_RESPONSE_SEND` hook while `Context::stream_beginning()`; `ResponseStream::filter()` reads it. A zlib coder holds
  about 384 KiB a stream.

- **Cross-site request forgery protection: `qb::http::CsrfMiddleware` and `qb::http::CsrfOptions` (Huly QB-95).** Add
  `router().use(qb::http::csrf_middleware<S>())`. An unsafe request that a browser sends from another site's page is
  answered 403, with the `qb::http::CsrfVerdict` as text, or what `on_reject()` writes. `GET`, `HEAD`, `OPTIONS` and a
  request with neither `Sec-Fetch-Site` nor `Origin` pass. `trusted_origin("https://app.example.com")` and
  `exempt(predicate)` let others through. `CsrfOptions::tokens(secret)` adds a signed double-submit cookie,
  `__Host-csrf`: the secret has 32 bytes or more, and the build `QB_HAS_SSL`. An unsafe request echoes the token in
  `X-CSRF-Token` or a `_csrf` form field; a page reads it in `qb::http::csrf_token_slot`. `session_binding(fn)` ties it
  to a session. An invalid option throws `std::invalid_argument`. `CsrfOptions::check(request, secure_connection)`
  gives the verdict alone, and the factory tag is `qb::http::middleware::tags::csrf`. A WebSocket upgrade is a `GET`:
  check its `Origin` yourself. Serve only the host names you expect: a DNS-rebound name passes. See
  `readme/08-standard-middleware.md`.

- **A response body streamed as it is produced, with backpressure, on HTTP/1.1 (Huly QB-86).** Set the status and
  headers, then call `ctx->begin_stream()`: the head leaves at once, and you write the body. It returns `nullptr` once
  the context is over. `write(bytes)` answers `taken`, `wait` (nothing written: drain, then write it again),
  `too_large` or `closed`. When `needs_drain()`, use `co_await stream->drain()` or `on_drain(fn)`, one waiter at a
  time. The high mark is 1 MiB (`set_watermarks()`, or `set_stream_high_watermark()` for a session). `complete()` is
  ignored while the stream is open. Dropped before `end()`, it is aborted and the connection closes. A declared
  `Content-Length` is enforced; without one the body is chunked. HTTP/1.0 without a length, a status without a body, or
  a session that is no `qb::http::streaming_session` gets a buffered stream, sent whole at `end()`. After a `write()`
  that threw, `written()` tells whether the piece was taken. `AccessLog` logs `Context::streamed_bytes()`. See
  `readme/16-advanced-topics.md`.

- **Client statistics snapshot cost instrument (Huly QB-248).** This entry changes no function.
  `qbm-http-bench-http2-client-loopback` and `qbm-http-bench-http3-client-loopback` each have two new cells
  (`BM_H2_StatsSnapshotUnrequested`, `BM_H2_StatsSnapshotRequested` and their `BM_H3_` forms). They run the same 32
  GETs without and with one `get_stats()` in every response callback. The read costs less than the benches resolve,
  under about 60 ns a response.

- **`qb::http1::Client::set_max_body_size(std::size_t)` and `max_body_size()` (Huly QB-1248).** The persistent HTTP/1.1
  client takes the largest response body it accepts: `qb::http::protocol_limits::MAX_BODY_SIZE` (100 MiB) by default, 0
  for none, read as each response begins. A body that declares its length past it fails before a byte of it is read, a
  chunked or close-delimited one once the bytes it delivered pass it, with a 502 whose error names the limit. It had no
  setting: the constant was every response's bound. The one-shot verbs stay on the default, the persistent client is
  the way past it; the HTTP/3 client's `set_max_body_size` takes 0 for none too, now written.

- **`qb::http2::Client::set_max_body_size(std::size_t)` and `max_body_size()` (Huly QB-1248).** In 3.3.0 the constant
  `qb::http::protocol_limits::MAX_BODY_SIZE` (100 MiB) bounded every response body of the persistent HTTP/2 client. It
  is now the default, and 0 sets no limit. A response that declares a longer `content-length` is refused at its header
  block, one that delivers more at the `DATA` frame that passes the limit. Its stream alone is reset
  (`ENHANCE_YOUR_CALM`): the connection serves its other requests. The request fails with a 502 whose text names the
  limit, "HTTP/2 response body exceeds the client's limit of N bytes", where 3.3.0 said "exceeds configured limit".

- **`http2_sweep_streams(now)` on the HTTP/2 server session, and
  `cleanup_idle_streams(now, max_idle, max_incomplete, max_unanswered)` and `has_streams()` on its protocol (Huly
  QB-1248).** The session's own timer already calls `http2_sweep_streams(std::chrono::steady_clock::now())` while
  `has_streams()`: the connection has streams, or a refused header block left open (under Fixed). Call it for a sweep
  before the next tick, or in a test that steps the time; never give a `now` earlier than in a previous call. It
  returns the number of streams reset, 0 on a session that does not run HTTP/2 or whose connection ended or left it.
  `cleanup_idle_streams()` takes the bounds; a `max_unanswered` of zero or less is none. Its two-argument form remains.
  The rest concerns an io of your own: if it has `protocol()`, that must answer the protocol it runs, since a server
  protocol that reads another one there writes nothing. If it has `http2_refused_block_open()`, this is called when a
  refused header block stays open.

- **An HTTP/2 IO handler may keep the clock that two guards of the protocol read (Huly QB-1270).** The guards are the
  bucket of the frames that make no progress and the server's Rapid Reset guard, which now ages a request (Huly
  QB-1282); the entries of both are under Fixed. They read `std::chrono::steady_clock`, unless your IO handler has
  `std::int64_t no_progress_clock_seconds() const` (`qb::protocol::http2::keeps_no_progress_clock`), for example to step
  the time in a test. In the bucket, a clock that reads earlier counts one second. The Rapid Reset guard takes the
  difference of two whole-second readings: a request less than one second old is within `RAPID_RESET_WINDOW_SECONDS` for
  sure, one less than two by the readings' phase. So such a clock counts monotonic seconds: one that jumps ahead ages
  every request past the window, one stepped back keeps every request young.

- **`Http2GoAwayEvent::sent` says who sent an HTTP/2 GOAWAY (Huly QB-1270).** The client and server protocols dispatch
  `qb::protocol::http2::Http2GoAwayEvent` for the `GOAWAY` they receive and for the one with an error that they send.
  The new `bool sent` is `true` for the second. `debug_data` changes with it (the entry on `debug_data`, under
  Changed). The event also gains `responses_begun`, the client's streams above the last identifier on which a response
  had begun. The constructor's new trailing parameter is `false` by default, so code that builds the event as before
  compiles. A structured binding of the event must name its five members. Rebuild what includes the struct.

- **`Http2StreamErrorEvent` says who ended an HTTP/2 stream, and two events are new (Huly QB-1284).**
  `qb::protocol::http2::Http2StreamErrorEvent` gains four members. `sent`: this endpoint reset the stream. `body_limit`:
  it did so for a response body past its limit. `own_request`: it did so for its own request, whose trailer section it
  could not send. `response_begun`: the peer reset a stream on which a response had begun. The constructor's new
  trailing parameters are `false` by default, so code that builds the event as before compiles. A structured binding of
  the event must name its seven members. Rebuild what includes the struct. An IO handler of `ClientHttp2Protocol` that
  has an `on()` for them is also told `Http2StreamLeftEvent`, when a stream has left the client's map, and
  `Http2StreamLimitEvent`, when the server's limit of concurrent streams changes: `max_concurrent_streams`, `0xFFFFFFFF`
  for none.

- **A WebSocket client type that declares `on(qb::io::async::event::eos &&)` is told when everything it wrote has left
  (Huly QB-1284).** Concerned: a type `T` of yours that derives from `qb::http::ws::WebSocket<T, Transport>`. 3.3.0
  never called this handler. If your type already declares one, it now runs.

### Changed

- **Both timeout setters of `qb::http2::Client` are `noexcept` (Huly QB-1473).** `set_connect_timeout()` and
  `set_request_timeout()` were not, where those of the HTTP/1.1 and HTTP/3 clients are.

- **The request contexts of the three clients have more members (Huly QB-1284).** `RequestContext` of `qb::http1`,
  `qb::http2` and `qb::http3`, and `BatchRequestContext` of the last two, hold what the deadline of a request, its place
  in a batch and the queue of the requests that wait need. A program that reads their members by name compiles as
  before; a structured binding of one must name them all. HTTP/1.1's `BatchRequestContext` is unchanged.

- **`push_requests({}, nullptr)` returns `true` on the HTTP/1.1 client, as on the two others (Huly QB-1284).** 3.3.0
  returned `false`. The three clients now document one contract. The return value says whether every request was
  admitted, the callback brings the answers: `false` may come with a batch under way, so never send it again for that.
  A request past the pending bound is answered 503 at its index, and the call returns `false`. A batch without a
  callback is refused, unless it is empty.

- **`disconnect()` no longer throws what a callback throws, on the three clients (Huly QB-1284).** It logs the
  exception and gives every other answer. In 3.3.0 the exception left `disconnect()` on the HTTP/2 and HTTP/3 clients,
  and on HTTP/2 the callbacks after it were not called. A `try` around `disconnect()` for that purpose can go: catch
  inside the callback.

- **A request of the HTTP/1.1 client has one timeout, from its push to its final response (Huly QB-1284).** In 3.3.0
  the wait in the queue and the wait for the answer each had the whole `set_request_timeout()`. The time a request
  spent queued now counts, as on the two other clients: 408 when it expires in the queue, 504 once sent. A program that
  queues many requests behind slow ones may need a longer timeout.

- **A request keeps the `set_request_timeout()` in force when it is pushed, on the three clients (Huly QB-1284).** A
  later change is for later requests: it neither shortens, lengthens nor lifts the limit of one already pushed, and a
  request pushed with zero or less has none. In 3.3.0 the HTTP/2 client gave the latest value to every request not
  answered yet, the HTTP/1.1 client gave a queued request the value of the moment it was sent, and the HTTP/3 client
  compared a request's age with the value of the moment its timer fired. Set the limit before the push. A coroutine
  pushes at its first `co_await`, and each member of a batch takes the limit of its batch.

- **The HTTP/2 client keeps a request past the server's stream limit queued until a stream leaves (Huly QB-1284).**
  3.3.0 answered a request past the server's `SETTINGS_MAX_CONCURRENT_STREAMS` 503, "Failed to send HTTP/2 request". It
  now waits in the client's queue -- its deadline (408 `timeout`), the pending bound and the `unavailable` of a GOAWAY
  or a close apply -- and is sent once a stream leaves, whatever ended it, or the server raises its limit. The client's
  own bound, `set_max_concurrent_streams()` (100 by default), counts the requests in flight. Until the server's first
  SETTINGS the client assumes a limit of 100. A server that allows fewer than were sent by then refuses the others:
  each fails 502 `not_processed`, safe to send again; the client does not resend it. "Failed to send HTTP/2 request"
  remains for what the protocol refuses, such as a header list past the server's `SETTINGS_MAX_HEADER_LIST_SIZE`.

- **The HTTP/3 client keeps a request past the server's QUIC stream credit queued until the server raises it (Huly
  QB-1284).** A QUIC server gives its client a credit of streams (100 by default on a qb server) and raises it as
  streams end. In 3.3.0 a push that sent one past it threw `std::runtime_error`, and the request's callback was never
  called. The request now waits in the queue: its deadline (408 `timeout`, "while pending"), the pending bound and the
  `unavailable` of a GOAWAY or a close apply to it, and it is sent when qb-io tells the credit raised
  (`event::stream_limit_raised`). A stream the transport still refuses fails its own request, 503 `unavailable`,
  nothing of it written, and closes nothing: `push_request()` never throws for it. The client reads the credit from
  `endpoint::bidirectional_streams_left()`; with a QUIC backend of yours (`set_backend()`) whose `local_streams_left()`
  gives no value, no request waits for it.

- **A response its connection's close delimits is complete only at a clean end, every connection error a failure
  carries is named, and a last response is told transmitted only once it was all written to the socket (Huly
  QB-1284).** Concerned: a response with neither `Content-Length` nor `Transfer-Encoding`, to an HTTP/1.1 client or a
  one-shot verb. 3.3.0 delivered it as complete whatever ended the connection. Any end but the peer's own clean one
  (over TLS, its `close_notify`) now fails it, `502`, the error named; so does, on macOS, a reset right after a FIN.
  For a server that omits the `close_notify`: `set_ignore_tls_truncation(true)`, `qb::http::tls_truncation::ignore()`
  as a verb's last argument, or `RedirectOptions::ignore_tls_truncation`. Other failures name their error too. New in
  the client protocol: `ends_cleanly()`, `cut_of()`, `cut_by()`, `failed_response()`. A server session tells
  `ResponseTransmitted` only once the last response was all written; an error before keeps reason 0
  (`qb::http::detail::closing_reason()`).

- **A function that asks for memory is no longer declared `noexcept` (Huly QB-1284).** Refused it, each ended the
  program; the `std::bad_alloc` now goes to its caller. `qb::http::Body`'s assignments; `Headers::content_type()`,
  which parses the header at its first read; `std::to_string` of a `qb::http::method` and of a `qb::http::status`;
  `qb::http::date`'s `format_http_date()`, `format_cookie_date()`, `now()` and `to_string()`; `auth::Manager`'s
  constructor and `set_options()`, and `AuthMiddleware::with_options()`; `regex_match_with_timeout()`;
  `CompressionOptions` and `RateLimitOptions`, their ready-made forms, and the constructors of the two middlewares;
  `name()` of every middleware of the module and `get_node_name()` of a route and of a group; the functions of the
  HTTP/2 protocol classes that build a frame, `send_request()` and `send_rst_stream()` among them. A program that calls
  them compiles as it did; one of its own `noexcept` functions that calls them ends the program where the call used to.

- **What there is no memory to judge is not refused (Huly QB-1284).** When a check meets a `std::bad_alloc`, the
  exception leaves the middleware as any other of a task does, and the request is answered 500. In 3.3.0 it became a
  verdict: 401 from `auth::Manager` and the JWT middleware, the validator given to `with_validator()` included; a user
  read with some of its roles; an allowed origin answered as refused by the CORS middleware; a form read by the
  reCAPTCHA middleware as one without its token; another client name in the rate limiter, when the extractor given to
  it threw; 400 from a validator whose sanitizer, parser or rule threw it; 403 from the static files middleware for a
  path the system had no memory to resolve. The new CSRF middleware keeps the same rule. A program that calls
  `CorsOptions::is_origin_allowed()` itself receives the exception too.

- **`Body::try_as<T>()` throws `std::bad_alloc` and is no longer `noexcept` (Huly QB-1284).** It returned
  `std::nullopt`, what it returns for a malformed body, for one there was no memory to convert: a handler answered 400
  to a sound request. Every malformed body is `std::nullopt` as before.

- **A request whose cookies there is no memory for is answered 503 (Huly QB-1284).** The three servers handed it over
  with an empty jar, as they do a `Cookie` header over 16 KiB, and the application judged a request that said something
  else. On HTTP/1.1 the connection closes after the answer, on HTTP/2 and HTTP/3 the stream alone ends. A client's
  response whose `Set-Cookie` fields there is no memory for fails with `std::errc::not_enough_memory`.

- **Upgrade note: a one-shot verb keeps a copy of a callback given by name (Huly QB-1284).** After `auto callback =
  ...; qb::http::GET(request, callback);`, 3.3.0 kept a reference to `callback` and read it when the answer came. The
  eight verbs now own what they call later: a temporary is moved in, a name is copied, and `std::ref(callback)` shares
  yours, to be kept alive until it is called. A name whose copy may not be the same callable no longer compiles, as for
  qb-io's `connect()`. Write `std::move(callback)` or `std::ref(callback)` for a type that does not copy, a
  `std::function`, a `mutable` lambda with a capture or an object whose call operator is not const. Write
  `std::ref(callback)` for a polymorphic class that is not `final`, a CRTP base or a class that shares itself. The verbs
  that follow redirects, the persistent clients, the WebSocket client, routes, hooks and drains copy a name, as before.

- **Requests of the HTTP/2 client that time out together are answered oldest first; the client arms its request timeout
  from two requests, and a firing reads the requests that are due (Huly QB-1284).** In 3.3.0 requests in flight that
  expired together received their 408 in the order of a hash table. They now receive it oldest first, by send order
  when two are of one age; the expired queued requests follow, in queue order. With different limits, a shorter one can
  make a later request due first. With one common limit, a firing reads the expired requests and the first survivor of
  each list.

- **A request of the HTTP/2 client that fails on its stream is found by that stream (Huly QB-1284).** Nothing a program
  sees changes. When a stream was reset, 3.3.0 walked its requests in flight to find the request. The client now looks
  it up by its stream: one entry read, whatever their number. A timeout and a push that throws do the same. Two
  requests on streams of one number, from two connections, are found as before.

- **Requests of the HTTP/2 client whose bodies wait for the connection's window send first to wait, first served, and a
  WINDOW_UPDATE of the connection reads the streams that hold data (Huly QB-1284).** The body that has waited longest
  now sends its DATA first when a `WINDOW_UPDATE` of the connection arrives, and the next ones follow until the
  connection's window is spent. One that its own stream's window holds back keeps its place. In 3.3.0 the order was a
  hash table's: a body could wait behind those of requests sent after it. The frame reads the waiting streams only, not
  every stream of the connection. There is nothing to write in a program.

- **While an HTTP/1.1 or HTTP/2 server drains, a session's end asks the sessions that took part and reads no slot of
  the session table (Huly QB-1284).** Nothing a program sees changes. In 3.3.0 a draining server walked its session
  table at each session's end. It now asks the sessions it remembers from its last walk, up to the first that still
  takes part, and walks the table again only when none of them does. The drain is reported at the same moment, also
  when a session stops or begins to take part because the program switched its protocol.

- **The HTTP/3 client finds the request it cancels or times out by its id (Huly QB-1284).** Nothing a program sees
  changes. `cancel_request(id)` and a request's own timer look the request up in an index by id: one entry read,
  whatever the number of requests in flight.

- **A step of the HTTP/3 client about one request that waits reads that request (Huly QB-1284).** Nothing a program
  sees changes. `cancel_request(id)`, a request's own timer and a push that throws find a waiting request by its id and
  read none of the others, whatever their number. A step about a request in flight reads none of those that wait.
  Requests still leave in the order they were pushed.

- **An HTTP/3 request the client stops is cancelled when the stop arrives; a server's early answer to an upload is read
  whole (Huly QB-1284).** This needs a qb whose native QUIC backend is built on ngtcp2 1.24.0 or later; with an older
  one, a stop is known when the stream closes, as in 3.3.0. When a client stops reading a response, the server cancels
  the request at once: its context reads cancelled, a streamed response's producer is told, and the stream is reset
  both ways. What the client still sends on it is dropped and starts no handler. On the HTTP/3 client, a server that
  stops reading an upload to answer early is no failure: the rest of the body is given up, and the answer is read
  whole.

- **The HTTP/3 client's failure text for a connection's close says what its code is a code of (Huly QB-1284).** A
  request failed by its connection's close carried the close's reason and its bare number -- "(266)". QUIC's transport
  codes and HTTP/3's share 0x0100 and up: 266 is H3_MISSING_SETTINGS as the server's HTTP/3 code, a TLS alert 10
  (unexpected_message) as its QUIC transport code (CRYPTO_ERROR). The text now names the space qb-io tells with the
  close -- "(266, the server's HTTP/3 code)", "(266, the server's QUIC transport code)", "this client's" for a close
  of its own, "a system error" for its socket's --, and the number alone where none is told. Only the failure's text
  changes; its `client_errc` value does not.

- **The HTTP/3 client's ownership against its own callbacks is written at its constructors (Huly QB-1284).** A client
  that a `std::shared_ptr` owns, as `make_client()` gives it, may drop its last reference from its own callbacks: a
  response's, a failure's, a connect callback. The client lives until that callback has returned, and is released on
  the next loop turn, or at its next entry when that deferral cannot be allocated. A client destroyed directly from
  its own callback is undefined behaviour, as in 3.3.0. A Debug build of the module stops there and says so, for the
  HTTP/1.1 and HTTP/3 clients. An HTTP/2 client that no `std::shared_ptr` owns is refused every connect, request and
  batch, and the callback of that answer may destroy it (Huly QB-1363).

- **A server's lifetime against its own callbacks is written down, the same for HTTP/1.1, HTTP/2 and HTTP/3 (Huly
  QB-1284).** Do not destroy a server from inside its own handlers, hooks, middleware, cancel or completion callbacks,
  a `drain()` report included, nor from a session type's constructor or destructor. Stop it and let the call return, or
  hand its destruction to `qb::io::async::defer()`. Anything else is undefined, as in 3.3.0. An HTTP/3 server's QUIC
  endpoint refuses it with a line on stderr when control reaches it, which nothing promises. `std::exit()` from any of
  these places is legal and exits, as in 3.3.0. See "Server lifetime" in `readme/01-core-concepts.md`.

- **The name `inactivity_timer_t` is reserved in an HTTP/1.1 or HTTP/2 server session type (Huly QB-1248).** Each
  server session names its inactivity timer so, for qb-io's `extractSession()`, which stops that timer (Fixed: "An
  HTTP/1.1 or HTTP/2 server session keeps the first reason it ended with"). A session type that declares an
  `inactivity_timer_t` of its own no longer compiles, and inside a class deriving from a server session an unqualified
  `inactivity_timer_t` names the session's alias, not one at namespace scope (in a class template, whose base is
  dependent, the unqualified name is still the namespace's).

- **The HTTP/3 server gives up a response its client takes nothing of for 30 s (Huly QB-1304).** Its stream is reset,
  `H3_REQUEST_CANCELLED`, and the connection serves on. The bound is HTTP/2's:
  `qb::http3::constants::STREAM_IDLE_TIMEOUT`. 3.3.0 kept such a response until its connection ended. A client that
  takes some of it every 30 s is served, however slowly, and a response behind others on the connection moves with them.
  A handler that has not answered and a streamed response with nothing to send have no bound here: a silent event stream
  still ends at QUIC's idle timeout. New: `http3_sweep_streams(now)` on the server runs at once the sweep that each
  connection's timer runs every 5 s while it has requests. In a program with an owner of its own for the HTTP/3 engine,
  a connection of the server role now arms that timer; its sweep is
  `cleanup_idle_streams(now, max_idle, max_incomplete)`.

- **The HTTP/3 server resets a request whose body stops for 10 s (Huly QB-1304).** No octet of the body of a request
  that is not complete came for `qb::http3::constants::STREAM_INCOMPLETE_TIMEOUT`, HTTP/2's bound: its stream is reset,
  `H3_REQUEST_CANCELLED`, its handler never called, and the connection serves on. 3.3.0 waited as long as the connection
  lived. A slow body that moves is served, however slow. The bound is each request's own: one whose client sends its
  body only after another's, more than 10 s later, is reset too, as on HTTP/2. A header section has the same time to
  end. What a refused request leaves open, answered `413`, `414` or `431` and never ended by its client, is reset by the
  same bound once the answer was taken.

- **The HTTP/2 server bounds a stream by whose turn it is, on every connection (Huly QB-1248).** A request whose
  handler writes nothing for the session's inactivity timeout (60 s by default) is reset `RST_STREAM(CANCEL)`, its
  context cancelled, promised streams too; 3.3.0 allowed 30 s, checked only when a write left bytes queued. For a long
  poll or silent event stream, write a heartbeat or raise that timeout, the whole connection's. Now always checked: 10
  s without an octet of a request's body, 30 s for a response its peer does not take. A slow but steady transfer is no
  longer reset. A refused header block left open 10 s ends the connection. Responses waiting for one credit take turns,
  a DATA frame each. `reset_stream()` returns `false` on a session extracted or whose protocols were cleared.
  `cleanup_idle_streams(max_idle, max_incomplete)` counts a dispatched request's idle time from the sweep that sees its
  dispatch.

- **An HTTP/1.1 request is cancelled with its connection, whoever ended it (Huly QB-1284).** Only the peer's end
  cancelled it: after a local `disconnect()`, the inactivity timeout or the deadline of a drain, the handler went on
  for an answer that could not leave, `is_cancelled()` false, the hooks and the observers told of no cancellation.
  HTTP/2 and HTTP/3 cancel it in every case, and HTTP/1.1 does now. A handler that goes on after its own `disconnect()`
  must not count on `complete()`: it does nothing on a cancelled request.

- **The HTTP/1.1 server checks the `Host` field -- one, naming a host and an optional port, or the request is answered
  400 --, an absolute-form target's authority is the field's value, and a field value ends at its last octet that is no
  whitespace (Huly QB-1186).** An HTTP/1.1 request without `Host`, any request with two, or a value that is not a host
  and an optional port (`a b`, `u@a`, `a:99999`) is now answered `400` and the connection closes; 3.3.0 served them.
  HTTP/1.0 may send none, and an empty value is accepted. If you write a request with `pipe << request`, set `Host`:
  the serializer adds none, the module's clients do. With an absolute-form target or a `CONNECT` the field is still
  required, and `header("Host")` reads the target's authority instead. The spaces and tabs at the end of any field
  value, trailers included, are dropped. The grammar is `qb::http::origin::is_request_authority()`.

- **A request whose framing is refused is answered `400`, then the connection closed (Huly QB-1248).** Concerned: a
  `Content-Length` that is no number, past 2^64-1, given twice or beside `Transfer-Encoding`; a `Transfer-Encoding`
  that names `chunked` twice or not last; a chunk size that is not hexadecimal or past 2^64-1; a field the trailer
  section must not carry. 3.3.0 closed the connection with no answer. The HTTP/1.1 server now answers `400 Bad Request`
  with `Connection: close`, then closes; nothing the request carried is served. A coding before a final `chunked`
  (`gzip, chunked`) is answered `501 Not Implemented`. An io of your own that has `http1_refuse_request()` is called
  for these too; the parser's `refusal_status()` gives the status of its own refusals. A response whose framing is
  refused still fails the client's request.

- **Every malformed request is answered `400`, then the connection closed (Huly QB-1248).** The entry above, for the
  rest of what llhttp refuses: a method or a field name that is no token, a version such as `HTTP/9.9`, a CR with no
  LF, a control byte in a field value, bytes that are no HTTP. 3.3.0 closed the connection with no answer. A refusal
  with a status of its own keeps it (a limit, a target, `Host`, the version, a framing). The answer waits behind the
  requests still in flight: their responses, which the close used to cut, now go first. Nothing pipelined behind a
  request that carries `Connection: close` is answered. A `Content-Length` given twice is refused even when the values
  agree. An io without `http1_refuse_request()` closes, and a response still fails the client's request.

- **A request's chunk is held to its limits by the size it declares, before a byte of it is read (Huly QB-1248,
  QB-1421).** The HTTP/1.1 server compared `max_chunk_size`, 16 MiB by default, with each piece it read, 64 KiB at most:
  a larger chunk passed. By default a chunk now has no limit of its own (`0`): one that declares more than the body may
  still take is refused with `413 Content Too Large`. A `max_chunk_size` that a program sets holds as well, against the
  declared size: raise it for clients that send larger chunks -- qb 3.3.0's writes a chunked body as one. A response's
  chunk is held by the body limit alone. The serializer now writes a chunk past 64
  KiB as frames of 64 KiB, so a qb client passes a qb server whose chunk limit is at least that. A `Parser` driven
  directly no longer holds a `Content-Length` body to the chunk limit, and reports the refusal as
  `HPE_CB_CHUNK_HEADER`, no longer `HPE_USER`.

- **HTTP/2 and HTTP/3 refuse a CONNECT request, either shape (Huly QB-1177).** Neither server opens a tunnel. 3.3.0
  routed a CONNECT that carries `:scheme` and `:path` as a request on an ordinary path (on HTTP/3 only one written
  `connect`: nghttp3 closes the connection for capitals, and still does). It is now a stream error,
  `RST_STREAM(PROTOCOL_ERROR)` on HTTP/2 and `H3_MESSAGE_ERROR` on HTTP/3, as a CONNECT without them already was. A
  route registered for CONNECT is now reached over HTTP/1.1 alone.

- **A request field that cannot be sent refuses its request, the same way on the three clients: `400`, with a reason
  that names the field (a change of the clients' contract; Huly QB-1191).** Nothing of the request is written, and the
  connection stays. This covers, in the headers or `trailers()`: a name that is no token; a value with CR, LF, NUL, DEL
  or another control byte but HTAB; a length past `MAX_HEADER_NAME_LENGTH` or `MAX_HEADER_VALUE_LENGTH`; a field a
  trailer section must not carry (`content-length`, `host`). In 3.3.0 the HTTP/2 client dropped an invalid field and
  sent the rest, HTTP/3 answered `503`, and HTTP/1.1 `400` without the name. HTTP/1.1 sends and judges `trailers()`
  only with chunked framing. HTTP/2 and HTTP/3 drop connection-specific fields (`connection`, `te: gzip`), and the SP
  or HTAB at a value's edges. `ClientHttp2Protocol::send_request()` gives the reason in `std::string *field_refusal`.
  The `Response` serializer names the field too.

- **An HTTPS or `wss` connection qb ends now ends its TLS stream with a `close_notify`: an OpenSSL peer reads a clean
  end of stream where it read an unexpected EOF (qb 3.4, Huly QB-1270).** There is nothing to change in a program. When
  this side ends a TLS connection and has written all it queued, the alert now leaves before the TCP FIN. This covers
  the HTTPS/1.1 and HTTP/2 servers and clients, and `wss` sessions and clients; plain HTTP is untouched. An OpenSSL 3
  peer that read `SSL_R_UNEXPECTED_EOF_WHILE_READING` now reads `SSL_ERROR_ZERO_RETURN`. No alert leaves when queued
  output is dropped, nor when the peer ended with a bare EOF or a reset. A peer's own `close_notify` is answered. See
  qb's CHANGELOG, QB-1270.

- **An HTTPS/1.1 streamed response the server abandons ends its TLS session without the `close_notify`, so the peer
  reads the cut as one (Huly QB-1270).** This concerns `begin_stream()`, new in this release. A response cut short must
  not end like a complete one: the session ends its TLS stream without the alert of the entry above, and an OpenSSL
  peer reads `SSL_ERROR_SSL` after the bytes that left. It covers `ResponseStream::abort()`, an `end()` short of a
  declared `Content-Length`, a piece past it, a content coding that fails, a dropped stream, a cancelled context, the
  idle deadline, the rate floor, and a connection or a server that ends with the stream open. A session extracted
  (`extractSession()`) with a stream open marks its socket, whose next owner closes without the alert too. A response
  that completes keeps its alert. HTTP/2 and HTTP/3 reset the stream alone.

- **`Request` and `Response` build a message with no body without making one: their constructors are overloads, not one
  form with two defaulted arguments (Huly QB-1270).** Every call that compiled still does, and means the same.
  `Response{status}`, `Request{method, uri}`, `Request{uri}` and the forms with headers alone no longer make an empty
  `Body` to move it into the message.

- **A connection the HTTP/2 server or client ends for a flood is closed at once (Huly QB-1270).** qb-io now closes a
  connection this side ends after its peer: it reads what the peer still sends for `linger()`, up to 16 MiB (qb's
  CHANGELOG). A connection ended with `GOAWAY(ENHANCE_YOUR_CALM)`, which every flood rule sends, is closed at once
  instead: the server session and `qb::http2::Client` set a linger of zero for that close. The client then puts its own
  `linger()` back, unless the application set another, non-zero one meanwhile; a zero set during that close is
  replaced. There is nothing to write in a program.

- **The `debug_data` of a GOAWAY an HTTP/2 protocol sends itself is the frame's debug data alone (Huly QB-1270).** The
  client and server protocols dispatch `Http2GoAwayEvent` for their own `GOAWAY` with an error; its `debug_data` was
  the reason behind « GOAWAY sent by client: » or « GOAWAY sent by server: », and is the reason alone now, as on the
  wire, the new `sent` member telling the two apart (Added, above). A handler that recognised its endpoint's own
  `GOAWAY` by that prefix reads `sent` instead: it would take its own for the peer's without a word. The
  `qb::http2::Client`'s failure text is unchanged, « GOAWAY sent by client: <reason> », and the server session logs
  its own as « Sent GOAWAY to client », no longer as received.

- **The HTTP/2 server holds a promised request and a trailer section to the client's `SETTINGS_MAX_HEADER_LIST_SIZE`,
  as it holds a response's header list (Huly QB-1240).** `send_push_promise()` refuses a promised request past the
  bound with a new enumerator, `PushPromiseFailureReason::PEER_HEADER_LIST_SIZE_EXCEEDED`. The others keep their
  values; an exhaustive `switch` over the enum needs a case for it. `send_response()` refuses a response whose trailer
  section passes the bound: `RST_STREAM(INTERNAL_ERROR)`, `false`, nothing sent. A section that waited behind the body
  is judged again when it leaves, and past the bound then in force the stream is reset. 3.3.0 sent both. The size is
  counted as RFC 9113 §6.5.2 does: each name and value, and 32 octets a field.

- **Every chunked body of a kept HTTP/1.1 connection starts from the pipe's initial buffer, and the protocol reserves
  nothing for a declared body it copies (Huly QB-1248).** There is nothing to write in a program. From the second
  chunked body of a kept connection on, a request with a body of five octets takes 4344 bytes, where it took 8440. A
  body whose first chunk fits 4 KiB and that grows past it reallocates once more on the way. A connection no longer
  holds a buffer of up to 64 KiB for the `Content-Length` a header section declares. A `Parser` driven directly, by
  `Parser::parse()` past the headers, still reserves the declared length: it writes the body there.

- **A request no route answers costs less than in 3.3.0, and one a route answers does too (Huly QB-1284).** There is
  nothing to write in a program: `Allow`, path parameters and what a middleware sees are unchanged. A 404 on the first
  segment makes 10 allocations, where it made 16; a 405 and a route found make fewer too. One path costs more: one that
  spells `%5B`, `%5D` or `%7C`, which 3.3.0 did not decode, up to 9 % more instructions on a route found with Apple's
  clang and libc++, 0.3 % at most with g++ 14 and clang 22 on arm64 Linux. `qbm-http-test-unit-router-match` counts the
  allocations.

- **A plain HTTP/1.1 request costs less than in 3.3.0, its `Host` checked (Huly QB-1284).** There is nothing to write in
  a program. A request with no body makes one allocation fewer than in 3.3.0, and four fewer with two cookies. The
  `Host` check is new in this release (the entry on the `Host` field, above). A connection keeps the last `Host` it
  accepted, 259 octets at most, and compares the next one with it. Its first request, and one whose `Host` differs from
  the one before or is longer than what is kept, pays the whole check: more than in 3.3.0 for a long host or an IPv6
  address. `BM_Http1Connection_Request` times it.

- **The HTTP/1.1 parser checks a `Transfer-Encoding` field without an allocation (Huly QB-1248).** There is nothing to
  write in a program: the verdict is the same for every field. A message that names a coding, a chunked one included,
  makes at least two allocations fewer. `qbm-http-bench-http1-parser` gains `BM_Http1Parse_Chunked`, a chunked `POST`
  parsed whole.

- **The WebSocket frame decoder allocates nothing per frame (Huly QB-1247).** A frame's payload now lands in a buffer
  the connection keeps, 4 KiB from the handshake on. In 3.3.0 each frame allocated and freed 4 KiB. A frame that grows
  the buffer past 64 KiB frees it at its end, and the next frame allocates once. A handler can see one change: after
  such a frame, or after a client's Ping, Pong or Close handler moved `event.ws._data` out, an empty Ping, Pong or
  Close carries a null `event.data` with its size of 0. Copy it by its size.

- **The WebSocket frame decoder unmasks a payload eight octets at a time (Huly QB-1454).** There is nothing to write
  in a program. With cl 19.51 a masked text frame of 4 KiB is decoded in 40 % less time than in 3.3.0, one of 64 KiB in
  a third less; g++ 14 and clang 19 execute 95 % fewer instructions to unmask 4 KiB, and 6 to 18 more for a payload
  under 8 octets. The decoder handles the final partial group one octet at a time.
  `BM_WS_DecodeMaskedText` measures masked text frames.

- **A validation pattern and a CORS origin pattern are read in less time than in 3.3.0 (Huly QB-1454).** There is
  nothing to write in a program. The entry on patterns below describes the matching rules. The matcher reads
  a value in one loop and keeps a repeated character set (`[a-z]+`, `.*`) in place. With cl 19.51, matching
  a 2 KiB value against `^[a-z]+$` takes 36 % less time than with `std::regex` in 3.3.0. Matching the measured
  CORS origin pattern takes 28 % less time. `BM_Validation_AnchoredPattern`, `BM_Validation_PatternRuleFullMatch`
  and `BM_Cors_MatchRegex` time it.

- **The HTTP/2 server moves a regular field's NAME into the request beside its value (Huly QB-1216).** There is nothing
  to write in a program. The server used to copy each regular field's name into the request, and now moves it. A
  browser's request makes three allocations fewer, for its names past 15 octets.

- **A `Body` creates its pipe at its first write: an empty request or response body allocates nothing, and the HTTP/2
  request path no longer makes glibc consolidate its fast bins (Huly QB-1216).** In 3.3.0 every `Request` and
  `Response` allocated 4 KiB for its body, written or not. The pipe now comes with the first write: `operator=`,
  `operator<<`, the variadic constructor, `add_chunk`, or the non-const `raw()`. That `raw()` is a write even when you
  only read, and is no longer `noexcept`. Read a body you do not write through `size()`, `empty()`, `as<>()` or
  `std::as_const(body).raw()`, which create nothing. `Body::operator=(qb::allocator::pipe<char> &&)` is new and moves a
  pipe of your own in. A browser's HTTP/2 request asks for 8 KiB less on the server.

- **An HTTP/3 connection copies a received field once, when it keeps it, and keeps a section once (Huly QB-1203).**
  There is nothing to write in a program. A field dropped for the limits is no longer copied. A section is released as
  soon as it is read, not when its stream closes: while a request's body is still to come, its fields are held once, in
  the request, where 3.3.0 held them twice.

- **The HTTP/3 field-section bound is 1 MiB, the bound HTTP/2 puts on a header list (Huly QB-1203).** 3.3.0 advertised
  64 KiB as `SETTINGS_MAX_FIELD_SECTION_SIZE` and enforced nothing. Client and server now advertise and enforce 1 MiB:
  the server answers `431` to a longer section. A well-formed request within the default request limits, 100 fields of 8
  KiB, stays under it, so the bound concerns a server whose limits you raise. A stream keeps its section while its body
  comes: with QUIC's 100 concurrent streams, a connection's sections can hold some 90 MB under the default limits. A
  peer that advertises less is sent no longer section than it reads.

- **The HTTP/2 server's request path allocates 14 blocks and 5 KiB less a request (Huly QB-1215).** There is nothing to
  write in a program: this leaves the header-list bound, the limits and the 431, 414 and 413 answers as they were. The
  connection keeps one vector for the fields it decodes and one for those it sends, where each stream made its own, and
  a field's value is moved into the request, but for `host`. `Http2ServerStream`, private to the protocol, loses its
  copy of the raw header block and four members nothing read; the request's method and URI are in `assembled_request`.
  `qbm-http-bench-http2-server-request` times it.

- **`StaticFilesMiddleware` streams a body over `StaticFilesOptions::stream_threshold` on HTTP/1.1: a download holds the
  stream's high watermark and two 64 KiB pieces, not the file, so N concurrent downloads no longer cost N copies of it
  (Huly QB-101).** `with_stream_threshold()` sets the threshold, 1 MiB by default: `0` streams every body, `SIZE_MAX`
  none. HTTP/2 and HTTP/3 stream too; an HTTP/2 server's HTTP/1.1 connection does not. Status, fields and bytes are
  those of a buffered answer, but for a coding (under Added). `max_file_size` (64 MiB) bounds only a body read whole: a
  larger file that streams, its range and its `HEAD` are served, was 413. `PRE_RESPONSE_SEND` hooks see an empty body. A
  file that fails or shrinks after the head left ends the answer short. The file stays open until its last byte; on
  Windows it can be renamed meanwhile. Sixteen downloads of 64 MiB peak at 43 MiB, was 2,117 (Apple M4 Pro).

- **`connect()` on the three HTTP clients returns `false` only when it refuses, and the HTTP/3 client starts the
  `connect()` asked during a close once that close has run (Huly QB-1246).** `true` means that the callback will hear
  the outcome. `false` means that nothing starts: an HTTP/1.1 or HTTP/2 client has no shared owner (use
  `make_client()`), or the attempt of such an HTTP/3 client cannot start, and the callback hears `false` inside the
  call; or the client is being destroyed, and its callback is never called. HTTP/1.1 also
  answers `false` to an empty callback while an attempt is under way. The coroutine `connect()`, awaited from a
  callback of a close or a failure, completes `false` without waiting. What a client of `make_client()` answers by
  itself to a push from its own callback is heard on its next loop turn, not inside the push: bound every retry, and
  space them. On HTTP/3 QUIC's handshake bound follows the connect timeout (30 s, was 10 s). See
  `readme/14-async-http-client.md`.

- **`disconnect()` called from a callback no longer calls the client's callbacks inside the call (HTTP/1.1, HTTP/2,
  HTTP/3; Huly QB-1246).** 3.3.0 answered what a `disconnect()` ends -- the requests in flight and queued, a `connect()`
  still waiting -- inside the call, wherever it was made; for a callback that also pushed back, on HTTP/1.1 and HTTP/2,
  the calls nested without an end. These answers now follow the client's rule on callbacks (the entry above): inside the
  call when no callback of this client is on the stack and nothing is owed, otherwise on the client's turn of the loop,
  in order. So a callback that calls `disconnect()` must not count on them once the call returns. What `disconnect()`
  does to the connection is unchanged. So are the destructor's own close, which answers inside itself, and a close the
  loop completes, whose answers are given directly when nothing is owed.

- **The HTTP/1.1 parser is llhttp 9.5.0 (Huly QB-1463).** 3.3.0 carried llhttp of August 2024. Three forms are now
  refused: a `Transfer-Encoding` field with no value, even beside one that says `chunked`; a DEL octet in a quoted chunk
  extension; a status line that ends in CR CR. The server answers `400` and closes; the client's request fails.
  `Connection: close x`, a `close` followed by whitespace and anything else, now closes the connection. If a program of
  yours sends an empty `Transfer-Encoding`, remove the field. For a program that calls the parser itself:
  `http_method_name()` returns `nullptr` for a value that names no method, where it aborted;
  `http_set_lenient_header_value_relaxed()` is new.

- **qbm-http and Node's http_parser linked in one program each run their own parser, and no `llhttp` archive is
  installed any more (Huly QB-1139).** Each function of the llhttp copy now links as `qb_` and its upstream name
  (`http_execute` is `qb_llhttp_execute`), so `http_should_keep_alive` and `http_errno_name` no longer clash with
  http_parser's. A program that includes `<qbm/http/vendor/llhttp.h>` keeps every `http_` spelling, as inline
  functions. One that declares `http_execute` itself no longer links: include that header. The copy is part of
  qbm-http's own archive: `lib/libllhttp.a` (`lib/llhttp.lib`) is not installed any more, and `qbm::llhttp` is not
  exported. Remove them from your link line; `find_package(qbm-http)` needs nothing new.

- **The HTTP/2 server's response fields, the HTTP/2 client's response parse and HTTP/3's field paths no longer copy and
  fold each field name (Huly QB-1191).** Only the cost changes: `make_response_headers()` takes 34 % fewer instructions
  for a response of eight fields (g++ 14). `detail::lower_header_name()` of the HTTP/3 header is gone: a program that
  called it no longer compiles. The names of a message's headers map are lowercase already.

### Fixed

- **An HTTP/2 response body of 4 GiB or more is sent to its end (Huly QB-1477).** The server counted what was left of
  the body in 32 bits. When exactly 4 GiB were left, or a multiple of it, it read that as nothing to send and the
  response stopped there. The frame's size is now taken from the whole count.

- **The HPACK byte counters count each block once (Huly QB-1473).** `bytes_encoded` and `bytes_decoded`, in the
  `get_stats()` of the encoder and of the decoder, added the strings of a block, then the block that holds them. They
  are now the bytes of the blocks.

- **The two starter programs end with 1 when the engine fails (Huly QB-1475).** `README.md` and
  `readme/00-http-in-an-actor.md` returned 0 whatever happened: a server whose port was taken ended as a success.
  Correct a program copied from them: `return engine.hasError() ? 1 : 0;` after `engine.join()`.

- **The persistent HTTP/1.1 client takes no response that came before its request for the answer (Huly QB-1471).** A
  server may write octets behind a complete response, or on an idle connection: a second response, a body where the
  message has none, more than its `Content-Length`. 3.3.0 gave them to the next request, over HTTP and HTTPS. The
  connection now ends there. The next request was not written: it goes over a new one, whatever its method, with its
  callback, deadline and place in the queue; with `set_auto_reconnect(false)` it fails, 503,
  `client_errc::unavailable`. With such a server a program sees one more connection, and `response.keep_alive` false
  when the octets were read with a response; with any other, nothing changes. What a server writes as it accepts a
  connection still answers the first request there. A response that arrives after the next request has begun to leave
  cannot be told from its answer.

- **An answer made for an HTTP/3 request whose stream has closed keeps nothing (Huly QB-1305).** A program may answer
  after its client cancelled: through the session it kept, or with the server's `send_response()`. 3.3.0 kept the
  response and its body until the connection ended. The answer is dropped now: `*session << response` sends nothing, and
  `send_response()` returns `false`, as the engine's `submit_response()` and `begin_streamed_response()` do. Where a
  stream closes whole under its handler, the `503` of the cancelled request is dropped too, and its `POST_RESPONSE_SEND`
  hook does not run: nothing was sent.

- **A final GOAWAY refused its memory is sent when there is memory, and the close waits for it (Huly QB-1315).** An
  HTTP/3 server that shuts down tells its client the last request it served. When the memory of that frame was refused,
  3.3.0 took the frame for acknowledged and closed: the client could not tell which of its requests had not been
  processed. The frame is now owed until QUIC has it, asked again on the server's next turns, and the connection closes
  once it is acknowledged.

- **`hpack::conversion::from_qb_headers()` and `to_qb_headers()` convert (Huly QB-1470).** They ignored what they were
  given and returned an empty container. The first now gives one field for each value, its name in lowercase; the second
  gives the headers without the pseudo-headers (`:status`, `:path`), which stay in the fields.

- **An HTTP/3 request that was cancelled sends nothing more, its reset refused or not (Huly QB-1315).** The callback of
  a request the client cancelled had its `499`, or the `408` of its timeout. When the reset of its stream was then
  refused its memory, 3.3.0 sent the request all the same, its body with it. Nothing of it leaves now, and the reset is
  asked again until it leaves.

- **`set_max_pending_requests()` holds when a callback sends a request while it is copied (Huly QB-1316).** In 3.3.0 the
  three clients read the bound, then took the callback: a request that its copy sent was not counted, and one more than
  the bound was kept. The bound is read again once the callback is taken. The request past it gets its `503`, as before.

- **The HTTP/1.1 client's `set_max_body_size()` holds for the body it decodes too (Huly QB-1317).** A response with a
  `Content-Encoding` is decoded within that limit: smaller, larger, or none (`0`). 3.3.0 had no such setting and stopped
  at 100 MiB, as `Body::uncompress(encoding)` still does. New: `Body::uncompress(encoding, max_size)`, `0` for no limit.

- **The HTTP/1.1 client counts a response it made itself as failed (Huly QB-1284).** `get_stats()` counted it as a
  success when the client gave up on the server's answer. A response whose `failure` is set is a failure; a 502 the
  server sent is a success, as before.

- **An HTTP/2 client that no `std::shared_ptr` owns refuses at once (Huly QB-1284).** It cannot connect. In 3.3.0
  `connect()` returned `true`, dialled, then dropped the connection, and a request waited for its timeout. `connect()`
  now returns `false` and its callback hears `false`, once; a request or a batch pushed is answered 503,
  `client_errc::unavailable`, inside the call. Build the client with `qb::http2::make_client()`.

- **A connection the HTTP/1.1 client has not used yet stays open past the connect timeout (Huly QB-1369).** The timer of
  that timeout stayed armed once connected, until the first request: a connection opened ahead of time was closed after
  30 s by default, with no callback told. With `set_auto_reconnect(false)`, the first request was then refused. The
  timeout now ends with the connect, as on the two other clients.

- **The connect timeout of the HTTP/1.1 client counts from the call (Huly QB-1284).** A `connect()` made while the
  previous connection closes used to have the whole timeout again once that close was done. The wait counts now, as on
  the two other clients. A `connect()` that joins an attempt under way shares its deadline.

- **The HTTP/2 client applies `RetryPolicy::connect_timeout` to each reconnection (Huly QB-1284).** 3.3.0 ignored it: a
  reconnection had the `set_connect_timeout()` of the client. Positive, it now bounds one attempt whole: the end of the
  previous connection, TCP, TLS and the HTTP/2 preface. At zero, and for a `connect()` the program asks, the client's
  own setting applies.

- **A batch awaited after its client is gone is answered request by request (Huly QB-1284).** `co_await` of a
  `push_requests()` whose client had ended gave an empty vector. It gives a 503, `client_errc::unavailable`, at each
  request's index, as a single request does.

- **An HTTP/2 server survives a sweep there is no memory for (Huly QB-1284).** `cleanup_idle_streams()` is `noexcept`
  in 3.3.0, and a refused allocation while it reset a stream ended the process. The connection now stays up: the call
  returns the streams it reset, and the next tick takes up the rest.

- **A coroutine type of the program may be destroyed at any moment of a request or of a `drain()`, its wake queued too
  (Huly QB-1292).** The module wakes the coroutine that waits by queuing it, and the loop resumes it later. Destroyed
  in between, a `qb::io::async::task` leaves the queue; a coroutine of another type stayed there and the loop resumed
  freed memory; in 3.3.0 too. The wait now takes back the wake it queued, and only that one: a coroutine that goes on
  after it and queues itself keeps its own.

- **An exchange refused an allocation ends that exchange or its connection, never the program, and the one who waits is
  told (Huly QB-1284).** This covers the servers and clients of HTTP/1.1, HTTP/2, HTTP/3 and WebSocket. In 3.3.0 a
  refused allocation could end the process, or lose an answer the program then waited for. A push refused its memory
  now throws to its caller, its request taken back. A request that cannot be sent or read fails once: with
  `client_errc::unavailable` when it never left, with `std::errc::not_enough_memory` when the server may have processed
  it. An answer a server cannot keep is a 503, or its stream is reset. A frame leaves whole or not at all. The next
  request is served, on that connection or on a new one.

- **An HTTP/3 client's response has its cookies (Huly QB-1284).** `Response::cookies()` was empty whatever the server
  set: the HTTP/1.1 and HTTP/2 clients read the `Set-Cookie` fields into it, the HTTP/3 client did not.

- **The `500` of a task that threw carries nothing of the answer it had begun (Huly QB-1284).** A handler or a
  middleware that had set a `Content-Length`, a `Content-Encoding`, a `Content-Range`, a validator or a caching policy
  and then threw left them on the error page sent in its place: the peer waited for octets that never came, or read the
  next answer as the rest of this one, and a cache could keep the error as the resource. The headers that describe a
  body -- those, and `Content-Type`, `Transfer-Encoding`, `Content-Language`, `Content-Location`,
  `Content-Disposition`, `Last-Modified` and `Expires` -- and the body itself now go first; every other header stays.
  An object middleware that throws, whose `500` has no text of its own, no longer sends the body it had put there.

- **A header refused its memory is not there (Huly QB-1284).** `set_header()` and `add_header()` left the name with no
  value when the value was refused: `has_header("Content-Length")` was then true, and the answer sent next left without
  one. `update_cookie_header()` and `update_cookie_headers()` lost the `Set-Cookie` lines they were replacing.

- **A directory listing is whole (Huly QB-1284).** Refused memory, the page was cut short and sent as if complete, and
  with libstdc++ the reading of the directory ended the program. It is now read with `readdir()` off Windows, and
  answered whole or 500.

- **A coded answer leaves whole, or as the handler made it (Huly QB-1284).** The compression middleware replaced the
  body, then said so in the head: with no memory for a header in between, the coded octets left with no
  `Content-Encoding`. The coded body now stands aside until the head is ready; refused anywhere before, the response
  leaves uncoded. It no longer copies the body it codes, and reading an `Accept-Encoding` no longer ends the program
  when memory is refused.

- **An HTTP/2 server's HTTP/1.1 connection says it closes, and answers a `HEAD` with its head alone (Huly QB-1284).** A
  client that negotiates `http/1.1` on an HTTP/2 server is served one exchange per connection, and nothing told it so:
  a client that keeps its connections wrote its next request on the one being closed, and that request failed, every
  second one of a queue. The answer now carries `Connection: close`, beside what the handler wrote in that field. The
  answer to a `HEAD` carried the content too (RFC 9110 9.3.2 forbids it): it leaves as the head, its `Content-Length`
  that of the content.

- **A coroutine handler whose frame there is no memory for is answered 500 (Huly QB-1284).** The frame of a coroutine
  handler, middleware or WebSocket session was asked for by the event loop, after the call that starts it had returned
  and outside what contains an exception: refused, nothing answered the request, and the client waited until its own
  deadline. The frame is now made in that call: a request is answered 500, a WebSocket session ends. A starting handler
  takes one allocation less.

- **An error answer there is no memory to word still leaves (Huly QB-1284).** The `400`, `500` or `503` made for a
  request that failed was refused its own text or headers in its turn, and the request had no answer at all. It then
  leaves with its status alone.

- **`drain()` begins whole or not at all, and HTTP/3's always ends (Huly QB-1284).** A `drain()` refused the memory of
  its deadline had already closed the listener and marked itself begun: it could be neither restarted nor reported.
  What it needs is now made first: it throws with nothing begun, and can be called again; `dual_stack_server::drain()`
  begins for both of its servers or for neither. Once begun it throws nothing, and neither does the HTTP/3 server's
  `graceful_shutdown()`: what a handler throws under a notice's send is logged. The HTTP/3 server's final GOAWAYs and
  its deadline listed their connections in memory they asked for from a `noexcept` timer, which ended the program: they
  ask for none. A connection it has no memory to shut down, to begin, or to read is closed `H3_INTERNAL_ERROR` instead
  of being left open until the deadline.

- **Every length an HTTP/1.1 message declares meets the body's bound, 2^64-1 included (Huly QB-1280).** The bound is
  the body limit. When that limit is none (`set_max_body_size(0)`) or higher, the bound is what the connection's read
  cap (`max_read_buffer_size()`) leaves behind the header section. An io of your own that tells no cap has none, but a
  length that no buffer can follow is refused all the same. Past the bound a server answers `413 Content Too Large`
  where the header section ends, before any octet of the body, and closes the connection. A client fails the response,
  with an error that names the limit or the cap. Before, a length past the read cap was read until the input was full.
  A request with neither a `Content-Length` nor a `Transfer-Encoding` has an empty body, as before.

- **A chunked HTTP/1.1 message holds its body and what one read brought, and its framing is held to fixed rules (Huly
  QB-1280).** The connection's input no longer keeps the chunk sizes, the extensions or the header section once they
  are read. The framing rules have no setting. A chunk's size line, its extensions and its CRLF included, is 4096
  octets at most. Its size has 16 hexadecimal digits at most. What the lines take past 16 octets and twice the size of
  each chunk is 16 KiB at most over a body. Past a rule a request is answered `400 Bad Request`, and a response fails.
  A chunk past the chunk limit, or a body past its bound (the entry above), is still `413`. A body streamed an octet at
  a time is inside the rules.

- **An HTTP/1.1 header or trailer section is held to the raw octets its field limits allow (Huly QB-1280).** The limits
  count names, values and fields; whitespace, separators and empty lines are octets too. A section may take, for each
  field its limits allow, a name, a value and four octets, then the CRLF that ends it; a header section also has the
  target's limit and 64 octets. Under the default limits that is 930258 octets for a header section and 922002 for a
  trailer section. Past the bound a request is answered `431 Request Header Fields Too Large` and the connection
  closes; a client's error names the section and its bound. With a field limit of none, the read cap alone holds the
  section. A trailer section has the inactivity timeout once, from the last chunk.

- **A server's drain waits for a request it is reading, however its body is framed (Huly QB-1280).** A chunked body
  leaves no octet in the session's input between two reads: the session asks its protocol whether a message has begun
  (`message_begun()`), and no longer whether its input is empty. A chunked upload under way when the drain starts is
  read to its end and answered `Connection: close`, as one of declared length is; one that follows a request the drain
  answers is served in its turn.

- **The answer a connection closes after says so, whatever the handler wrote in its `Connection` field (Huly
  QB-1280).** An HTTP/1.1 session left the field alone when a handler had set it -- `keep-alive`, then the close --,
  and the HTTP/1.1 fallback of an HTTP/2 server, which serves one exchange per connection, closed without announcing
  it. Both now add the `close` option (RFC 9112 §9.6) beside the handler's: `Connection: keep-alive, close`. The answer
  that keeps an HTTP/1.0 connection says `keep-alive` the same way. A field that names the option is left as it is, a
  blank one is written over, and a 1xx, which ends no exchange, is given none.

- **The requests pipelined behind the one an HTTP/1.1 session answers are held to a bound in octets, beside their
  number (Huly QB-1280).** The queue counts what each request holds (`held_octets()`): its object, its target, its
  body's buffer, and each field, cookie and query value with 320 octets more. Its bound (`queue_bound()`) is one
  body's, or one header section's when that is wider, and the connection's read cap at most. Past it the session
  suspends its reading with qb-io's `pause_reading()`: what the client sends next waits in the client's own buffers.
  Reading resumes once the queue has drained, and a `pause_reading()` that a handler made meanwhile ends with it. The
  number of requests stays held to `max_pipelined_requests()`, 128 by default. A request the queue has no memory for
  ends its connection.

- **A cancellation cancels when there is no memory to keep its reason (Huly QB-1284).** `Context::cancel()` is
  `noexcept` and copies its reason, and the sessions composed theirs in functions that are `noexcept` too: an
  allocation refused there ended the process, for a cancellation of the program's, for the abort of a streamed response
  on HTTP/1.1 and HTTP/2, for an HTTP/3 request whose stream or connection ended. The request ends cancelled, its hooks
  and its observers told once, as for any cancellation, and `cancellation_reason()` reads present and empty.

- **What an HTTP/3 connection hands its QUIC transport stays within what the transport may hold (Huly QB-1284).** qb-io
  closes a connection on which it holds more than `settings::max_pending_stream_bytes` (16 MiB) or
  `settings::max_pending_stream_frames` (4096) that the peer has not acknowledged. In 3.3.0 a request or response body
  past 16 MiB, or bodies past it together, could end the connection so. Both ends now stay under the two bounds. Past
  its part a stream waits in the engine and goes on as acknowledgements come; each keeps a part of its own, so none
  waits on another whose peer takes nothing. While a stream waits for room `needs_drain()` says so, however little it
  wrote, and `drain()` and `on_drain()` resume once the transport took what waited.

- **An HTTP/3 answer that carries no content leaves as its header section alone (Huly QB-1284).** A handler that gave a
  204 or a 304 a body or trailers had them sent, and the answer to a HEAD its trailers: a malformed message, for which
  a client closes the connection. They stay in the server, with a line in its log for a body; a 204 declares no
  `content-length`, and the answer to a HEAD has the header section of its GET's, the body's length told. A response
  that ends with an informational status (1xx) resets its stream, `H3_REQUEST_CANCELLED`, where the client waited for
  the one to follow.

- **Memory refused to an HTTP/3 answer leaves no client waiting (Huly QB-1284).** An allocation refused while the
  server made an answer, or handed it to the QUIC transport, left the client waiting or ended the process, by its
  place. An answer the engine has is written whole: what the transport refuses is asked again on the server's next
  turns. Refused its memory before that, an answer resets its stream, `H3_REQUEST_CANCELLED`, and cancels the request;
  a program's own `session << response` throws, its stream as it was, and may answer again. A second answer on a stream
  that has one is refused and the first goes on, as on HTTP/2: it reset the first.

- **`<qbm/http/http.h>` compiles in a unit that defines `DEBUG` (Huly QB-1284).** A Debug build often defines it --
  Xcode's Debug configuration, `DEBUG=1` --, and with `QB_WITH_LOGGING` the macro rewrote the
  `nanolog::LogLevel::DEBUG` that four of the module's log macros name and its templates expand: no unit that defined
  it, to 1, to nothing or to 0, compiled the module's headers. They name the level `nanolog::log_level_debug`, as qb's
  do, and the macro stays the application's own. `qbm-http-test-unit-debug-macro` compiles every public header, and
  each log macro, under the three.

- **A date past the clock is still ahead, and one before it is past (Huly QB-1284).** On Linux, whose clock ends in
  2262, a cookie or a header dated 9999 was read as 1816: the cookie was expired, and `If-Modified-Since` sent every
  file again. It is now the clock's last instant, or its first one. `Cookie::expires_in()` stops there too instead of
  overflowing.

- **`Cookie::max_age(duration)` keeps the longest life it can hold (Huly QB-1284).** More seconds than an `int`, 68
  years, wrapped to a negative or a zero age, which deletes the cookie; it is now 2147483647, as is a `Max-Age` of more
  digits in a parsed cookie. A lifetime under one second is 1, not the 0 that deletes.

- **An HTTP date always has 29 characters (Huly QB-1284).** A year past 9999, which the clocks of macOS and Windows
  hold, was written with five digits; it is written as the last second of 9999. An `Expires` before 1601, which user
  agents ignore, keeping the cookie, is written as 1970. `format_timestamp()` no longer ends a Windows process on such
  a year.

- **An HTTP/3 connection writes on by itself what one drain leaves (Huly QB-1284).** One drain hands QUIC 256 batches
  at most, so that the loop and the other connections have their turn; 3.3.0 left the rest to the connection's next
  event. The rest now leaves at the loop's next pass, 256 batches a pass. So does what waited for room that an
  acknowledgement, a stop, a reset or a close gives back under a send. There is nothing to write in a program that uses
  the module's server or client. An `Owner` of your own whose loop is not qb's hears no such turn: the rest leaves at
  its connection's next event, as in 3.3.0.

- **An HTTP/3 server offers its QUIC transport again what the transport refused (Huly QB-1284).** A backend refuses a
  send or a reset by an exception: the native one for want of memory, one you gave to `set_backend()` whenever it
  chooses. 3.3.0 offered it again only at the connection's next event, which may never come, and the client waited. The
  server now asks again from its loop, after 1 ms, then twice as long each time up to 100 ms, until the transport takes
  it, the reset of a streamed answer included. An answer or a GOAWAY that was taken is not reported failed for a
  refused send. An `Owner` of your own without the `on_http3_transport_refused()` hook hears the exception as before,
  and what was refused leaves at its connection's next event.

- **An HTTP/3 client offers its QUIC transport again what the transport refused, as the server does (Huly QB-1284).** A
  request whose send was refused threw out of `push_request()` though the connection had it, and nothing sent it again
  before the connection's next event: it ended at its timeout. The push is taken, and the client asks from its loop as
  the server does. Refused as the connection opens, for its own three streams, the send still fails the connect.

- **`POST_RESPONSE_SEND` runs once for each HTTP/3 answer that left whole, also when its stream or its connection ends
  under the sends (Huly QB-1284).** A transport may tell a stream's end from inside the send of its last bytes, or of
  another stream's in the same drain, before the server was told the answer had left: the session was let go, its
  context cancelled, and the hook never ran. An answer whose end was handed to QUIC counts as sent; one the end cut
  short is cancelled as before, its hook not run.

- **An HTTP/3 graceful shutdown waits for every request it accepted, an upload still under way included (Huly
  QB-1284).** In 3.3.0 the server closed the connection once no request was left to answer, so an upload it had
  accepted, still under way, was cut and its client answered 503. The shutdown now also waits for every request stream
  still open, and ends when the last of them closes; the deadline of `drain()` bounds the wait as before. There is
  nothing to write in a program that uses the module's server. An owner of the HTTP/3 engine of your own may ask
  `has_open_request_stream()`, and may declare a new callback, `on_http3_stream_released()`, told once the state of a
  closed stream is gone.

- **An HTTP/3 `POST_RESPONSE_SEND` hook that ends its own connection runs to its end on a live context (Huly
  QB-1284).** This concerns a response answered whole after its handler returned, and the hooks a cancelled request
  runs. Such a hook may close its connection or the listener, call `drain()` with a zero deadline, or replace the
  backend. In 3.3.0 that could free the session and the context while the hook still ran. Both now live until the hook
  has returned. No hook is called more or fewer times, nor in another order: `POST_HANDLER_EXECUTION`,
  `PRE_RESPONSE_SEND`, `POST_RESPONSE_SEND`, `REQUEST_COMPLETE`. Destroying the server from a hook stays undefined
  (under Changed).

- **What the closure of an HTTP/1.1 client's callback holds may call that client as it ends (Huly QB-1284).** The
  closure of a callback may hold an object whose destructor disconnects the client, connects it, pushes a request or
  drops its last reference. In 3.3.0 the client destroyed the callback after the call, where a `disconnect()` freed the
  connection still in use. It now destroys it inside the call, for every answer of a request: a `disconnect()` asked
  there lets the connection go at the end of the loop's turn, and a request refused there is heard on the client's
  turn. Where a callback is moved, a standard library may copy a small closure: an object held by value then ends once
  a copy. A closure whose end does not call its client sees no difference. The HTTP/2 and HTTP/3 clients are unchanged.

- **A callable of the program ends where the module can be called back (Huly QB-1284).** Concerned: a closure you hand
  to the module (callback, hook, handler, `on_retry`) that holds an object whose destructor calls the module. In 3.3.0
  a push, a `disconnect()` or a route added from there could read freed memory, lose a callback or a route, or nest
  without a bound. Each closure now leaves the module's tables before it ends. An accepted `connect()` callback is
  heard once; a hook, route, error chain, WebSocket callback or retry policy set from there is kept; a refused request
  pushed from there is heard on the client's turn (at once, without memory for it). Two still nest at each push: a
  small closure that holds by value an object pushing at the end of each copy (libc++, Microsoft's library), and one
  there is no memory to put aside.

- **A hook or an observer may let go of the last owner of the context it is told of (Huly QB-1284).** Concerned: a
  program that keeps the `shared_ptr` of a context -- a handler that answers later -- and drops the last one from a
  lifecycle hook, from an observer's `on_response()`, or from the `cancel()` of the route or middleware in flight. In
  3.3.0 the call that ran this code then read freed memory. The rule is now one for `execute_hook()`, `complete()`,
  `cancel()`, `begin_stream()` and the end of a finalization held back: the hooks and observers behind are heard, in
  order, the request is answered, and the context ends as that call returns, `REQUEST_COMPLETE` heard once. The same
  holds when the hook extracts the HTTP/1.1 session it is answered by, resets its HTTP/2 stream or closes its HTTP/3
  connection. A request with neither hook nor observer costs nothing more.

- **A program may let go of its router under `Router::route()` (Huly QB-1284).** Concerned: a program that owns a
  `qb::http::Router`, calls `route()` itself, and drops the router from code that call runs: a `PRE_ROUTING` or
  `PRE_HANDLER_EXECUTION` hook, an observer's `on_request()`, the end of the session. In 3.3.0 the request was then
  matched on a freed route table. `route()` now holds the routes for the length of the call: the request is matched and
  answered by them, and the context is returned as ever. A `compile()` that throws under `route()` is run again at the
  next `route()`, as before. A context does not keep its router afterwards: a request in flight goes on without it, and
  one that ends with an error is answered `500` without the router's error chain, as in 3.3.0. A server's own router
  ends with its server (Changed: "A server's lifetime against its own callbacks is written down").

- **A callable of the program may let go of the object it is given to as it is moved there (Huly QB-1284).** A standard
  library may copy, and end, a small closure as it moves the `std::function` that holds it (libc++, Microsoft's
  library). What the closure holds by value then runs code of yours inside `push_request()`, `push_requests()`,
  `connect()`, `enable_auto_reconnect()`, `on_drain()`, the registration of a route, a middleware, a hook or a not
  found handler, or the `on_...()` of a WebSocket client. In 3.3.0, dropping the last reference to the client, the
  router or the context there left the call reading freed memory. That object now lives to the end of the call, or is
  read no more after the move. The request pushed is answered by the client's end. A callable set from inside the move
  of another is the one kept. A captured `shared_ptr` alone is not concerned.

- **A client reads its state once the callback it is given is in its place (Huly QB-1284).** Concerned: code of yours
  that runs as a closure is moved (the entry above) and that disconnects, connects or pushes on the client the closure
  is given to. In 3.3.0 the three clients read their state before that move: the callback of a `connect()` could be
  lost, a second dial could start, and a refused request was answered inside the call. The callback now comes to its
  place first and the state is read after: that callback is called, one attempt runs, and the refusal is heard on the
  client's turn.

- **A cancelled request tells one reason for one event, whatever the version of HTTP (Huly QB-1284).** A client that
  left read "Cancelled by application" on HTTP/1.1, where the application had cancelled nothing, "Session disconnected"
  on HTTP/2 and "HTTP/3 connection closed" on HTTP/3. `cancellation_reason()` answers "Session disconnected" on the
  three, and "Session extracted", "Streamed response aborted" or "Response head not sent" likewise. A request its HTTP/3
  client gives up reads "HTTP/3 request stopped by the client", not "HTTP/3 stream closed" (Huly QB-1367). These texts
  ask for no memory: none reads empty for want of it. A program that compares the text must take the new one; one that
  calls `cancel()` reads "Cancelled by application" as before.

- **A WebSocket upgrade whose accept key cannot be computed is answered `500` (Huly QB-1284).** Where OpenSSL refused
  the SHA-1 of the key -- a provider without it, no memory --, the server answered `101` with a key no client accepts,
  and opened its session; 3.3.0 does the same. A request that is no valid upgrade is still answered `400`.

- **An HTTP/2 connect that runs out of time says "Connection timeout", always (Huly QB-1284).** The client's own timer
  and the one of qb-io's connector end at the same instant, and the callback heard the text of whichever the loop
  served first: "Connection timeout", or "TCP/SSL connection failed". Both now read the same. A connect refused, or
  whose TLS handshake failed, still names its cause.

- **An HTTP/2 response of status 204 or 304 ends at its head (Huly QB-1284).** A body or trailers the handler had left
  in it were sent after the header section, and a 204 kept the `content-length` it declared: a client may take either
  for a malformed message and reset the stream (RFC 9110 §8.6, §15). 3.3.0 does the same. The body is left out now,
  with a line in the log, and so are the trailers and a 204's length, as on HTTP/3; HTTP/1.1 refuses such a message, as
  it did. A response of an interim status (1xx) is refused and its stream reset, on HTTP/2 as on HTTP/3: it answers no
  request.

- **What an `on_retry` hook pushes is answered after the hook has returned (Huly QB-1284).** The hook of an HTTP/2
  reconnection policy was not counted among the callbacks the client runs: an empty batch, or a request the client
  refuses, pushed from it was answered inside that very push, where the same push from any other callback is answered
  on the client's next turn. It is one of them now. The test `http2-client-failure` holds it, and a hook that lets go
  of the last reference to its client, whichever way the attempt before ended.

- **What the program's code throws while its request is routed ends that request alone (Huly QB-1284).** Before a
  handler runs, the router copies its hooks into the request's context and matches the path; that copy may throw, and
  an allocation may be refused. In 3.3.0 this ended the process on an HTTP/1.1 connection served by the HTTP/2 server,
  as did a refused allocation of the path's split on the three protocols; it ended an HTTP/3 connection and all its
  requests; on HTTP/2 the request was answered `200` with an empty body. It is now logged, the request gets no answer
  and its observers hear `SUPPRESSED`. The HTTP/1.1 connection closes; the HTTP/2 or HTTP/3 stream is reset and the
  other requests of the connection go on. A pipelined request there is no memory to queue closes its HTTP/1.1
  connection the same way.

- **A response its session throws at is logged, and not told as answered (Huly QB-1284).** When the session threw as
  the router handed it a response -- an allocation refused as it was serialized, a session of the program's own that
  refuses it --, the exception was dropped in silence. The router logs it now, `The response to <method> <path> was not
  taken by its session` and the error, at the level `ERROR`. The request ends as before, its hooks run. The unit test
  `router-observer` holds it.

- **A route whose `name()` throws no longer ends the process (Huly QB-1284).** The log line of a failure the router has
  handled -- a handler that threw, a `cancel()` that threw -- names the route, and the adapter of a
  `qb::http::ICustomRoute` called the program's `name()` in a `noexcept` function: a name that threw, or a stored one
  there was no memory to copy, ended the process in place of the `500` the failure is answered by. Such a task is
  "unnamed" in that line and for a caller of `IAsyncTask::name()`. A route nobody logs executes nothing more. The unit
  test `router-error-handling` holds it.

- **The lifecycle hooks a router gives each request cost it one allocation, whatever their number (Huly QB-1284).** A
  request copied the router's hooks into a list that grew, one allocation after the other, the earlier hooks moved each
  time. They are now copied side by side, once: with four hooks, a request that matches a route makes 3 allocations
  where 3.3.0 made 6, what else changed on that path included.

- **A `set_not_found_handler()` that throws changes nothing (Huly QB-1284).** The router recorded the new handler, and
  emptied the chain of the old one, before it copied the handler and built the new chain. When that copy or an
  allocation threw, the exception reached the caller and the router was left without a 404 chain, the new handler to
  appear at the next `compile()`. Both are now built first and put in place together: the handler before the call
  answers, until another call succeeds. A handler whose own copy sets another one, or ends the router's, is held while
  it is copied. The unit test `routing-compile` holds it.

- **A `push_requests()` or a `connect()` that throws leaves nothing of itself in the client (Huly QB-1284).** In 3.3.0,
  an allocation refused inside `push_requests()` left the members already queued to be sent by the next connection,
  their callback never called; one refused inside `connect()` left the client marked as connecting, and every later
  `connect()` and request waited for it. The call is now taken back whole, on the three clients: the exception is its
  one outcome, its callback ends without being called, none of its requests is sent later, and the next `connect()` or
  push dials. A member already written when the call threw is answered to nobody. On HTTP/1.1, a request there is no
  memory to write is answered `503`, `client_errc::unavailable`, and the ones behind it go on.

- **What a handler of a WebSocket client throws holds back nothing of what waited for "connected" (Huly QB-1284).** The
  frames a server sends with its `101` wait until the client has been told it is connected. When the "connected"
  callback threw, or the handler of one of those frames, the ones behind it were dropped: the exception went to the
  loop, which logged it, and the application never saw those messages. Each callback is contained by itself now, and
  logged at `WARN`: the frames behind are delivered, oldest first, then the error or the end of the connection, once.

- **An HTTP/2 context leaves with its stream, whoever ended the stream (Huly QB-1284).** In 3.3.0 the session kept a
  context past its stream, never cancelled, in four cases: its own handler had reset the stream and returned without
  `complete()` or `cancel()`; the stream was reset with `NO_ERROR`; the request was answered through the session
  (`session << response`) and never completed; its handler had extracted the session. Each context now leaves with its
  stream. `reset_stream()` cancels it whatever the code, as the handler returns when the handler itself called it, and
  so does an extraction by the handler. A request answered through the session is completed by the session at the next
  write once its stream is closed, its `POST_RESPONSE_SEND` and `REQUEST_COMPLETE` run once -- unless your program
  still holds the context: it is then yours to complete. Other contexts leave as before.

- **An HTTP/2 push reads a live client when the closure of its callback lets go of the last reference to it (Huly
  QB-1284).** One case of the entry "A callable of the program may let go of the object it is given to", above:
  `push_request()` copied its callback into the request, and the end of a temporary copy (libc++) could release the
  last reference to the client under its own push, which went on reading it. `push_request()` and `push_requests()` of
  the HTTP/2 client now move the callback, as the HTTP/1.1 and HTTP/3 clients do.

- **A one-shot verb contains what its callback throws (Huly QB-1284).** Concerned: the callback of
  `qb::http::GET(request, callback)` and its siblings. In 3.3.0, what it threw at the response ended the process;
  thrown where the connection could not be made or the request could not be sent, it left the session, its callback and
  its connection alive for the life of the loop. The session now contains the exception, as the HTTP/1.1 client does:
  it is logged at WARN, the callback has run once, the connection is released and the session ends. A verb that starts
  no session -- a URL whose scheme is neither http nor https, or https in a build without TLS -- still calls its
  callback before it returns, and lets what it throws through to its caller.

- **What an io of the program's own throws from the handler of an HTTP/1.1 message ends its connection, not the program
  (Huly QB-1284).** The protocol calls that handler from a `noexcept` function: in 3.3.0 the exception ended the
  process. The connection is refused now, and one line of the log names what was thrown.

- **The HTTP/3 server's steps run once a connection read that connection's own entries (Huly QB-1284).** What a program
  sees is the cost: a connection's close, and a step of the graceful shutdown, no longer read what the server's other
  connections hold. The sessions are held by connection, and a close reads its own alone. Whether a connection is
  closing is a mark its engine holds (`closing()`, `mark_closing()`). The timer of the graceful shutdown's notice reads
  the connections due at it and the next one. The same connections get their final GOAWAY at a firing, now in the order
  of the instants they are due at.

- **The HTTP/3 server bounds a client's premature cancellations by its HTTP/2 guard's rule (Huly QB-1288).** Concerned:
  a client that gives up most of its requests within two seconds. The server counts a request given up -- a
  `RESET_STREAM`, or a `STOP_SENDING` alone -- before any work was done (no buffered response handed, no streamed one
  ended) and at most `RAPID_RESET_WINDOW_SECONDS` (1) whole seconds after its dispatch. Past `MAX_RAPID_RESETS` (100)
  of them on a connection, when they are more than half of the requests dispatched on it, it closes the connection
  `H3_EXCESSIVE_LOAD` (0x0107), with no `GOAWAY` first: what the client had in flight fails with it. Never counted: a
  stream the server itself reset or stopped, one reset before its request was dispatched, a cancellation once a
  buffered answer was handed. With ngtcp2 before 1.24.0, a `STOP_SENDING` alone counts at the close of its stream.

- **Once an HTTP/3 server asks a connection's close, nothing more of it is served (Huly QB-1288).** Concerned:
  `close_http3_connection()`, the server's own `close_connection()` (0 names the sole peer) and `close()`, an ALPN
  refusal, a connection error the server raises. In 3.3.0 the requests still held by the batch of transport events
  under way were dispatched. What that batch holds of the connection's streams is no longer read: no request is
  dispatched, no `STOP_SENDING` is told to the application, and an answer handed then is not told sent (no
  `POST_RESPONSE_SEND`). A connection refused for its ALPN is closed once, and its end is not told to the application,
  which never heard it start. A close the transport itself decides -- its send queue overflowing, a protocol error it
  raises -- is known at the end of the batch only: what that batch had read is dispatched.

- **An HTTP/2 server holds 128 pushed streams a connection at most (Huly QB-1288).** `send_push_promise()` returns
  `PEER_CONCURRENCY_LIMIT_REACHED` -- the refusal that only has to wait, judged last as before -- also while the
  connection holds `protocol_limits::MAX_PUSHED_STREAMS` (128) pushed streams it has not ended: reserved, answered and
  waiting for the client's room, open. The client's own `SETTINGS_MAX_CONCURRENT_STREAMS` applies as before, and a
  reserved stream still does not count against it. A stream that ends makes room for the next promise. A program that
  promises more than 128 at once answers some of them first, then promises the rest. Cases: the unit test
  `http2-server-protocol`.

- **The rate limiter's sweep removes two stale entries a request at most (Huly QB-1288).** The entries are kept in the
  order of their window's start, so the stale ones are the oldest. The sweep keeps its schedule -- once a minute, and
  at every request once the table holds 90 % of its 100 000 clients -- and one that could not finish goes on at the
  next request: a request reads at most two entries, whatever the number tracked, and `tracked_client_count()` may
  count stale ones for a few requests more. `evict_stale_entries_now()` still removes every stale entry in its one
  call, and a new client is refused at the cap only when no tracked entry's window has elapsed. A copy of a
  `RateLimitMiddleware` is a limiter of its own; one moved from is left empty, with its options, and serves requests.
  Cases: the unit test `middleware-rate-limit`.

- **The rate limiter counts a client by the address of its connection over HTTP/3 too, an IPv6 one by its /64, and reads
  one header, when told to (Huly QB-1379).** An HTTP/3 session has `ip()` and `port()`, an address its peer has proven
  it receives at, and the access log writes it. 3.3.0 told none: the limiter counted by a forwarding header, or each
  stream apart. No header is read now unless `trust_forwarded_headers()` says so: then the header section's
  `X-Forwarded-For` lines, as one list, never a trailer field. The client is the address `trusted_hops()` from the
  right, 1 by default, without its port (`:`, then at most 65535). A shorter list, or anything else there, leaves the
  connection's address. 3.3.0 read `CF-Connecting-IP`, then `True-Client-IP`, first: behind the network that writes one,
  name it, `forwarded_header("CF-Connecting-IP")`. `ipv6_prefix(128)` counts each IPv6 address by itself, as 3.3.0 did.
  `client_id_extractor()` is asked first, as before.

- **An HTTP/3 connection begins once this side's control and QPACK streams are open (Huly QB-1287).** RFC 9114 §6.2
  requires each side to allow its peer three unidirectional streams. A connection's start now opens, binds and first
  writes this side's before anything above it exists. A connection whose peer allows 1 or 2 is closed
  `H3_GENERAL_PROTOCOL_ERROR` (0x0101); any other failure closes it `H3_INTERNAL_ERROR` (0x0102), its cause named. A
  server's application hears nothing of such a connection, neither `connected` nor its close: one debug line tells it.
  A client's `connect()` callbacks hear `false` once, the cause named, and a request queued fails 503 `unavailable`:
  nothing of it was written, it is safe to send again. Until its streams are bound, a connection refuses a request, a
  response, a streamed response's head and a GOAWAY; a failed bind is final.

- **An HTTP/3 client whose transport fails under its first write is not marked connected (Huly QB-1287).** qb-io ends a
  transport whose datagram the system refuses, and tells its close at once, under the send. The client reads the
  endpoint's transport epoch before it writes its own streams and after: moved, the attempt has ended, its close told
  what it had to, and nothing is marked nor told again. An address left to dial is dialled, and its connect is told
  once.

- **A peer that closes an HTTP/3 control or QPACK stream is a connection error (Huly QB-1287).** RFC 9114 §6.2.1 and
  RFC 9204 §4.2 ask for H3_CLOSED_CRITICAL_STREAM. nghttp3 answered with that error, and both roles dropped the answer:
  a graceful shutdown or a drain then waited for its deadline. The connection is now closed 0x0104, the client fails
  what was in flight `protocol`, the server ends the connection's sessions, and a drain ends with it. A peer's
  STOP_SENDING for one of this side's three is that error at its receipt where qb-io tells the receipt (its native
  backend on ngtcp2 1.24.0 or later), at the stream's close elsewhere; it is told once.

- **An HTTP/3 client whose QUIC backend is replaced under its connection ends that connection (Huly QB-1284).**
  Concerned: `set_backend()` on a connected client. In 3.3.0 `is_connected()` stayed true and the requests waited for
  their timeout, or for ever with none. `set_backend()` still calls no callback, but from there the client is not
  connected, a request pushed is queued and a `connect()` is held. On the client's next turn the requests in flight
  fail `connection_closed`, the queued ones `unavailable`, once each; then automatic reconnection follows its policy
  and the held `connect()` dials. Where there is no memory to schedule that turn, the next push, `connect()`,
  `disconnect()`, request timeout or loop event does its work, or the client's destruction; where that fails too, a
  push is answered `unavailable` at once and a `connect()` returns `false`, its callback told once. The backend a
  `connect()` starts by itself on a closed endpoint ends nothing.

- **An HTTP/3 client whose destruction cannot answer its requests -- an allocation fails -- destroys them while it is
  whole (Huly QB-1284).** The destructor answers each request once: `connection_closed` in flight, `unavailable` queued
  or in a batch. Concerned: a destruction under which these allocations fail. In 3.3.0 what could not be answered was
  destroyed with the client's tables, after the destructor's body, and a callback's closure that reached the client
  then met members already gone. What is left now leaves the tables first and is destroyed one request at a time,
  unheard, while the client is whole. What such a closure asks of the client as it ends is answered inside its call: a
  push `unavailable`, a `connect()` refused.

- **An HTTP/3 server ends a generation of connections with the endpoint that ends it (Huly QB-1284).** Concerned: a
  server that listens again after `set_backend()` on its live endpoint, or after its listener's close was told alone
  (an allocation failed as the peers' closes were queued). `listen()` counts connection ids from 1 again, and 3.3.0
  kept the former connections: a new one that reused an id met the former engine, its first request failing `503`. The
  listener's close and a replaced backend now end every connection of the generation, sessions cancelled, and a reused
  id gets a fresh engine. When memory is refused, that end is done at the next one, or at the next connection. For
  every program: `close()` cancels the sessions before `on(connection_closed)` for connection 0, no longer at each
  peer's close later. Count your sessions before `close()`: that hook reads none. The hooks keep their count and order.

- **An HTTP/2 response a GOAWAY cut is never delivered as complete (Huly QB-1284).** Concerned: a response begun on a
  stream -- `HEADERS`, part of a body, no `END_STREAM` -- that a GOAWAY then places above its last stream identifier.
  3.3.0 could hand it to the application as a 200 with the octets received so far. The request now fails: 503,
  `connection_closed`, the text naming the GOAWAY and that a response had begun; where nothing of a response had
  arrived, it fails `not_processed` and is safe to send again. The HTTP/3 client fails with the same two values the
  requests in flight that a GOAWAY does not cover; in 3.3.0 they waited for their answer, a reset of their stream or
  the connection's end.

- **The HTTP/2 client and server session name the error their connection ended with, and a WebSocket coroutine's
  `close_async()` says whether the close was clean (Huly QB-1284).** Where 3.3.0 said `Connection lost`, the HTTP/2
  client's failures now say `Connection lost: <message>` when the connection ended with an error. The server session
  logs that error, and logs at INFO the closes it made itself: a program that reads these lines must take the new
  ones. `ws::CloseResult`, from `coro_client::close_async()` and `coro_session::close_async()`, has a new field,
  `clean`: true only once both Close frames were exchanged, this side's written, before the transport ended. `ok`
  keeps its meaning, and is true for a reset or a FIN too: test `clean` to tell them apart. When the peer closes
  first, `close_async()` completes once this side's Close has left. It has no deadline of its own: where the peer
  never answers, `disconnect()` completes it, not `clean`.

- **A `LOG_HTTP_*` statement throws nothing of its own (Huly QB-1283).** The macros write through qb's logger, which
  builds and queues a line without a throw since this release (qb's CHANGELOG); their `QB_STDOUT_LOGGING` fallback now
  puts each statement in a `try`, as qb's own does: an exception derived from `std::exception` -- the stream's
  construction can allocate -- stays in the statement, which cuts the line. So under `QB_STDOUT_LOGGING` each macro is
  now a statement, no longer an expression: one used inside an expression, such as after a comma, no longer compiles.
  Put it on a line of its own. Anything else a field throws, and the end of its thread inside it, leave the statement,
  no handler of it entered, with either (Huly QB-1284); with nanolog, so does whatever the evaluation of a field's own
  expression throws.

- **The HTTP/3 connection's output pump counts the bytes it sent before an exception goes on (Huly QB-1283).**
  Concerned: a handler the QUIC endpoint calls under a send, such as `on(connection_closed)`, that throws. In 3.3.0 the
  exception left the connection's `drain()` before the bytes sent were counted, and they were written again; it now
  goes on once they are (`qb::io::async::quic::endpoint::call_scope`, new in qb). So does the transport's refusal of a
  send. Under the server's drain deadline or a final GOAWAY, a handler's exception ended the process: each step now
  logs it, the other connections are closed and the drain reports. The server's `drain()` and `graceful_shutdown()` log
  it too, once every connection is noticed. A stream reset the client cannot write is logged at WARN. A streamed head
  whose own work throws, on HTTP/3 or HTTP/2, has its stream reset (`cancel_http3_response()`, new) and its request
  cancelled before the exception goes on.

- **A streamed response whose preparation fails before its head left cancels its request (Huly QB-1283).** Concerned:
  `Context::begin_stream()`, new in this release. From that call on the stream owns the completion, and `complete()` is
  ignored. When its own preparation throws before the head left -- an allocation of the preamble, of the head's fields,
  of the stream itself --, the request is cancelled, with the 503 of any cancelled request, before the exception goes
  on: on every protocol, the client is answered.

- **An HTTP/3 request stream whose peer resets its half alone has the server's half reset too (Huly QB-1283).**
  Concerned: a client that resets its half of a request stream (`RESET_STREAM`) while the handler still works or a
  streamed response is under way. In 3.3.0 the request was cancelled and the server's half left open: the client
  waited, and the stream's slot was never given back. The server's half is now reset too, `H3_REQUEST_CANCELLED`
  (`event::stream_closed::one_half` in qb), unless the response already has all it will carry -- handed whole, or a
  streamed one ended --: that one leaves to its end.

- **A lifecycle hook may extract its own session from under a cancellation or a `POST_RESPONSE_SEND` (Huly QB-1246).**
  Concerned: a hook that gives the connection away -- `extractSession()`, a WebSocket upgrade -- while its request is
  cancelled or from `POST_RESPONSE_SEND`. The session's `on(event::extracted)` cancels and releases its contexts; in
  3.3.0 the HTTP/1.1 and HTTP/2 sessions were calling into them at the time and went on in freed memory. Each session
  now detaches a context from its table before it calls it, and holds it across the call. On an HTTP/1.1 connection of
  the HTTP/2 server, a request whose predecessor's hook took the session is not routed by the session that gave its
  connection away.

- **A WebSocket client delivers what it receives in the order it happened, whatever its "connected" callback does (Huly
  QB-1246).** A frame the server sends with its `101` waits until the client has been told it is connected. When the
  "connected" callback pumped the loop (`run_sync()`, `run_until()`), 3.3.0 delivered the messages the pump brought
  ahead of the one that waited. The events that wait are now delivered oldest first, each once: at the tail of the loop
  pass that brought an event, inside the pump; when the "connected" callback returns; and before a protocol error or
  the end of the connection is told. A handler of such an event may destroy the client or begin another connection. The
  client's own `disconnect()` drops what was still waiting, as before, and `on(disconnected)` is said once. A client
  that never pumps the loop from "connected" sees no difference.

- **A request target the HTTP/1.1 parser has no memory to store is answered `503` (Huly QB-1248).** 3.3.0 ended the
  process there. `origin::request_target_uri()` reads the target into the request's uri with qb::io::uri's in-place
  readers, which report an allocation failure -- the copy of the target, its query map -- as a failed read whose
  `source()` is empty (qb CHANGELOG, Huly QB-1248). The function throws `std::bad_alloc` for it, and the parser answers
  `503` ("HTTP parser could not allocate"), as for every allocation that fails in one of its callbacks. A malformed
  target keeps its text in `source()` and is answered `400`.

- **An HTTP/3 client kept in static storage ends cleanly at process exit, and its destructor accepts nothing from the
  callbacks it runs (Huly QB-1246).** Concerned: a `static` `std::shared_ptr<qb::http3::Client>`, which `exit()`
  destroys after the main thread's event loop. In 3.3.0 a connected one could end the process on a corrupted heap
  (fixed in qb-io: `close()` no longer arms its timer). The destructor also accepts nothing from its first callback on:
  a request pushed again is answered at once with `503` and "HTTP/3 client disconnect", and a `connect()` is refused.
  Every request in flight or queued hears once, with `503` and "HTTP/3 client destroyed", and a `connect()` still
  waiting hears `false`. The three clients share this rule: the entry on their destruction contract, below.

- **A one-shot request in flight when its event loop ends is destroyed with it (Huly QB-1246).** Concerned: a request
  of `qb::http::GET(request, callback)` or another one-shot verb still in flight when its loop is torn down: the thread
  that sent it ends, a core stops, the process exits. In 3.3.0 its session stayed for the life of the process, its
  connection open. The session is now the loop's: `listener::clear()` destroys it, and its server reads a clean end of
  stream. Its callback is released without being run, the one case where a one-shot callback never hears. A session
  that answered and waits for its disposal goes the same way; one whose callback is running when the loop is cleared is
  left to the path that called it.

- **A request pushed again from the destructor of an HTTP/1.1 client arms no deadline (Huly QB-1246).**
  `qb::http1::Client`'s destructor disconnects, which fails every request in flight or queued once, with `503`. A
  callback that pushed the request again from there had a pending-timeout armed for it, though the client, with no
  owner left, could only fail it at once. With the client in static storage -- destroyed after its thread's event
  loop -- that timer was a request the loop stops the process for: `qb: listener::current.registerEvent() ... was
  requested after that thread's event loop (listener::current) was destroyed`, then `std::terminate()`. A request
  pushed from a callback the destructor runs is now answered inside the push, with `503`, and nothing is armed while
  the client is being destroyed (the entry on the clients' destruction contract, below).

- **The HTTP/1.1 client, the one-shot verbs, the WebSocket clients and the HTTP/3 client are witnessed through process
  exit, in every state (Huly QB-1246).** Kept in static storage, each of these clients ends cleanly at process exit,
  whatever its state: never connected, a connect or a handshake in flight, idle, a request in flight, a callback that
  pushes again, disconnected by the program. The entries above and below say what changed for that. What a client in
  static storage does at exit is written in `readme/14-async-http-client.md` and in the `llm/` reference. The HTTP/2
  client has the entry below.

- **An HTTP/2 client kept in static storage ends cleanly at process exit (Huly QB-1246).** Concerned: a
  `qb::http2::Client` in static storage, destroyed after its thread's event loop with a connect or a TLS handshake in
  flight, a reconnection waiting for its next attempt, or a request whose failure callback pushes it again. In 3.3.0
  its destructor started a timer in the freed loop (`arm_request_timeout()`). It now arms nothing and connects nothing:
  `connect()` is refused and a request pushed is answered inside its push (the entry on the clients' destruction
  contract, below). Every request in flight or queued hears once, with `503` and "Client destroyed", and a `connect()`
  still waiting hears `false`.

- **An HTTP/2 client's close ends the connection it found and no other, and its callbacks may run the loop, ask
  `connect()` and drop the client (Huly QB-1246).** In 3.3.0 such a callback could see its new connection closed, wait
  for ever, or destroy the client under a call.
  - A close ends only the connection it found.
  - A `connect()` asked from a callback of a connection that is ending starts once that callback has returned: return,
    do not run the loop until the answer.
  - Its connect timeout counts from the ask and covers that wait and the attempt, on HTTP/3 too. Past it the callback
    hears `false`, and nothing starts later.
  - A request pushed after that, or from the callback of a `connect()` that failed or was refused, rides the next
    attempt.
  - `disconnect()` and a request's timeout hold the client to their end.

- **An answered request no longer leaves its timer armed (HTTP/1.1, HTTP/3; Huly QB-1246).** In 3.3.0 an answered
  request left its timer armed for the rest of its request timeout -- on `qb::http3::Client` every request, on
  `qb::http1::Client` every one that had waited for a connection or for its turn: as many live timers as requests in
  the last sixty seconds, at the default. Each request now owns one timer at most, and whatever answers it stops the
  timer first. On HTTP/1.1 a request sent at once has none: its connection times it. No answer changes, and an HTTP/3
  request's timeout still counts from its push.

- **A request whose target cannot be sent is refused where it is pushed, on the three persistent clients (Huly
  QB-1246).** Such a request is answered `400`, `client_errc::refused`, "HTTP/2 request URI cannot be sent: " and why
  (likewise "HTTP/1.1" and "HTTP/3"), under the client's rule on callbacks (Changed, the entry on `connect()`).
  Refused: an invalid URI; a path and a query longer together than `MAX_URL_LENGTH` (8192), the `?` between them not
  counted; a query that carries SP, a control byte or DEL. Nothing is written, and the connection serves the other
  requests. In 3.3.0 the HTTP/2 and HTTP/3 clients sent a raw SP in a query, a control byte there cost the connection
  and its other requests, and the three clients sent a URI that failed to parse as a request for another target. What
  to do: percent-encode the query.

- **A callback that throws no longer costs the process, the connection or another request its answer (HTTP/2, HTTP/3;
  Huly QB-1246).** What a callback of `qb::http2::Client` or `qb::http3::Client` throws, when the loop or
  `disconnect()` calls it, is contained and logged at WARN, as on HTTP/1.1: "exception escaped an HTTP/2 client
  callback; contained". A build with neither `QB_WITH_LOGGING` nor `QB_STDOUT_LOGGING` says nothing: do not throw
  there. The other requests are answered, the close and the reconnection go on. In 3.3.0 it could end the process or
  the connection. Under a push, the first exception leaves the push once the other requests are served. What that push
  pushed is taken back, its callback never called; in flight, it is reset (`RST_STREAM(CANCEL)`,
  `H3_REQUEST_CANCELLED`). HTTP/3's `cancel_request()` resets the stream and sends what waited before the exception
  goes on. `ClientHttp2Protocol::cancel_request()` is new.

- **An HTTP/2 request that times out gives its stream back, and what waited for it is sent (Huly QB-1246).** 3.3.0
  answered it `408` and wrote nothing: the stream stayed open on both sides, and once as many requests had timed out as
  the server allows streams (50 for a qb server), every later one on that connection failed `503`. The stream is now
  reset with `CANCEL` before the `408` is heard, each member of a batch on its own stream, a late answer is discarded,
  and the requests that waited are sent at once. A queued request that times out hears `408`, "Request timeout while
  pending", and is never sent. A `408` callback may disconnect, connect again and push: the requests of the new
  connection are left alone. `ClientHttp2Protocol::cancel_request()` takes `tell_the_handler`, false for a request the
  application answers itself.

- **A request that a stream error ends frees its stream for what waits (HTTP/2, HTTP/3; Huly QB-1246).** Concerned: a
  request answered `502` because the server reset its stream, or because the client did for what the server sent: a
  body past the client's limit or contradicting its `content-length`, a malformed head. In 3.3.0 what waited for that
  stream went on waiting for the next push or response: under `set_max_concurrent_streams(1)`, the request behind could
  hear its own `408`, "Request timeout while pending", without having been sent. It is now sent at once, after the
  `502`. After a push that throws or a timeout, the client already sends what waits (the two entries above).

- **An HTTP/2 `304` that declares the representation's length past the client's body limit is answered `304` (Huly
  QB-1246).** Concerned: a conditional `GET` of a representation larger than the client's body limit,
  `qb::http::protocol_limits::MAX_BODY_SIZE` (100 MiB): a constant in 3.3.0, the default of `set_max_body_size()` now.
  3.3.0's `qb::http2::Client` judged the `content-length` where it read the field, before `:status` was known: it reset
  the stream and answered `502`, its text ending in "HTTP/2 response content-length exceeds configured limit". The
  length is now judged once `:status` is known, and not for what carries no content: a `1xx`, a `204`, a `304`, a
  response to `HEAD`. A `200` that declares the same length is still answered `502`.

- **An HTTP/3 submission that an exception cuts short gives its request one outcome and ends the connection (Huly
  QB-1246).** Concerned: an exception -- an allocation, a hook of the transport -- that leaves the submission of a
  request once its stream is open. In 3.3.0 that request was never answered, and the client could stay "connected" to a
  lost transport. The client now closes the connection, "HTTP/3 submission cut short by an exception".
  - Under your `push_request()`, `push_requests()` or the `co_await` of either, the exception is the call's one
    outcome: its request or whole batch is taken back, unheard.
  - Under the loop or another call (`cancel_request()`), the request is answered `503` once, and the exception goes on
    to that caller, or to the log.

  The other requests are answered once each. An allocation refused before the stream is open fails that request alone,
  `503`, "Failed to submit HTTP/3 request".

- **A response callback of the HTTP/1.1 client that runs the loop, then drops the last reference, no longer destroys
  the client under its own connection (Huly QB-1246).** Concerned: a callback of `qb::http1::Client` that runs the loop
  (a `run_sync()`, a pump by hand), then releases the last `shared_ptr` to the client. On a connection that is kept,
  3.3.0 destroyed the client inside its connection's own read pass. The client is now held to the end of every callback
  -- a response, the answer of a refusal inside a push, the callback of a `connect()` on a connected client, that of an
  empty batch -- and to the end of its connection's handler. The refusals it still owes are heard before it goes.

- **The HTTP/3 client connects to a host name (Huly QB-1246).** In 3.3.0 `make_client("https://localhost:4433")` never
  connected: the endpoint takes a numeric address. The client now resolves the host when it connects, by qb-io's
  blocking `tcp::resolve_endpoints()`, into every address of one family: IPv4 for a name, IPv6 for a bracketed literal.
  A name with AAAA records alone fails: give the literal. The connect timeout, 30 s by default, bounds the lookup and
  every address; QUIC's handshake timeout (10 s) no longer ends an attempt first, its idle timeout still may. The next
  address is tried when one does not answer in its share (two seconds at least), when QUIC gives it up, or when the
  network refuses its first datagram. A refusal by TLS or by the peer is final. The name stays the one sent as SNI and
  checked against the certificate.

- **The HTTP/1.1, HTTP/2 and HTTP/3 clients are destroyed under one contract (Huly QB-1246).** At exit as anywhere,
  every request in flight or queued hears once, with `503` and "Connection closed" (HTTP/1.1), "Client destroyed"
  (HTTP/2) or "HTTP/3 client destroyed"; every `connect()` still waiting hears `false`, once. From one of those
  callbacks, a push is answered inside the push, with `503`; a push made from inside that answer is refused by its
  return value alone, its callback never called, and so is a `connect()`. What such a callback throws is logged. In
  3.3.0 such a push could arm a deadline after the event loop was gone, and a waiting `connect()` could be destroyed
  unheard. What to do: bound every retry. The list client by client is in the entry on `connect()`, under Changed.

- **A response to HEAD that declares a `Content-Length` past the client's body limit is delivered (Huly QB-1248).**
  Concerned: a `HEAD` of a resource larger than the HTTP/1.1 client's `max_body_size` (100 MiB by default). The client,
  persistent or one-shot, refused the declared length, though no body follows: the request failed and its connection
  was dropped. The response is now delivered with its status and header section, the declared length kept, its body
  empty, and a kept-alive connection serves the next request. A response to another method that declares past the limit
  is still refused, and so is one a `Parser` driven directly reads, which nobody tells about the request. `Parser`'s
  public API is unchanged.

- **A response to HEAD that declares no length keeps its connection (Huly QB-1248).** Concerned: a response to HEAD
  with neither `Content-Length` nor `Transfer-Encoding`. The persistent HTTP/1.1 client took it for a body delimited by
  the connection's close and retired a connection it could keep. The response ends at its header section, and the next
  request now goes on the same connection. A one-shot verb's response reads `keep_alive` true too. Unchanged: a
  response to another method with no length, a response to HEAD that says `Connection: close` or an HTTP/1.0 one that
  does not ask to be kept, and a `Parser` driven directly.

- **A response to HEAD, a `204` or a `304` is accepted whatever transfer coding it names (Huly QB-1248).** The HTTP/1.1
  client refused every coding but `chunked` alone (`gzip, chunked`, `gzip`) on these responses too, and lost the
  response with its connection. They end at their header section whatever their fields say, and any coding is now
  accepted there. A `Parser` driven directly accepts a `204` or a `304` that names one too. Every `1xx` joins them (the
  entry below). A response with a body is still held to `chunked`, which is all qb decodes, and `Transfer-Encoding`
  beside `Content-Length` is still refused on every message.

- **Every `1xx` ends at its header section, whatever transfer coding it names (Huly QB-1248).** Concerned: an interim
  response that names a transfer coding. The HTTP/1.1 client refused a `1xx` that named a coding other than `chunked`
  alone, whatever its status, and read as a chunked body one that named `chunked` with a status other than `100` to
  `103`: the request failed with its connection. Every `1xx` now ends at its header section, may name any coding, and
  the client waits past it for the final response. A `101` ends HTTP/1.1 on its connection (the entry below).

- **A `101 Switching Protocols` ends HTTP/1.1 on its connection, and one to a protocol the request did not offer fails
  it (Huly QB-1248).** In 3.3.0 the persistent HTTP/1.1 client delivered every `101` as the answer and kept its
  connection. It now retires the connection at any `101`; the queue goes to a new one, or fails when automatic
  reconnection is off. A `101` whose `Upgrade` names only protocols the request offered in its own `Upgrade` field is
  that request's answer, as before. Any other -- to a request that offered none, to another protocol, or naming none --
  fails the request with `502 Bad Gateway`, `client_errc::protocol`. A one-shot verb answers `502` to the latter as
  well. What to do: name in the request's `Upgrade` every protocol you accept to switch to.

- **The HTTP/1.1 server's inactivity timeout restarts at a request's first byte and at each read of its body (Huly
  QB-1248).** In 3.3.0 only the server's writes restarted it: a request had to arrive whole within the timeout (60 s by
  default) of the connection's opening or of the last response. It now runs between two requests from the last write,
  as before; over a header section from its first byte, however the section is cut; over a body between two reads of
  it. A body sent slowly but steadily is served: no time bounds a whole upload any more; the body limit and
  `set_max_sessions()` bound what uploads hold. There is no new setting: the session's `setTimeout()` is the one value.
  The HTTP/1.1 requests of an HTTP/2 server restart it the same way. HTTP/3 has QUIC's idle timeout, which every packet
  restarts (readme/19).

- **The HTTP/2 server's inactivity timeout restarts at a request's first `HEADERS` frame and at each `DATA` frame of
  its body (Huly QB-1248).** In 3.3.0 it restarted on the server's writes and at a request's dispatch, and
  `STREAM_INCOMPLETE_TIMEOUT` (10 s) was a request's age: an upload still arriving could be reset. Both now move on
  what the client sends of the request. A header block has the whole timeout (60 s by default) from its first `HEADERS`
  frame; its `CONTINUATION` frames restart nothing. A `DATA` frame that brings octets restarts the timeout and moves
  the stream's clock: a body sent slowly but steadily is served, and one that stops has its stream reset. An empty
  `DATA` or a stream `WINDOW_UPDATE` moves nothing of an incomplete request. The next entry says when streams are
  swept. The protocol tells its io by `http2_request_progress()`, if the io has one.

- **The streams of an HTTP/2 connection are swept from a timer of the session's own, each bounded by whose turn it is
  (Huly QB-1248).** 3.3.0 swept only on a write that left bytes queued. A timer now does while the connection has
  streams (`has_streams()`), every 5 s, less under a session timeout below 10 s. A stream is reset after a time without
  progress:
  - its request incomplete: `STREAM_INCOMPLETE_TIMEOUT` (10 s);
  - its response not taken by the peer: `STREAM_IDLE_TIMEOUT` (30 s), moved by what the socket takes;
  - its handler at work: the session's timeout (60 s by default), none when the session has none; 30 s in 3.3.0.
    A slower handler needs a longer `setTimeout()`.

  One octet taken within each bound keeps a response; `set_min_rate()` and `set_idle_deadline()` hold a streamed one to
  more. For a protocol you drive: `cleanup_idle_streams(now, max_idle, max_incomplete, max_unanswered)`; the
  two-argument form remains.

- **Streams that wait share what lets them send, in turns (Huly QB-1248).** Concerned: several responses that wait on
  one HTTP/2 connection. When a `WINDOW_UPDATE`, a SETTINGS frame, a sweep or room in the socket let them send, 3.3.0
  served them in the order of the server's table, each as far as the windows went: the first took everything. They now
  send one DATA frame each, of 16 KiB at most whatever frame size the peer allows, the least recently served first,
  round after round, until none can send. A stream that begins to wait takes its place behind those that already do,
  and what is handed in meanwhile waits for a turn of its own. A stream alone is served everything at once, as before.

- **A stream the HTTP/2 server resets while its header block is still arriving no longer ends the connection (Huly
  QB-1248).** The server's sweep resets a request that makes no progress for 10 s before it is complete. When its
  header or trailer block was still arriving, the next `CONTINUATION` frame ended the connection with
  `GOAWAY(PROTOCOL_ERROR)`. Those frames are now read and dropped, and the connection serves on. A refused header block
  that its client leaves open is bounded too: 10 s (`STREAM_INCOMPLETE_TIMEOUT`) from the first sweep that sees it
  refused, whatever `CONTINUATION` frames arrive. Then the protocol sends `GOAWAY(ENHANCE_YOUR_CALM)` and the session
  closes at once: its client reads the end of the connection, not that frame. If you run `ServerHttp2Protocol` on an io
  of your own, sweep while `has_streams()` is true: it now counts such a block. The protocol calls the io's
  `http2_refused_block_open()`, if any, when one opens.

- **A reset the HTTP/2 server makes outside the read dispatch no longer runs its protocol under an observer that
  cleared it (Huly QB-1248).** This concerns a program with a hook that clears the session's protocols
  (`clear_protocols()`). A stream's reset cancels its context, which runs the hook. When the reset came from outside
  the reading of a frame (`reset_stream()` called from a timer or a coroutine, the sweep), the protocol was destroyed
  while it was running: a use after free. It now lasts until the operation returns, and sends nothing more after that
  reset. Once the protocols are cleared, or the connection was extracted, `reset_stream()` returns `false`, a response
  sent on the session is dropped and the sweep does nothing; 3.3.0 used the freed protocol, or acted on a connection
  that had another owner. A protocol you install later is never taken for the cleared one.

- **The last delivery of an HTTP/2 server's drain has its bound whatever the client takes (Huly QB-91, QB-1248).** At
  the deadline of a drain, an HTTP/2 connection gets its final `GOAWAY`, if it had none, and closes once that is
  delivered. The delivery is now bounded by the linger (`set_linger()`, 2 s by default) from the deadline. The bound was
  the inactivity timeout, which the server's writes restart: a client that read slowly could keep its session. At the
  bound, a session whose output is not delivered is aborted with `DisconnectedReason::ServerDraining`, no longer
  `ByTimeout`. A delivered one is left to qb-io's lingering close, so a connection ends within two lingers of the
  deadline. A linger of zero or less still aborts at once. A session extracted during the delivery has no bound left.
  The `deadline` report still comes before that delivery: destroying the server then cuts the `GOAWAY`s.

- **An HTTP/1.1 or HTTP/2 server session keeps the first reason it ended with (Huly QB-1248).** qb-io's `disconnect()`
  updates the reason at each call. A session already ended could be disconnected again before its release, by its
  inactivity timeout, the drain's deadline or a response completed from a callback, and reported that later reason. It
  now reports the first. A `disconnect()` your own code makes still updates it. The inactivity timeout no longer acts on
  a session that has ended, nor on one in qb-io's lingering close, its output delivered; an HTTP/1.1 session type's own
  `on(event::timeout)` is not called there either. An extraction now stops the session's own inactivity timer; a
  `use<S>::timeout` or a `with_timeout` base your session type adds keeps ticking. 3.3.0 stopped none of them. The
  session names its timer `inactivity_timer_t`: a session type that declares this name no longer compiles (its entry
  under Changed).

- **The HTTP/1.1 clients read a body of exactly their limit, and name the limit when a body passes it (Huly QB-1248).**
  Both clients answered a body of exactly 100 MiB, their default limit, with a 502 "Connection closed": qb-io's generic
  message cap (`QB_MAX_MESSAGE_SIZE`, 100 MiB) cut it first. They now lift that cap, as the server session does. The
  body limit is the bound. qb-io's read cap (`QB_MAX_READ_BUFFER_SIZE`, 200 MiB) stays the ceiling of a response held
  whole in the input buffer. A response cut by a bound still fails with a 502. Its text, the persistent client's error
  and the body of the one-shot verbs' answer, now names the bound: the client's limit, or the read cap when that is
  what cut it, as it may under a limit of none or one raised past the cap. If your program compares this text with
  "Connection closed", change it.

- **A `Transfer-Encoding` that ends in an empty list element is refused `400` (Huly QB-1248).** `Transfer-Encoding:
  chunked,` is answered `400` with `Connection: close`, and the connection closes; 3.3.0 closed it without an answer.
  RFC 9110 §5.6.1.2 lets a recipient ignore an empty list element. qb refuses it, as it refuses a `Content-Length` given
  twice: two parsers in a chain could read the value differently. If a client of yours sends one, remove the trailing
  comma. `,chunked` ends in `chunked` and is read as chunked. See `readme/15-http-parsing.md`.

- **An HTTP/1.1 client closes at once the connection of a response a bound cut (Huly QB-1248).** qb now closes a
  connection that this side ends after its peer, and reads what the peer still sends for up to `linger()`. A response
  cut by the client's body limit or qb-io's read cap is the exception: the server is still sending it, and could stay
  blocked in its write when the client's thread runs no loop, as after `qb::http::run_sync()`. Both HTTP/1.1 clients set
  a linger of zero: the connection closes at once, and the server's next write fails. So does every end that the
  client's error names as a cut (`cut_by()`): a header or trailer section past its limits, no memory for the response, a
  connection error in a body, TLS ended without `close_notify`. A response that failed otherwise, such as by a malformed
  length, closes after its peer.

- **An HTTP/1.0 message with `Transfer-Encoding` closes its connection after it (Huly QB-1248).** HTTP/1.0 defines no
  transfer coding, so RFC 9112 §6.1 asks a recipient to close after such a message. 3.3.0 kept the connection when the
  request said `Connection: keep-alive`, or under `session::keep_alive(true)`. The server now serves the request,
  answers `Connection: close`, closes, and serves nothing pipelined behind it. The parser reads `keep_alive` as false
  for any message that carries the field and whose version is not HTTP/1.1. The client retires the connection of such a
  response, one to `HEAD` or a `204` included. The persistent client also does so after an interim response of this
  kind (`HTTP/1.0 100 Continue` that names a coding), once the final response is delivered. Nothing changes for
  HTTP/1.1, nor for a message without the field. To keep an HTTP/1.0 connection, send a `Content-Length`.

- **The session's keep-alive override never keeps a request that says `Connection: close` (Huly QB-1248).**
  `session::keep_alive(true)` kept the connection of a request that said `close`, and served what was pipelined behind
  it. RFC 9112 §9.6 has the server close. The override now applies only to a request that does not keep its connection
  by itself and carries neither a `Connection` nor a `Proxy-Connection` field: in practice an HTTP/1.0 request with
  neither. A request that says `close` in either field is answered `Connection: close` and the connection closes. So is
  an HTTP/1.0 request that carries either field without `keep-alive`, whatever its options. An HTTP/1.0 client that
  wants a kept connection sends `Connection: keep-alive`, or neither field.

- **`close` has precedence over `keep-alive` on every version, and a HTAB after a `Connection` option ends it as a SP
  does (Huly QB-1248).** An HTTP/1.0 message whose `Connection` field names both options was kept: `close` now wins,
  for a request and for a response (RFC 9112 §9.3). An option followed by a HTAB was not recognised: `Connection:
  close<HTAB>` kept an HTTP/1.1 connection, and `keep-alive<HTAB>` closed an HTTP/1.0 one. Both are now read,
  and so is `Upgrade<HTAB>`: with `Upgrade: websocket` it makes the request an upgrade, which the server's WebSocket
  handshake and the client's check of a `101` now accept.
  `Proxy-Connection` follows both rules.

- **A `CONNECT` request that declares content is answered `400` (Huly QB-1248).** A `CONNECT` has no content (RFC 9110
  §9.3.6). 3.3.0 routed one that named `chunked` and read what followed as the next request, and read a
  `Content-Length` as that many octets of body. A `CONNECT` with a `Transfer-Encoding`, or with a `Content-Length`
  other than 0, is now refused at the end of its header section: `400` with `Connection: close`, then the close, and
  nothing it carried is served. One with neither field, or a length of 0, is routed as before.

- **The start of a cleartext HTTP/2 connection is answered `400` by the HTTP/1.1 server (Huly QB-1248).** 3.3.0 closed
  the connection without an answer. `PRI * HTTP/2.0`, and a `PRI` whose target names a resource, `PRI /x HTTP/2.0`, are
  now answered `400` with `Connection: close`, the connection closes, and what follows is dropped. The HTTP/1.1 server
  still reads no HTTP/2 over cleartext.

- **`chunked` named twice is `400` by the parser's own scan too (Huly QB-1248).** The server's answer to such a request
  comes from llhttp, which refuses it first ("Every malformed request is answered `400`"). This entry concerns only a
  program that drives the parser itself with `http_set_lenient_transfer_encoding`, which qb never sets. There,
  `refusal_status()` is `400` for a list that names `chunked` twice, and `501` for another coding before a final
  `chunked` (`gzip, chunked`).

- **Every refusal of the HTTP/1.1 parser keeps the reason it gave (Huly QB-1279).** This concerns a program that reads
  `http_get_error_reason()` after a failed parse. In 3.3.0 llhttp wrote its own text, such as `User callback error`,
  over the parser's reason for a refusal such as a declared length past the body limit, an unsupported coding or a
  forbidden trailer field. The parser's own reason is now kept (`fail_with_reason()`), for these and for the refusals
  that are new in this version: the version, the `Host` field, a target that names no resource. A failed parser keeps it
  until `reset()`. The status of an unsupported coding is now `501` and that of a forbidden trailer field `400`
  (`refusal_status()`); both were 0.

- **The HTTP/2 server's error GOAWAY reaches a client that was still sending, and a server that keeps writing into a
  connection `qb::http2::Client` ended is no longer left blocked (Huly QB-1270).** The server session still ends at once
  with an error `GOAWAY`. When the frame was written whole, the loop now closes the socket after the client, so a client
  that was still sending reads the `GOAWAY`; on Windows it read a reset. A `GOAWAY` queued behind output the client has
  not taken is still dropped, and a connection ended for a flood closes at once (its entry under Changed).
  `qb::http2::Client`, after `disconnect()` or a `GOAWAY` of its own, kept its half-closed socket until its next
  connection or its destruction, and a server that went on writing could block. It now holds none, and the server's
  writes fail within qb-io's bound.

- **The HTTP/2 and HTTP/1.1 sessions read their real write-buffer cap, and a streamed HTTP/2 response takes no end once
  its connection is closing (Huly QB-86).** A tcp session can now read and set its write-buffer cap, 200 MiB by default
  (`QB_MAX_WRITE_BUFFER_SIZE`): `max_write_buffer_size()` and `set_max_write_buffer_size()`, which 3.3.0 did not give
  it. The rest concerns response streaming, new in this version. `stream_write_cap()`, a const member of the HTTP/1.1
  and HTTP/2 sessions, returns that cap, and an HTTP/2 flush stops under it. A stream reads the cap when it begins:
  lower it before. An HTTP/3 stream keeps `QB_MAX_WRITE_BUFFER_SIZE`. Once an HTTP/2 connection has ended with a
  `GOAWAY`, a producer's `end()` is refused, as its `write()` is.

- **Security: the HTTP/2 server's Rapid Reset guard counts the streams a client opened, not its highest stream id, and
  the resets it provokes (Huly QB-1244).** The guard ends a connection with `GOAWAY(ENHANCE_YOUR_CALM)` once more than
  `MAX_RAPID_RESETS` (100) resets count against its client and pass half of the streams it opened. A stream counts as
  opened when its request is dispatched, or when its client cancels it before the request is complete and that reset
  counts. One the protocol refuses itself (413, 414, 431, malformed) does not. A reset that the client's own frame
  provokes on a dispatched request (`DATA` or `HEADERS` after its END_STREAM, a `WINDOW_UPDATE` that takes the window
  past 2^31-1) now follows the same rule. The server's own resets (a handler that throws, a response HTTP/2 cannot
  carry) never count. The next entry gives the rule.

- **The HTTP/2 server's Rapid Reset guard spares a client that cancels the requests it gave up on (Huly QB-1282).**
  3.3.0 counted every reset, so it could close the connection of a client that cancels its requests at a deadline. A
  reset of an open stream now counts only when it is premature: no response begun, or a streamed one still being
  written, and less than two seconds since the request was dispatched, or since its stream was created if it was not
  (`RAPID_RESET_WINDOW_SECONDS`, 1 whole second). Any other reset of a stream no longer open still counts, except the
  first that arrives past that window on one of the last 64 or so streams the server ended. Every stream opened whose
  reset does not count allows one more premature reset. A second `send_response()` on a stream whose response has begun
  now returns `false` and sends nothing.

- **The HTTP/2 client holds a request to the server's `SETTINGS_MAX_HEADER_LIST_SIZE` (Huly QB-1274).** A request whose
  header list or trailer section passes the bound the server announced is no longer sent. `qb::http2::Client` answers
  it `503`, and `ClientHttp2Protocol::send_request()` returns `false` with nothing written. 3.3.0 ignored the bound.
  The size is counted as RFC 9113 §6.5.2 does: each name and value, and 32 octets a field. `send_request_trailers()`
  returns `false` for a section past the bound and the stream is reset with `INTERNAL_ERROR`; a section that waited
  behind the body is judged again when it leaves, with the same reset. A request refused before anything is sent gives
  its stream id back to the next one.

- **The HTTP/2 server resets every response it refuses itself with `INTERNAL_ERROR` (Huly QB-1273).** A client that
  reads the code of the reset sees `INTERNAL_ERROR` (`0x2`) for each response `send_response()` refuses for what it
  holds. In 3.3.0 it was `PROTOCOL_ERROR` for a forbidden or invalid field, an invalid or conflicting `content-length`
  and a refused trailer section, and `ENHANCE_YOUR_CALM` for a body past `MAX_BODY_SIZE`. Those codes blame the client,
  whose request was well-formed. As before, nothing of the response is sent and the connection serves the next request.

- **The HTTP/2 server resets a response whose body contradicts its `content-length` with `INTERNAL_ERROR`, not
  `PROTOCOL_ERROR` (Huly QB-1265).** This is one of the refusals of the entry above: the body's size differs from the
  `content-length` your response declares. HTTP/3 resets the same case with `H3_REQUEST_CANCELLED` (Huly QB-1241).

- **Security: the HTTP/2 server bounds the resets it sends on closed streams, closes a refused stream's id, frees the
  slot of a handler that throws, and makes a `WINDOW_UPDATE` of 0 and a short `PRIORITY` stream errors (Huly QB-1270).**
  A `DATA` or `HEADERS` on a closed stream draws `RST_STREAM`: at most `MAX_QUEUED_CONTROL_REPLIES` (1000) now between
  two streams the client opens, then `GOAWAY(ENHANCE_YOUR_CALM)`. A stream refused with `REFUSED_STREAM` shares that
  budget and closes its id: a frame sent on it before the client saw the refusal no longer ends the connection. A
  handler that throws as the last `DATA` completes an upload no longer holds a slot until the idle sweep (30 s). A
  `WINDOW_UPDATE` of 0 and a `PRIORITY` that is not 5 octets reset their stream (`PROTOCOL_ERROR`, `FRAME_SIZE_ERROR`),
  where 3.3.0 ended the connection; on an idle stream or stream 0 they still do, with `GOAWAY`.

- **Security: the HTTP/2 server bounds the resets it sends before a request is dispatched (Huly QB-1270).** These resets
  (a malformed request or trailer section, a stream error on an upload, a request answered 413, 414 or 431) share the
  budget of the entry above: at most `MAX_QUEUED_CONTROL_REPLIES` (1000) between two streams the client opens, then
  `GOAWAY(ENHANCE_YOUR_CALM)`. A request that is dispatched starts the count again. A client that does not read its
  answers is also held to the count of the entry below.

- **Security: the HTTP/2 guard of the replies a peer solicits counts those still queued in the output -- PONGs, SETTINGS
  ACKs and resets: a peer that reads nothing is closed at a thousand, one that reads never is by this count (Huly
  QB-1270).** A reply the peer solicits (`PONG`, `SETTINGS` ACK, reset) now counts until the socket has taken its last
  byte. With `MAX_QUEUED_CONTROL_REPLIES` (1000) queued, the connection ends with `GOAWAY(ENHANCE_YOUR_CALM)`. A
  connection that only pings, closed at its 1000th `PING` by 3.3.0, is served if it reads. Replies waiting behind a
  large response count, and so do all those to one read. An io without `bytes_written()` has them forgiven once its
  output is empty. On the client, a frame other than `PRIORITY` on an idle stream, even ids included, is
  `GOAWAY(PROTOCOL_ERROR)`.

- **The HTTP/2 client serves on when a response it resets has more frames in flight, sends a GOAWAY for the errors its
  frame layer reports, bounds its log of HEADERS on closed streams and names its own reason once (Huly QB-1270).** When
  the client reset a response past its body limit or its `content-length`, the `DATA` already in flight ended the
  connection and its other requests. It now discards what arrives on the last `MAX_RESET_STREAMS_REMEMBERED` (1000)
  streams it reset while the server could still send. A `WINDOW_UPDATE` of 0 or a `PRIORITY` that is not 5 octets
  resets its stream alone, as on the server. A request the client's own `GOAWAY` fails reads "GOAWAY sent by client:
  <reason>", without "Server sent GOAWAY:" before it. `HEADERS` on closed streams are logged at the first, then at each
  power of two of their count.

- **Security: the HTTP/2 client and server bound the frames that make no progress and draw no reply (Huly QB-1270).**
  Each such frame takes a token from a bucket of `qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST` (10000) that
  regains `NO_PROGRESS_FRAME_RATE` (330) a second; with none left the connection ends with `GOAWAY(ENHANCE_YOUR_CALM)`.
  They are: an empty `DATA`, `HEADERS` or `CONTINUATION` that ends nothing, a `DATA` of padding alone, a `PRIORITY`, a
  frame of an unknown type, an ACK that answers nothing, a `GOAWAY` after the first and, on a stream the client reset, a
  `HEADERS`, an empty `DATA` and a stream error. A repeated `GOAWAY` that changes nothing no longer reaches your
  `on(Http2GoAwayEvent)`, and not every `GOAWAY` without error is logged at `WARN`. `DATA` past the window left on a
  stream the client reset is a `FLOW_CONTROL_ERROR`.

- **Nothing is written after the GOAWAY that ends an HTTP/2 connection, and a GOAWAY that raises its last-stream-id is
  a connection error (Huly QB-1270).** A response, a trailer section or a reset your program sends after that `GOAWAY`
  is dropped, also from an observer of the `GOAWAY` event: the connection ends before the observers run, and `ok()` is
  `false` in them. 3.3.0 wrote those frames after it. The same holds after a peer's `GOAWAY` that carries an error. A
  `GOAWAY` whose last-stream-id is higher than the peer's previous one ends the connection with `PROTOCOL_ERROR`.

- **Every connection error the HTTP/2 frame layer finds ends the connection with its GOAWAY, on the server whatever
  stream the frame names; a frame after END_STREAM is STREAM_CLOSED on the client; the server no longer logs its own
  GOAWAY as received (Huly QB-1270).** A `SETTINGS`, `PING` or `GOAWAY` on a stream other than 0, a frame past
  `SETTINGS_MAX_FRAME_SIZE`, one of the wrong size or padded past its payload, a missing `CONTINUATION`: each now sends
  a `GOAWAY` with its code and reason. 3.3.0 closed without one. A request that fails for it reads "GOAWAY sent by
  client: <reason>", not "Connection lost (reason: -1)". On the client, `DATA` on a stream that completed or that the
  server reset is `STREAM_CLOSED`, not `PROTOCOL_ERROR`. The server session logs "Sent GOAWAY to client" for its own;
  `Http2GoAwayEvent::sent` tells them apart.

- **The HTTP/3 server closes a connection that negotiated another application protocol with
  `H3_GENERAL_PROTOCOL_ERROR`, not `H3_REQUEST_CANCELLED` (Huly QB-1267).** This concerns a server whose base
  endpoint's `listen()` offers a second protocol beside `h3`; `http3::Server::listen()` offers `h3` alone. A peer that
  negotiates the other protocol now reads the close code `0x0101`; 3.3.0 sent `0x010c`, the code of a cancelled request
  stream.

- **The HTTP/3 client sends as many regular fields as a server reads, and holds `:authority` to the value bound (Huly
  QB-1266).** `MAX_HEADERS_COUNT` (100) now bounds the regular fields alone, as a server counts them. 3.3.0 counted the
  pseudo-headers with them: the HTTP/3 client refused a request of 97 to 100 fields, and the server a response of 100.
  A request's `:authority` is now held to `MAX_HEADER_VALUE_LENGTH` (8192 bytes): a longer one is refused before
  anything is sent. 3.3.0 sent it whatever its size, and a peer's nghttp3 closes the connection for a value past 64
  KiB.

- **A moved HTTP/3 `connection` keeps its control stream and what the peer acknowledged of it, and the peer's SETTINGS
  are read through `recv_settings2` from nghttp3 1.14 (Huly QB-1242).** Only a program that moves a `connection` object
  itself is concerned: the servers and clients hold it by pointer. After a move, 3.3.0 took a `GOAWAY` not yet
  acknowledged for an acknowledged one (`control_stream_acknowledged()`), so a graceful close could end the connection
  before the client had it. The move now takes both with it. The peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` is read
  through `recv_settings2` from nghttp3 1.14 and through `recv_settings` below; `is_drained()` uses
  `nghttp3_conn_is_drained2` from nghttp3 1.16.

- **The HTTP/3 server resets a response it cannot submit with `H3_REQUEST_CANCELLED`, not `H3_MESSAGE_ERROR` (Huly
  QB-1241).** A client that reads the code of the reset sees `0x010c` instead of `0x010e` when `submit_response()`
  refuses a response, for instance one whose body contradicts its `content-length`. The old code says that the client's
  message was malformed; its request was not. The refusals added in this version use the same code: a response with `te`
  (Huly QB-1191), a section past the client's `SETTINGS_MAX_FIELD_SECTION_SIZE` (Huly QB-1204), a name its nghttp3
  cannot decode (Huly QB-1210). The module's client answers `502` for either code, and the connection serves on.

- **The HTTP/2 server ignores a frame on a pushed stream that has ended, and a client that cancels pushes is no Rapid
  Reset (Huly QB-1239).** A pushed stream is forgotten once it ends. A `WINDOW_UPDATE` or a `RST_STREAM` that the
  client sent on it before it saw the end closed the connection with `GOAWAY(PROTOCOL_ERROR)`, and every stream with
  it. It is now ignored; only an even id above the largest one promised is still a connection error. The client's
  resets of pushed streams no longer count for the Rapid Reset guard, which could close the connection with
  `ENHANCE_YOUR_CALM`.

- **The HTTP/2 server judges a response against the client's `SETTINGS_MAX_HEADER_LIST_SIZE` before it encodes it, and
  counts the list as RFC 9113 §6.5.2 does (Huly QB-1235).** 3.3.0 encoded the header block, then compared the encoded
  size with the bound. A list past it could leave, and a refused one left the server's HPACK table ahead of the
  client's: a later response with the same field then closed the connection with `COMPRESSION_ERROR`. The list is now
  summed before encoding: each name and value, and 32 octets a field. Past the bound the response is refused as before,
  with `RST_STREAM(INTERNAL_ERROR)` and `send_response()` returning `false`; more responses may pass it than in 3.3.0.
  A bound of 0, which 3.3.0 ignored, refuses every response.

- **HTTP/3 never sends a field name a peer's nghttp3 cannot decode (Huly QB-1210).** Such a name has more than 256
  bytes, or more than 160 once Huffman-coded; a name of 160 bytes or less always fits. A peer's nghttp3 closes the
  whole connection for it, and 3.3.0 sent names up to `MAX_HEADER_NAME_LENGTH` (1024 bytes). A request, a response or a
  trailer section that holds one is now refused before anything is sent: the client answers `503`, the server resets
  the stream. The rule is `detail::sent_field_name_fits()`. Shorten the name.

- **HTTP/3: a response carrying `te` is refused, a message past the peer's field-section bound is never sent, a response
  too large is discarded with `H3_REQUEST_CANCELLED`, and the late end of a refused or answered stream no longer closes
  the connection (Huly QB-1204).** Four changes on HTTP/3. The client refuses a response that carries `te`, with
  `H3_MESSAGE_ERROR` on its stream, as the HTTP/2 client does. A request or a response whose header or trailer section
  passes the peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` is not sent: the client answers `503`, the server resets the
  stream; there is no bound until the peer's SETTINGS arrive. A response past the client's limits is reset with
  `H3_REQUEST_CANCELLED`, no longer `H3_MESSAGE_ERROR`. What still arrives in a later read on a stream refused or
  answered early (413, 414, 431) is discarded; 3.3.0 closed the connection when that end contradicted the
  `content-length`.

- **The HTTP/2 client advertises the header-list bound it enforces, and a response past it fails its request instead of
  closing the connection (Huly QB-1211).** The client now advertises `SETTINGS_MAX_HEADER_LIST_SIZE`, 1 MiB
  (`qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE`), the bound it already enforced. A well-formed response past it
  is reset with `ENHANCE_YOUR_CALM`; its request fails with an `Http2StreamErrorEvent` and the connection serves the
  next one. 3.3.0 closed the connection with `GOAWAY(COMPRESSION_ERROR)`, and every request on it failed. A list past
  16 times the bound still closes it.

- **A field a request's `connection` header names leaves neither in its header section nor in its trailer section, on
  HTTP/2 and HTTP/3 (Huly QB-1202).** With `connection: x-hop`, 3.3.0's HTTP/2 client sent `x-hop` in both, and its
  HTTP/3 client refused the request. The field is now left out of the header section (Huly QB-1191) and of the trailer
  section: whether the `trailer` header announces it, `trailers()` holds it or
  `ClientHttp2Protocol::send_request_trailers()` is given it. The announcement does not name it. The stream still ends
  when nothing is left to send: with an empty block on HTTP/2, with no trailer section on HTTP/3. On
  `ClientHttp2Protocol` with explicit request trailers (its default), a request that announces fields it does not set
  now waits for `send_request_trailers()` also when its body waited for flow-control credit; 3.3.0 ended its stream
  there.

- **`ServerHttp2Protocol::send_push_promise()` judges what can never succeed before what only has to wait, counts the
  pushed streams the client's limit counts, and a pushed response opens within that limit (Huly QB-1202).**
  `PEER_CONCURRENCY_LIMIT_REACHED` now comes last: only that refusal is worth a retry. A promised stream not yet
  answered no longer counts toward the client's `SETTINGS_MAX_CONCURRENT_STREAMS`. A promised response without room
  under that limit waits and leaves, in order, when a pushed stream ends or the limit rises: `send_response()` returns
  `true` for it, and `false` for a second one on the stream. One that waits 30 s without progress is cancelled
  (`max_idle` of `cleanup_idle_streams()`). A client's `GOAWAY` cancels every promised stream not yet opened. A client
  that allows no pushed stream (a limit of 0) still gets `PEER_CONCURRENCY_LIMIT_REACHED`.

- **An HTTP/2 or HTTP/3 request whose `:path` holds a byte from 0x80 up in its query is malformed, as the same target
  is on HTTP/1.1 (Huly QB-1187).** A client that sends such a byte unencoded, as `é` in `/search?q=é`, now has that
  request refused: with `RST_STREAM(PROTOCOL_ERROR)` on HTTP/2, with `H3_MESSAGE_ERROR` on its stream on HTTP/3. The
  connection stays open. 3.3.0 served it on both, with the raw bytes in `query("q")`, and refused it on HTTP/1.1, which
  now answers `400`. The percent-encoded query (`?q=%C3%A9`) is served on every protocol. The module's clients send the
  query of a `qb::io::uri` as it is: encode it with `qb::io::uri::encode()`.

- **An allocation that fails while the HTTP/1.1 parser stores a message refuses it -- a request is answered `503
  Service Unavailable` -- instead of unwinding through llhttp and terminating the server (Huly QB-1186).** In 3.3.0 a
  `std::bad_alloc` in a callback of the parser terminated the process. The message is now refused: the server answers
  `503` with `Connection: close`, or closes the connection if it cannot build that answer, and a client that reads a
  response closes the connection. Any other exception there would be answered `500`. The target is covered too.

- **The HTTP/1.1 client and server write the version of their connection: a request or a response received over HTTP/2
  or HTTP/3 and forwarded goes out as `HTTP/1.1`, not `HTTP/2.0` or `HTTP/3.0` (Huly QB-1186).** This concerns a
  program that forwards a message it received over HTTP/2 or HTTP/3 through HTTP/1.1. 3.3.0 wrote the message's own
  version, `GET /x HTTP/2.0` or `HTTP/3.0 200 OK`, which HTTP/1.1 peers refuse. The request line and the status line
  now say `HTTP/1.0` for a message whose version is 1.0 and `HTTP/1.1` for any other
  (`qb::http::detail::http1_version()`). You have nothing to set. The message keeps its own version, `major_version`
  and `minor_version`, which your handler still reads.

- **An HTTP/1.1 server answers `505 HTTP Version Not Supported` to a request whose major version is not 1 -- HTTP/0.9
  and HTTP/2.0, the two others llhttp reads -- instead of serving it as HTTP/1.x (Huly QB-1186).** 3.3.0 dispatched
  `GET /admin` without a version (HTTP/0.9) and `GET / HTTP/2.0` to their routes. The session now answers them `505`
  with `Connection: close` once the header section has ended, before any body byte is read. An HTTP/0.9 client that
  sends the request line alone gets nothing until it ends a header section or the server's timeout closes the
  connection; a line without a version that ends in LF alone is answered `400`. qbm-http speaks HTTP/2 over TLS with ALPN only: the cleartext preface `PRI * HTTP/2.0` is answered `400`,
  and an `Upgrade: h2c` request is served as HTTP/1.1. A forwarded request goes out as `HTTP/1.1` (entry above).

- **A request's URI is the target the client sent: an HTTP/1.1 `//host/path` is a path, a target that is none of the
  four forms is answered 400, and an HTTP/2 or HTTP/3 `:path` or `host` field names no other authority (Huly
  QB-1177).** For `//a/x` 3.3.0 gave `uri().host()` `a` and the path `/x`. The host is now empty (read the `Host`
  field) and `uri().path()` is `//a/x`, which the router serves as `/a/x`. A test such as
  `path().starts_with("/admin")` does not see `//admin/x`: guard the route group. Collapse the leading slashes before
  you build a file path or a `Location` from it. A raw `{` (send `%7B`), a fragment, `*` without `OPTIONS` or a
  userinfo in an absolute target is answered `400`. A malformed `:path`, or a `host` that contradicts `:authority`, is
  a stream error, or a connection error where nghttp3 refuses it first. The readers are
  `qb::http::origin::request_target_uri()` and `request_uri()`.

- **A static file left alone keeps its `ETag` and its `Last-Modified` (Huly QB-1284).** `StaticFilesMiddleware` could
  give one file two dates, one second apart, so a client that held it received a `200` with the whole file where a
  `304` was due. Both validators now come from the file's own second and stay the same after a restart. A time that no
  HTTP date can hold (past the year 9999, or past what the platform's clock counts) leaves the file served without
  `Last-Modified`.

- **An entry a directory listing cannot read hides no other (Huly QB-1284).** The loop kept one entry's error where it
  reads the directory's: after a link that leads nowhere, `StaticFilesMiddleware`'s page left out every entry that
  followed and ended on "Error reading directory contents.". Such a link is left out alone.

- **On Windows the static files reach a file by its UTF-8 name (Huly QB-1284).** A URL's octets were read in the ANSI
  code page: `/caf%C3%A9.txt` named no file and was answered 404, and a directory holding one name that code page lacks
  had no listing, a 500. The octets name the file whatever the machine, a listing tells every name in UTF-8 and leaves
  out one that has none (an unpaired surrogate), and octets that are not UTF-8 are refused. Nothing changes elsewhere.

- **On Windows `StaticFilesOptions::reject_symlinks` refuses a junction (Huly QB-1284).**
  `std::filesystem::is_symlink()` answers no for one, so a path through it was served; what it leads to had to be under
  the root, and still has. A file a filter keeps elsewhere (deduplicated, in a cloud) is no link and is served.

- **A cancellation never ends the process for memory (Huly QB-1284).** `Context::cancel()` is `noexcept` and copied its
  reason: without memory for the copy the process ended. The request is now cancelled all the same, and its reason
  reads back empty. `cancel()` without a reason allocates nothing, and `cancellation_reason()` still answers "Cancelled
  by application". Without memory for the string they return, `cancellation_reason()` answers an empty text, and
  `path_param<std::string>()` and `query_param<std::string>()` throw `std::bad_alloc`; a `Slot` is still found.

- **A validation pattern and a CORS origin pattern give one answer on every standard library (Huly QB-1284).**
  `std::regex` still reads the expression, but the module matches it. A long value, or a pattern such as `^(a|aa)+$`,
  that one library could not evaluate now gets its answer. The work is at most the value's length times the
  expression's size, and the stack stays under 16 KiB. Only a pattern with a back-reference (`(\w+) \1`) can still give
  up, with "Pattern could not be evaluated (regex complexity limit exceeded)."; an Origin is then not allowed. The
  answers follow ECMAScript: some change for `\b`, `\B`, `^` in a look-ahead and `\cJ`. `\w` and the other classes hold
  ASCII alone, whatever the locale. An expression of more than 100,000 states, such as `(?:a{1000}){1000}`, is refused
  when the rule is made.

- **`CorsMiddleware` compiles its origin patterns as it is made, no longer at its first request (Huly QB-1284).** The
  cost of the compilation now comes when you make the middleware, and two servers that share one no longer write its
  options from their own cores. A pattern that is skipped (one that does not compile, one over 1024 bytes, those past
  the hundredth) is now named by a warning in the log; as before, it allows no origin. With libc++, a compilation
  refused memory ends the program, in `std::regex` itself.

- **A request's `Cookie` header is read as a browser sends it: pairs split on `;` alone, and a malformed pair dropped
  instead of the header (Huly QB-95).** 3.3.0 read this header with Set-Cookie's grammar. Now `;` alone separates;
  spaces and tabs around a name or a value go; a value between `"` loses the two quotes and nothing in it is
  unescaped; every other byte stays. A pair is dropped alone when it has no `=`, an empty or `$`-prefixed name, a
  control character other than tab, a name over 1024 bytes or a value over 4096. A header over
  `max_cookie_header_size` (16 KiB) leaves the jar empty: it is the only one for which `parse_cookies(header, false)`
  and `parse_cookie_header()` still throw `std::runtime_error`. The jar ignores case and keeps the first pair: read a
  `__Host-` cookie with `Request::cookie_value_exact(name)`. `parse_cookie_pairs()` lists every pair in order.

- **An HTTP/2 request may carry a `host` field that names `:authority`, as RFC 9113 §8.3.1 lets an intermediary retain
  one, and a response may carry a `host` field (Huly QB-1189).** 3.3.0 reset every HTTP/2 request with a `host` field,
  and every response your program gave one. Both are now served, and the client delivers such a response. A request's
  `host` must be one field and name `:authority` as text, without regard to case: `example.test:443` does not name
  `example.test`. Another authority or a second field is `RST_STREAM(PROTOCOL_ERROR)`, before any `431` or `414`.
  `ClientHttp2Protocol` still sends no `host`: a request's `Host` gives `:authority` when its URI has no host.
  `HeaderValidator::is_forbidden_header()` now answers `false` for `host`.

- **An HTTP/2 or HTTP/3 request may name its authority in its `host` field alone, without `:authority` (Huly
  QB-1195).** Both servers refused such a request in 3.3.0. Its authority is now `:authority`, or else its one `host`
  field, read by the same rule (`qb::http::origin::is_request_authority()`), and `header("Host")` gives it. A request
  with neither, an empty one, a second `host` or one that is no authority (`:443`, `a:b:c`, `example.test:99999`) is
  malformed: a stream error, or on HTTP/3 a connection error for the shapes nghttp3 refuses first. A `host` over the
  value limit is answered `431`. On HTTP/2, an unknown `:method` or a malformed `:scheme`, `:authority` or `:path`
  beside a field or a `:path` over the limits is now a stream error, not `431` or `414`.

- **The HTTP/2 and HTTP/3 fields this module sends follow the rules its servers apply on receipt: a `PUSH_PROMISE`
  promises a `GET` or a `HEAD` with a request's fields, the HTTP/2 client sends no `http2-settings`, and HTTP/3 sends
  `te` only as `trailers`, in a request (Huly QB-1191).** `send_push_promise()` now refuses another method than `GET`
  or `HEAD`, a body, `trailers()` or a `trailer` header (`INVALID_PROMISED_REQUEST`), an id not above the last one
  promised or past 2^31-1 (`INVALID_PROMISED_STREAM`), a stream the client did not open (`INVALID_ASSOCIATED_STREAM`),
  and any push after a `GOAWAY`, sent or received (`CONNECTION_INACTIVE`). A promise leaves without its
  connection-specific fields, those `connection` names, `host` and `content-length`. The clients leave out
  `http2-settings` and a `te` other than `trailers`; an HTTP/3 response with `te` is refused.

- **A malformed HTTP/2 or HTTP/3 request beside the request limits stays a stream error: a `content-length` that its
  body contradicts, a `content-length` over a limit, a field a section must not carry over a limit are no longer
  answered `431`, `414` or `413` (Huly QB-1197).** Such a request drew `431`, `414` or `413`; its stream is now reset,
  with `PROTOCOL_ERROR` on HTTP/2 and `H3_MESSAGE_ERROR` on HTTP/3. It is a request that ends with its header section,
  or with a trailer section, and whose `content-length` contradicts its body; one whose over-long `content-length` is
  no number or contradicts another; one with an over-long field its section must not carry; on HTTP/2, a `DATA` past
  the `content-length`. A request whose body may still come is answered as before. For a body that contradicts its
  length on HTTP/3, nghttp3 still closes the connection.

- **An HTTP/3 field section is bounded by the size the connection advertises, 1 MiB -- nghttp3 does not enforce
  `max_field_section_size` -- and a request whose section passes it is answered `431` (Huly QB-1196).** 3.3.0 advertised
  64 KiB and read larger sections. A section now counts each name and value, pseudo-headers included, and 32 bytes a
  field: past 1 MiB (`detail::max_field_section_size`) a well-formed request is answered `431` and a response's stream
  is refused. No section within the default request limits reaches it. A trailer section and an informational (1xx)
  response are each counted alone, and the fields of a 1xx response no longer join those of the final one. nghttp3
  bounds one field itself, a name at 256 bytes and a value at 64 KiB (a Huffman-coded one counts 8/5 of its coded
  length), and closes the connection past either. For the size, see Changed (Huly QB-1203).

- **An HTTP/3 header section may carry `proxy-authorization` and `proxy-authenticate`, as an HTTP/2 one does (Huly
  QB-1197).** Over HTTP/3, 3.3.0 refused a request with `proxy-authorization` (`H3_MESSAGE_ERROR`), its client did not
  send one, and the server did not send a response with `proxy-authenticate`, such as a `407`. All three now pass, as
  over HTTP/2. A trailer section still may not carry these fields.

- **An HTTP/3 request leaves with the fields an HTTP/2 one leaves with: a field the server would refuse is dropped, not
  the request (Huly QB-1191).** The HTTP/3 client now leaves out, as the HTTP/2 one does, the connection-specific
  fields, those that `connection` names, a `te` other than `trailers`, `host`, and a declared `content-length`: it
  writes the body's. 3.3.0 answered `503` for a `connection: keep-alive` copied from an HTTP/1.1 message or a
  `content-length` its body contradicts, and sent `te: gzip`, for which a peer's nghttp3 closes the connection. A field
  that HTTP/1.1 cannot write still refuses the request, now with `400` on the three clients (entry under Changed). More
  than `MAX_HEADERS_COUNT` (100) fields is still `503`. A response is not concerned: a connection-specific field, a
  `te` or an invalid field refuses it on both protocols.

- **A field value that starts or ends with SP or HTAB is malformed on HTTP/2 and never sent on HTTP/2 or HTTP/3 (Huly
  QB-1191).** A response your program gives with such a value is refused on HTTP/2 and HTTP/3, and its stream reset:
  trim the value. 3.3.0 sent it. A request's value leaves without the spaces and tabs at its edges (entry under
  Changed). An HTTP/2 message received with one is reset with `PROTOCOL_ERROR`, and the connection serves on; 3.3.0
  accepted it. On HTTP/3 nghttp3 removes such a field first, so the message arrives without it.
  `HeaderValidator::is_valid_header_value()` now answers `false` for such a value. HTTP/1.1 is not concerned: its
  parser drops this whitespace (Huly QB-1186).

- **The HTTP/2 server advertises the header-list bound it enforces, and a request past it is answered `431` on its
  stream instead of closing the connection (Huly QB-1196).** The server now advertises `SETTINGS_MAX_HEADER_LIST_SIZE`,
  1 MiB (`qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE`), the bound it already enforced. 3.3.0 advertised no limit
  and closed the connection with `GOAWAY(COMPRESSION_ERROR)`, every stream with it. A well-formed request past the
  bound is now answered `431` alone. A list past 16 times the bound (`hpack::HPACK_DISCARDED_LIST_FACTOR`) still closes
  the connection. If you use `hpack::Decoder` yourself, a new `decode()` overload reads such a block to its end, drops
  the fields past the bound and reports it.

- **The HTTP/3 server sends a response's `host` field, as HTTP/1.1 and HTTP/2 send it (Huly QB-1189).** 3.3.0 left it
  out of the response. The HTTP/3 client delivers it. A request's `host` is still left out: `:authority` names the
  authority.

- **An HTTP/3 request's `host` and `content-length` over the request limits are judged as they arrive and no longer
  kept (Huly QB-1196).** The server keeps neither field while the stream lives. For a 3.3.0 program only the verdicts
  change, as the entries above say (Huly QB-1195, QB-1197), since 3.3.0 dropped such a field unread. A well-formed
  request is answered `431`. A `host` that is no authority or names another one, a second `host`, a `content-length`
  that is no number or that the body contradicts refuse the stream.

- **Documented: on HTTP/3 a `host` field nghttp3 finds invalid is removed before qbm-http sees it, so a request
  carrying `:authority: example.test` and `host: user@evil.test` is served, with no `Host` (Huly QB-1195).** nghttp3
  removes a `host` that holds a byte outside its authority table (`@`, a space, `/`, `?`, `#`, a control byte) and
  reports nothing. Beside `:authority` the request is served with that authority. Of two `host` fields without
  `:authority`, the one nghttp3 keeps names the authority. Alone, it leaves no authority, and nghttp3 refuses the
  request. On HTTP/2 such a `host` refuses the stream.

- **A request path may hold `[`, `]` and `|` as browsers send them, on HTTP/1.1, HTTP/2 and HTTP/3, and the router and
  the static files take each for its percent-encoding (Huly QB-1187).** 3.3.0 sent such a path to the route of `/` on
  HTTP/1.1. `/a|b` and `/a%7Cb` now reach the route registered as either, and `route_pattern()` reports the decoded
  spelling; `uri().path()` keeps what the client sent. The static files compare their prefix the same way. A raw `\`,
  `^`, `"`, `<`, `>`, `{`, `}`, backtick or byte from 0x80 up in a path is refused: `400` on HTTP/1.1, a stream error
  on HTTP/2 and HTTP/3. A URI your program builds is read as before: `qb::io::uri("http://h/a|b")` is invalid, so
  percent-encode it. The set is `qb::io::is_request_path_character()`, which `qb::io::uri::origin_form()` and
  `absolute_form()` read a path with; the spelling compared is `qb::http::utility::decode_raw_path_octets()`.

- **Security: an HTTP/2 server serves a request whose `Cookie` header the parser refuses, without that cookie (Huly
  QB-1174).** The parser refuses a name over 1024 bytes, a value over 4096, a control character, a header over 16 KiB.
  The request is served without that cookie, or without any for a header over `max_cookie_header_size` (16 KiB, all
  lines together); the entry on a request's `Cookie` header gives the rules. The HTTP/3 server, which read no `Cookie`,
  now fills the jar too. `Request::parse_cookie_header()` reads every `Cookie` line, not only the first, the first value
  of a name winning, and no line of a trailer section.

- **An HTTP/1.1 or HTTP/2 session extracted from its server runs its extraction handler: its watcher stops and the
  contexts it was answering are cancelled (Huly QB-1182).** In 3.3.0 `extractSession()`, which a WebSocket upgrade
  uses, did not run `on(event::extracted)` of an HTTP/1.1 session, nor of an HTTP/2 session class that declares an
  `on()` of its own. The session kept watching the socket it had handed over, and its contexts stayed alive. The
  watcher now stops and the contexts are cancelled at the extraction: a handler still at work for that session sees its
  context cancelled, and the cancellation hooks run. Your session class needs no change; when its own `on()` hides the
  handler, the server calls `http1_extracted()` or `http2_extracted()`.

- **An HTTP/2 request that the same read brought behind one whose handler extracted the session is not routed (Huly
  QB-1434).** Once `extractSession()` has taken the connection, it is its next owner's: the requests behind are dropped,
  as on HTTP/1.1. 3.3.0 ran their handlers, on a session that had no connection left.

- **An HTTP/1.1 request ends with its connection, however long the program keeps the session (Huly QB-1402, QB-1432).**
  In 3.3.0 the session kept the request's context as long as itself: `REQUEST_COMPLETE` ran, and the request was freed,
  once the program had let the session go. Both now happen as the connection ends. A request whose own handler ends the
  connection or extracts the session is cancelled as that handler returns, on HTTP/1.1 and for an HTTP/1.1 request to an
  HTTP/2 server; 3.3.0 did not tell it. One already answered, or let go by `suppress_response()`, is not cancelled.

- **A response given to an HTTP/3 session that its program kept past the server is dropped (Huly QB-1433).** The
  server's end closes its connections: nothing is left to write on. 3.3.0 sent the response through the destroyed
  server.

- **A request past the bound its session set with `set_max_message_size()` is answered `413 Content Too Large` (Huly
  QB-1380).** The answer leaves, and the connection closes, as soon as the length the request declares, or the chunks
  received, pass the bound. The bound is on the body of a chunked request, whether one read brings it or several, and on
  the header section and the body together of a request that declares its length. A header section longer than the bound
  is answered `431 Request Header Fields Too Large` (Huly QB-1435). 3.3.0 counted a chunked request whole, its header
  section and its framing included. It received the whole request, then closed without an answer.

- **An HTTP/2 or HTTP/3 request keeps the limits it began under (Huly QB-1437).** A change, `set_max_body_size()` or
  `set_request_limits()`, applies to the requests that follow, as on HTTP/1.1. 3.3.0 read the body limit again at each
  piece of the body, and the field limits at the trailer section. A limit lowered meanwhile refused a request already
  accepted on its declared length.

- **A SETTINGS frame moves the windows of the HTTP/2 streams once, after its acknowledgement (Huly QB-1380).** A frame
  may carry `SETTINGS_INITIAL_WINDOW_SIZE` several times. 3.3.0's server and client moved every stream's window at each
  value, and sent what it let out before the acknowledgement. The last value is now the one applied, once the frame is
  read whole, and what it lets out leaves after the acknowledgement (RFC 9113 section 6.5.3).

- **A completion delivered after the thread's loop is destroyed is dropped (Huly QB-1246).** This concerns a program
  that ends an HTTP or WebSocket operation from the destructor of a static object, after the main thread's loop is
  gone. The awaiters of `qbm/http/coro.h` (`connect()`, `push_request()`, the redirecting client, and `receive()` and
  `close_async()` of `ws`) built a scheduler inside the destroyed loop. They now go through
  `qb::io::async::resume_via_current()`: the coroutine is resumed while the loop lives, and the completion is dropped
  after. Requires qb 3.4.

- **An awaited WebSocket `connect()` whose address there is no memory to copy throws (Huly QB-1284).** The awaitable
  keeps its own copy of the address. Built by cl as C++20, that copy was made where no exception may leave: refused,
  the program ended, in 3.3.0 too. The call throws `std::bad_alloc` and nothing was begun, as with every other
  compiler.

- **An awaited request that throws as it starts unwinds its coroutine rightly under MSVC (Huly QB-1284).** MSVC 19.51,
  optimising, unwinds a coroutine wrongly for an exception that leaves an `await_suspend` returning `void`: it can
  destroy objects declared after the `co_await`, which nothing had constructed. In 3.3.0 as well. The two awaiters of
  the module, the request's and the response stream's drain, return `bool`, always `true`, which means the same and is
  unwound rightly.

### Removed

- **`qb::protocol::http2::HeaderValidator::validate_request_pseudo_headers()` (Huly QB-1195).** A program that calls it
  no longer compiles: remove the call, or check the pseudo-headers yourself. The HTTP/2 server checks a request's
  pseudo-headers in its own pass and never called it, and it was in no documented API.
  `validate_response_pseudo_headers()`, which the client calls, stays.

## [3.3.0] - 2026-10-26

### Added

- **Matched performance fixtures for schema patterns and static files.** Pattern cells use
  identical success and rejection inputs for anchored search, unanchored search and standalone
  full matching. The static-file fixture verifies GET, HEAD, conditional and range responses
  over a private local file; context lifecycle, metadata calls and reads are timed, without a socket. Both
  revisions must use these same fixtures when comparing a correctness change.

- **TLS configuration and certificate rotation on HTTPS and HTTP/2 servers (Huly QB-98).**
  `set_tls_context`, `reload_certificates` and explicit-context `listen`/`listen_no_start`
  overloads install policy without restarting the listener. Invalid renewal leaves the serving
  context intact; established and already accepted connections retain their original context.
  ALPN is pinned to HTTP/1.1 or h2 with HTTP/1.1 fallback. Supply a fresh unpublished context:
  copies share SSL_CTX, and SNI-selected children need matching ALPN before publication.
  Fresh raw TLS server/generic contexts are supported; client-only and DTLS contexts are refused.
  Certificate-only reload replaces the entire configuration with defaults, including callbacks,
  mTLS and session state. HTTP/3 and dual-stack rotation are outside this API's scope.

- **Opt-in one-shot redirects (Huly QB-169).** Include `<qbm/http/redirect.h>` and pass the required
  trailing `RedirectOptions` to any of the eight HTTP/HTTPS helpers. The default permits five
  same-origin followed hops; the cap returns the last 3xx rather than creating 508. The separate
  `async::RedirectReply` carries the terminal attempt and ordered followed replies, preserving
  legacy prepared-request snapshots. Replayed bodies come from the logical request, avoiding
  double compression. Timeout is per attempt; history retains whole bodies and grows with actual
  followed hops. Cross-origin following is explicit and strips credentials; HTTPS-to-HTTP,
  invalid Location values, userinfo, scoped IPv6 and IPvFuture are not followed. Final completion
  is deferred until after dispatch. Existing overloads and the `async::Reply` layout are unchanged.

- **Persistent HTTP/1 access-log comparison (Huly QB-1106).** The existing benchmark suite gains
  `qbm-http-bench-http1-access-log-loopback`: batches of 32 real loopback requests on a persistent
  connection, logging off, common, or JSON. It checks response bodies and status, routed/logged
  totals and the peer address in each emitted line. Request construction and verification are
  outside the timed batch; client, server, event-loop and socket work remain inside. This is a
  measurement fixture, not a claim of a native speedup or an isolated formatter cost.

- **`drain(deadline, on_drained)` on the HTTP/1.1 server: stop it without dropping a request it has
  received (Huly QB-167).** The listening socket closes, so a new connection is refused; an idle
  session closes at once, gracefully (its sending side shut down, what its client still sends
  dropped until the client closes); a busy session answers every request it has received, in order,
  the last answer `Connection: close`, then closes. `on_drained` runs once, on the server's loop:
  `qb::http::drain_outcome::drained` when the last owned HTTP or in-place WebSocket session is gone, or `deadline` when the
  deadline came first, after aborting what is still open. `draining()` tells a draining server.
  A WebSocket upgraded in place and still owned by this server receives `1001 Going Away` and keeps
  the drain pending until it closes or the deadline aborts it (Huly QB-1097). Its Close callback is
  preserved; coroutine close waiters do not enqueue a second Close when the drain already began.
  A session extracted to another owner remains outside this server's drain. `qb::http::DisconnectedReason::ServerDraining`
  is new, appended after `Undefined`: the existing values do not move; it reports a session the
  drain closed while idle or aborted at the deadline. `drain_outcome` is meant for the HTTP/2 and
  HTTP/3 servers' drains too. Witness: `qbm-http-test-system-server-drain`.

- **`drain(deadline, on_drained)` on the HTTP/2, HTTP/3 and dual-stack servers: each connection ends
  in two GOAWAYs (Huly QB-91; RFC 9113 §6.8, RFC 9114 §5.2).** The contract is the HTTP/1.1 server's:
  one report, on the server's loop, `drain_outcome::drained` when no connection is left or
  `deadline` when the deadline came first, before `drain()` returns when none is open; `draining()`
  tells; a second call returns false. HTTP/2 closes its listener and sends each connection a GOAWAY
  naming the largest stream id and a PING; on the PING's ACK, a round trip later, the final GOAWAY
  names the last stream the client opened -- the streams up to it are served, one above it is
  refused (`REFUSED_STREAM`) -- and the connection closes after its last stream. A connection whose
  TLS handshake ends during the drain serves nothing: its one GOAWAY names stream 0; an HTTP/1.1
  connection of the ALPN fallback that has received nothing closes. At the deadline a connection
  that never answered the PING is sent the final GOAWAY and closed once it is delivered, within
  qb-io's linger bound. HTTP/3 sends the notice, a GOAWAY naming the largest stream id, then the
  final GOAWAY after two of that connection's smoothed round trips (at least 1 ms, at most the
  deadline); one shared timer services the individual due times. Older custom backends without
  a per-connection RTT retain the aggregate fallback. Each connection closes once its last request
  stream has and its GOAWAY is acknowledged. During drain, the native backend refuses new Initial
  packets without allocating a connection (Huly QB-1098). A handshake already in progress, or one
  accepted by a legacy backend without admission control, still receives GOAWAY stream 0 before
  any request is routed and closes after its acknowledgement. The UDP endpoint stays bound until
  `close()`. The dual-stack server drains both stacks with one deadline and reports once,
  `deadline` when either met it. `ServerHttp2Protocol::begin_graceful_shutdown()` and
  `complete_graceful_shutdown()` are the two HTTP/2 phases. Witnesses:
  `qbm-http-test-system-server-drain-h2`, `-unit-http2-server-protocol`, `-system-http3-loopback`.

- **`trailers()`: a message's trailer section, kept apart from its header fields, on HTTP/1.1,
  HTTP/2 and HTTP/3 (Huly QB-1073; RFC 9110 §6.5).** `Request` and `Response` gain
  `Headers &trailers()`, `const Headers &trailers() const noexcept` and `bool has_trailers() const
  noexcept`. Received: every field of the peer's trailer section is in `trailers()`, and -- the 3.x
  source-compatibility decision -- in the header fields too, after the header-section values of the
  same name, as before: code that read a trailer through `header()` keeps working, and `trailers()`
  tells a trailer field from a header field, which RFC 9110 §6.5.1 asks a recipient not to confuse.
  Sent: the fields of `trailers()` travel in the trailer section after the body -- after the fields
  the `Trailer` header announces, the 3.x way, which keeps working -- announced by a `trailer` field
  the protocol adds when the message carries none; HTTP/1.1 has a trailer section only in a chunked
  message (`Transfer-Encoding: chunked`), and a message framed otherwise, or a `MessageHead`, sends no
  trailers. A field of `trailers()` a trailer section must not carry, or that no header field could
  be, refuses the message before anything of it is sent. The section is allocated on first write: a
  message without trailers carries one null pointer; measured with callgrind on g++-14 against
  `8a2abfa` (Ir per operation), the member costs +27 per HTTP/1.1 parse alone, and the message
  constructors no longer reset the state the base constructor just built (an out-of-line call), so a
  parse costs 66-67 fewer instructions in total, a message built, moved twice, copied and destroyed
  141 fewer, and the HTTP/1.1 serializers, which reach the trailer path only for a chunked message,
  5-24 fewer. The serializers ask `qb::http::detail::writes_trailer_section` before they write a byte and
  write the start line themselves in both cases, handing the rest of a trailed message to
  `write_trailed_chunked_message` after it: the first shape wrote the start line through a second,
  out-of-line writer in the same translation unit, which made MSVC stop inlining the status code's
  `pipe<char>::operator<<` into `serialize_response` and re-allocate the header loop's registers
  (`serialize_response` 529 to 495 instructions, `serialize_request` 585 to 443; g++ unaffected). With
  one writer the two serializers are develop's instruction streams again (+9 instructions each, the
  check) and run 2 to 35 fewer instructions a message than develop on g++ (callgrind, 20 000
  messages of each of the four `http1-serialize` cells); on MSVC those cells sit within the spread of
  their own layouts (a nop-shifted family of each side spans 4 to 8 %: `BM_Http1Serialize_HeaderBlock`
  develop 280 to 304 ns), so no wall-clock difference can be read there.
- **`qb::http::origin::authority(uri)`: the authority every protocol sends (Huly QB-1064).** One
  writer for the HTTP/1.1 and WebSocket `Host` value and the HTTP/2 and HTTP/3 `:authority`, which
  five places wrote (HTTP/1.1 `host_header_value`, the HTTP/2 client and its server's push promise,
  the WebSocket client, HTTP/3): the host, an IPv6 literal between brackets without its zone
  identifier, `:port` unless it is the scheme's default. `host_header_value` returns it. Cost
  (callgrind, `8a2abfa`): the HTTP/1.1 Host value of three URIs 1115 -> 1066 instructions; an HTTP/2
  request/response round trip with the same `:authority` text 84764 -> 83857 (with the trailer
  changes), HTTP/3 request/response field blocks 6504 -> 6234 and 4215 -> 3938.
- **`validation::Result::add_error(path, rule, message, qb::json)` (Huly QB-1008).** The call a
  `CustomRule` makes with the `const qb::json &` it received did not compile under nlohmann 3.12
  (vcpkg, Homebrew): json's conversion operator to `std::optional<json>` competes with the optional's
  constructor. A member template constrained to a `qb::json` argument, of any value category,
  delegates to the `std::optional` form; any other value -- a string, a number, `std::nullopt`, a
  `std::optional` -- keeps that form and its behaviour. A plain `const qb::json &` overload, the
  first design, made each of those calls ambiguous under nlohmann 3.11 and 3.12 alike, this module's
  own parameter validator included.
- **`RecaptchaResult::has_challenge_ts` (Huly QB-537).** Whether Google's reply carried a
  readable `challenge_ts`, beside `has_score`; appended after `challenge_ts`, so positional
  aggregate initialisation keeps compiling.
- **`qb::http::MessageHead{msg}` writes a message's start line and header section, and nothing after them (Huly
  QB-493).** `out << MessageHead{request_or_response}` validates exactly as the full serialization and stops at the
  empty line that ends the header section: no body, no chunked last-chunk. The HTTP/1.1 server session now writes
  every `HEAD` response this way, and it is the head to write before a body streamed by hand as `Chunk`s (see the
  complete-message entry under Changed).
- **HTTP/3 active cancellation retains the client through its callback (Huly QB-960).** A
  cancellation callback may release the last external `shared_ptr`; the client stays alive until
  the active stream has been reset and the pending queue has resumed.
- **HTTP/3 request and response bodies advance past the initial QUIC receive window (Huly QB-503).**
  The receiver now returns flow-control credit for every DATA payload handled by nghttp3, including
  bytes discarded when a stream is refused. nghttp3's separate consumed-byte count continues to
  cover framing. Direct adapter tests check exact credit in both directions, and a QUIC/TLS loopback
  crosses multiple small stream and connection windows.
- **A coroutine parked on a client request says so in qb's `CoroutineScheduler::dump()` (Huly QB-71).** `http_awaiter`
  -- every coroutine form of the client -- begins its `await_suspend` with `qb::io::async::track_suspension(h,
  "http")`: with suspension tracking on, the dump shows the coroutine waiting on `"http"`, for how long. An awaiter
  without the call would leave the coroutine with the record of its previous wait, ageing. Off -- the default -- the
  call is one predictable branch. Pinned by `TheDumpSaysACoroutineWaitsOnARequest` in
  `tests/system/coro/coro-client-http1.cpp`; qb's `scripts/check-awaiter-tracking.py`, run over this module from the
  superproject, refuses an awaiter without it.

- **`RequestIdMiddleware`: one id per request, generated or propagated, in the context and the
  response (Huly QB-166).** `<qbm/http/middleware/request_id.h>`: `request_id_middleware<S>(options)`
  (tag `middleware::tags::request_id`, listed in `all.h`) gives each request a random UUID version 4,
  stores it under `qb::http::request_id_slot` (`Slot<std::string>`, the key `"request.id"`) and sets it
  in the response header (`X-Request-ID`, `RequestIdOptions::header()` names another) before the
  handler runs. The client's id is not trusted by default; with `trust_incoming_id()` it is adopted
  only when it is 1 to 128 characters of `[A-Za-z0-9._-]` (`is_valid_request_id`), and replaced
  otherwise -- never echoed, since the id goes into logs unchanged.

- **`Context::route_pattern()` and router observers: `Router::add_observer(std::shared_ptr<IRequestObserver<S>>)`
  (Huly QB-90).** `route_pattern()` names the route that matched in its canonical form (`/users/:id`,
  `/files/*path`, `/`, whatever slashes the registration used; a 405 names the route whose path matched; empty
  for a 404), a view of the compiled route names the context's chain retains -- what a metric or a log names a
  request by, since the raw path's cardinality is the client's to choose. `<qbm/http/routing/observer.h>`: an
  `IRequestObserver<S>` is told `on_request(ctx)` when the router creates the request's context and, exactly once,
  `on_response(ctx, RequestEnd{outcome, duration})` when its response is decided -- after the `PRE_RESPONSE_SEND`
  hooks and the hand-over to the session, before `REQUEST_COMPLETE`: every routed request, a 404, a 405, an error
  chain, the early path-length 400, a client that left (`SESSION_GONE`) and a request that ended with no
  response taken by its session (`SUPPRESSED`: a suppressed response or a routing that threw, at the context's
  destruction; a session that threw as it was handed the response, at once). `duration` runs from the router receiving
  the request to the response handed to
  the session (the protocol's serialization included, the transmission not). Unlike router lifecycle hooks, which
  are copied into every context, an observer costs no allocation per request. A router with none pays a null-pointer
  test when it creates a context and one when it finalizes it (two instructions in
  `Context::finalize_processing_internal`, g++-14 -O3), the route pattern carried from the matched node, and the new
  context members (40 bytes inside its existing allocation) initialised and destroyed: measured with callgrind on
  g++-14 release against develop `d5f2d32`, a routed request costs 22 to 25 more instructions for a match (of 5 500
  to 8 000, +0.3 to +0.4 %) and 6 more for a 404. A request a session refuses before routing (414, 431, 413)
  reaches no observer.

- **`AccessLog` and `RequestMetrics`: an access log and request metrics, as router observers (Huly QB-90).** The
  ticket named them `AccessLogMiddleware` and `MetricsMiddleware`; they are observers (`Router::add_observer`), not
  chain tasks, and are named for what they are: they see every request the router routes -- a 404, a 405, an error
  chain, the early 400, a client that left -- once its response is decided, with no allocation per request.
  `<qbm/http/middleware/access_log.h>`: `access_log<S>(sink, formatter)` writes one line per request to a sink, in
  `access_log_format::common` or `combined` (Apache's lines, byte for byte, UTC, Apache's escaping) or `json` (one
  object per line, with the request id `RequestIdMiddleware` gave the request, the route pattern, the duration and
  the outcome); a formatter of your own receives an `AccessLogRecord`; the line buffer is reused; a throwing sink is
  contained. `<qbm/http/middleware/metrics.h>`: `request_metrics<S>(options)` counts
  `qb_http_requests_total{method,route,status}`, `qb_http_request_duration_seconds{method,route}` (a histogram,
  `qb::metrics::default_duration_buckets` unless `with_buckets`) and `qb_http_requests_in_flight`, labelled by route
  PATTERN (`unmatched` for none), never by raw path; plain integers of the router's thread, a series allocated on its
  first sighting; `collect(snapshot&)` describes them for a `qb::metrics::Registry` source. `add_connections(snapshot,
  protocol, open)` describes `qb_http_connections{protocol}`. Both listed in `middleware/all.h`. Measured with
  callgrind (g++-14 release, a router of 19 routes, a request with a query, a 101-byte `User-Agent`, a `Referer` and a
  request id: 16 150 instructions with no observer): `common` about +1 520 instructions a request, `combined` +2 040,
  `json` +2 440, `RequestMetrics` +530. The line is built in a stack buffer, its quoted fields are scanned sixteen
  bytes at a time and copied whole between escapes, and its time is formatted once a second per thread; the JSON
  `duration_seconds` is rounded to the microsecond.

- **The `/metrics` endpoint: `metrics_handler<S>(actor, options)` and `metrics_response<S>(ctx, snapshot)` (Huly
  QB-154).** `<qbm/http/middleware/metrics.h>`: a coroutine route handler that scrapes every core's
  `qb::metrics::Registry` (`qb::metrics::scrape`, through the registry of the actor's own core) and answers the
  Prometheus text format 0.0.4 (`Content-Type: text/plain; version=0.0.4; charset=utf-8`): the core counters of each
  core, `RequestMetrics`, the sources of the other modules. A core that does not answer within
  `MetricsEndpointOptions::timeout` is `qb_scrape_core_up{core} 0`, never an error. Opt-in and mounted explicitly:
  the endpoint exposes the process's internals.

### Changed

- **Schema patterns search within strings (Huly QB-548).** JSON Schema `pattern` now uses
  unanchored ECMAScript search, including nested schemas and `propertyNames`; use `^...$`
  when the whole field must match. Standalone `PatternRule` keeps full-string matching.
  Both paths retain the pattern/input limits and regex-engine error handling, and schema
  rules remain compiled once per cached node.
  A leading `^` without alternation now restricts the search to the original starting position,
  avoiding pointless retries on long rejected inputs; it still accepts partial matches such as `^es`
  on `estonia`. A complete positive ASCII character class, optionally followed by `+`, searches
  its byte set directly; contiguous sets use bounded SIMD loads on SSE2 targets. Other expressions
  retain general regex search, including negation, escapes, nested classes and additional syntax.
  Regex compilation still validates every pattern. Both pattern paths read the JSON string by
  reference instead of copying it. Rejection cost can still grow with input length, because a
  valid match may occur at the final byte.
- **Static-file validators and conditional ranges (Huly QB-541).** Metadata-derived ETags
  are now marked weak (`W/`): size and second-resolution modification time do not identify
  exact file bytes. `If-None-Match` retains weak comparison, including previously issued
  tags. `If-Range` can no longer authorise a partial response with these weak tags or with
  filesystem dates whose strong-validator status cannot be established; the response is
  the full representation with 200, even for a malformed or unsatisfiable Range. Ordinary
  Range requests still produce 206/416, HEAD still sends no body, and cache preconditions
  are evaluated first. Weak tags use a compact opaque encoding built in bounded stack buffers;
  legacy decimal validators remain accepted on conditional requests. The response owns its
  header value. No content hashing, narrowed metadata or additional file read is introduced.

- **JWT generation and verification share the configured-algorithm mapping.** The ten
  supported algorithms and existing fallback retain their behavior; signing and
  verification still select their private/public keys separately. Auth-manager tests
  now assert the emitted algorithm name independently of the sign/verify round trip.

- **The HTTP/3 server's `graceful_shutdown()` sends its two GOAWAYs a round trip apart (Huly QB-91;
  RFC 9114 §5.2).** It sent the shutdown notice and the final GOAWAY back to back, which left the
  requests already on their way no time to arrive before the final GOAWAY rejected them: the
  notice goes first, the final GOAWAY two smoothed round trips later (at least 1 ms), and the call
  returns at once. Unlike `drain()`, it serves a connection made afterwards and reports nothing.
  Witness: `qbm-http-test-system-http3-loopback`
  (`GracefulShutdownSendsTheNoticeThenTheFinalGoawayARoundTripLater`, red on the previous tip: the two
  GOAWAYs arrived together).
- **A request over the body cap is answered `413 Content Too Large`, on HTTP/1.1, HTTP/2 and HTTP/3,
  and the cap is the server's own `set_max_body_size` (Huly QB-168).** HTTP/1.1 closed the connection
  with no answer at all: the parser refused the message and the protocol was invalidated. HTTP/2 reset
  the stream with `ENHANCE_YOUR_CALM`, against the HTTP/1.1 constant; HTTP/3 reset it with
  `H3_REQUEST_CANCELLED`, a client's 502. Now the answer is the same whatever the version: HTTP/1.1
  sends `413` with `Connection: close` after every request the client sent before the refused one,
  drops what the client sends meanwhile, and closes after that delivery -- after the client, through
  qb-io's lingering close (Huly QB-1089), so a client still uploading reads the answer: on Windows a
  client sending 4 MiB lost it 39 runs in 40 when the server closed at once; HTTP/2 answers `413` on
  the stream, then `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1), and the connection goes on; HTTP/3 answers
  `413` on the stream, then STOP_SENDING with `H3_NO_ERROR` (RFC 9114 §4.1.1). A declared length over
  the cap is answered before a byte of the body is read on all three. `set_max_body_size(std::size_t)`
  / `max_body_size()` are new on the HTTP/1.1 and HTTP/2 servers -- the HTTP/3 server's name -- read
  live (a request that begins after the call is judged under the new value), 0 meaning none; the
  defaults are unchanged (`protocol_limits::MAX_BODY_SIZE`, 100 MiB; 64 MiB on HTTP/3). The HTTP/1.1
  requests of the HTTP/2 server's ALPN fallback get the HTTP/1.1 answer. The HTTP/1.1 sessions no
  longer apply the transport's generic message cap (`QB_MAX_MESSAGE_SIZE`): it cut, with no answer, a
  request whose body was at the default cap -- its header section put the message past 100 MiB; the
  protocol states its bounds and answers a breach. A `Connection: close` response, and the HTTP/2
  server's HTTP/1.1 fallback, also close after the client now, through `close_after_deliver()`.
  Witnesses: `qbm-http-test-unit-http1-protocol-framing`, `-unit-http2-server-protocol`,
  `-unit-http2-server-coverage-deep`, `-system-make-server-factory-http1`,
  `-system-make-server-factory-huge-body` (new, label `huge-body`), `-system-make-server-factory-tls`,
  `-system-http3-connection-direct`, `-system-http3-loopback`.

- **The request limits are the server's, set at run time, and every version answers a request over one
  the same way (Huly QB-94).** `qb::http::request_limits` -- the target, a field name, a field value,
  the regular fields of a section, an HTTP/1.1 chunk, the body; each defaults to its
  `protocol_limits` constant, 0 means none -- is set with `set_request_limits()` / read with
  `request_limits()` on the HTTP/1.1, HTTP/2, HTTP/3 and dual-stack servers (`set_max_body_size()`
  stays, for the body alone) and read as each request arrives. The answers: `414 URI Too Long` for
  the target, `431 Request Header Fields Too Large` for a field name, a field value or a section's
  field count, `413 Content Too Large` for the body or a chunk. HTTP/1.1 sends it with
  `Connection: close` after every request received before it and closes after the client; it used
  to close with no answer for all but the body, against constants. HTTP/2 answers on the stream then
  `RST_STREAM(NO_ERROR)`; it had no field limit at all but the 1 MiB HPACK header list, which stays,
  so a request with a field value past 8 KiB, or more than 100 fields, that HTTP/2 used to route is
  now answered `431` under the defaults. HTTP/3 answers on the stream then STOP_SENDING(`H3_NO_ERROR`)
  once the section is known well-formed; it reset the stream (a client's 502). A trailer section
  counts its fields on its own on HTTP/1.1 too, as HTTP/2 and HTTP/3 count theirs, and HTTP/3 counts
  regular fields only, as the other two do. Clients read responses under the defaults. Witnesses:
  `qbm-http-test-unit-http1-protocol-framing`, `-unit-http2-server-protocol`,
  `-system-http3-connection-direct`, `-system-make-server-factory-http1`,
  `-system-make-server-factory-tls`, `-system-http3-loopback`.
- **`qb::http::RetryPolicy` is qb-io's `qb::io::reconnect_policy` (Huly QB-126).** The struct moved to
  `qb/io/reconnect.h` so qbm-redis, qbm-pgsql and the qbm-http clients share one reconnection policy;
  `qbm/http/retry_policy.h` keeps the name as an alias. Every field, builder and `next_delay()` reads as before.
  It gains `connect_timeout` / `with_connect_timeout()` (zero, the default, keeps each attempt's deadline at the
  client's own `set_connect_timeout()`) and `allows_attempt()`. Its arithmetic is pinned in qb by
  `qb-io-test-unit-reconnect-contract`; the module's `retry-policy` unit test, which pinned the same cases, is gone.

- **One trailer list and one trailer section for HTTP/1.1, HTTP/2 and HTTP/3 (Huly QB-1073).** The
  three protocols kept three lists of the fields a trailer section must not carry, and each refused
  a field another accepted. `qb::http::detail::is_forbidden_trailer_field` is now the one list, their
  union: `content-length`, `transfer-encoding`, `trailer`, `host`, `connection`, `keep-alive`,
  `proxy-connection`, `te`, `upgrade`, `http2-settings`, `proxy-authenticate`,
  `proxy-authorization`. A received trailer section carrying one now refuses the message (HTTP/1.1:
  `http2-settings` added) or the stream (HTTP/2: proxy authentication added, and the client now
  checks the list at all, see Fixed; HTTP/3: `host` and `te` added). The trailer section a message
  sends is built by one function, `qb::http::detail::plan_outgoing_trailers`, for the three; the
  HTTP/2 helpers `announced_trailer_names`, `is_trailer_field`, `announced_trailer_fields`,
  `remove_announced_trailer_fields` and the HTTP/3 helpers `announced_trailers`,
  `is_announced_trailer`, `make_trailers` are replaced by `outgoing_trailer_fields`,
  `prepare_trailed_header_block`, `plan_trailers` and `make_trailer_block` (internal namespaces);
  `HeaderValidator::is_forbidden_trailer_header` answers with the one list. An announced field a
  trailer section must not carry stays in the header section on HTTP/3 as on HTTP/1.1 and HTTP/2:
  HTTP/3 refused the message, after its headers were queued.
- **`Host` and `:authority` leave out the scheme's default port and an IPv6 zone identifier (Huly
  QB-1064).** HTTP/2 and HTTP/3 sent `:authority: example.test:443` for `https://example.test/` --
  `qb::io::uri` fills the default port in -- where HTTP/1.1 sent `Host: example.test`; every protocol
  now sends the latter (RFC 3986 §6.2.3), and a server still rebuilds the same URI, port included. A
  zone identifier (`[fe80::1%25eth0]`) has local significance only and is no longer sent (RFC 9844
  §6). The WebSocket client compared the scheme case-sensitively: `WS://host:80` kept its `:80`.
- **`hpack::convenience::encode_headers` throws on an invalid field (Huly QB-563).** It used to return
  the bytes of the fields ahead of the invalid one as if they were the whole block; it now throws
  `std::invalid_argument` and never returns a partial block. An empty list still returns an empty
  block. The `Encoder` class also gained private state for pending table-size updates: rebuild
  translation units that embed an `Encoder` (the HTTP/2 protocol templates) together.

- **`JwtMiddleware` textual claims and HSTS are corrected observably (Huly QB-553, QB-539).** No
  signature changes. `"jwt_payload"` holds `iss`, `sub`, `aud`, `jti` and `username` as the strings
  that were signed (a numeric-looking `sub` was a JSON number); HSTS is no longer sent on a plain-TCP
  connection for an absolute-form `https://` request target.
- **A refused coroutine WebSocket upgrade left below 300 answers `400` (Huly QB-610).** No signature
  change; a hook that refused with the default `200` (or a `101`) used to send it.
- **An HTTP/3 batch past the pending-request bound gets 503s instead of queuing beyond it (Huly
  QB-499).** No signature change; see the Fixed entry. `Client::push_request` and
  `Client::push_requests` return `false` when the bound refused the request or a batch member (the
  503 already delivered through the callback), as the HTTP/1.1 and HTTP/2 clients do; they returned
  `true` for any non-null callback.
- **The HTTP/1.1 serializers validate each field once, and their refusals are out of line (QB-1066/1067/1068
  follow-up).** Every header name and value was validated twice -- a first pass refused before anything was
  written, a second one, with the same predicates, while writing, whose refusal could no longer be reached. The
  second pass is gone, the refusals are cold out-of-line calls (messages unchanged), the trailer section is written
  by an out-of-line function a message reaches only when it is chunked and announces trailers, and the parser
  stores trailer fields through a callback installed for chunked messages only: a response costs about 27 % fewer
  instructions to serialize, a request 23 %, and parsing what it did before these follow-ups.
- **HTTP/1.1 chunked trailers follow the HTTP/2 and HTTP/3 contract (Huly QB-1067).** A complete chunked message
  writes the fields its `Trailer` header announces after the last chunk instead of in its header section (a field a
  trailer section must not carry stays in the head; a `MessageHead` keeps every field). The parser stores every
  received trailer field in the message's headers, as HTTP/2 and HTTP/3 surface theirs, and refuses a message whose
  trailer section carries a field that frames, routes or manages the connection, as they refuse their stream.
- **The typed `Content-Type` is derived from the raw header on first read, and nothing is allocated for the
  defaults (Huly QB-506 follow-up).** `content_type()` parses the raw `Content-Type` header (its first value,
  or the defaults) the first time it is read after a message was built, parsed, or had that header changed
  through `set_header`, `add_header`, `remove_header` or `set_content_type`; `refresh_content_type()` only marks
  it for re-derivation. The HTTP/1.1 parser no longer parses it for every header section it frames, nor does
  `set_content_type` parse it (twice) at every call: a message whose typed Content-Type nobody reads never parses
  it, and a reader pays one parse. A `ContentType` holds empty strings for the defaults and reports
  `application/octet-stream` / `utf-8` from one process-wide `std::string` each, so constructing a message no
  longer heap-allocates a 24-byte string it will most likely never show; `ContentType()` is the defaults,
  `assign(value)` re-parses in place. `content_type()` is no longer `constexpr` (it could not be evaluated at
  compile time before either). The derivation is a `const` read's side effect on `mutable` members; a message
  is, like every qb object, used by one thread at a time.
  A parameter list in the plain shape (`name=value` tokens, no quote, no backslash, no control byte) is read
  without the attribute state machine, with the machine's exact verdict; every other shape still goes through it.
- **Serializing a `Request` or `Response` writes a COMPLETE message: an empty chunked body is its last-chunk (Huly
  QB-493).** A message declaring `Transfer-Encoding: chunked` with no body used to serialize as its header section
  alone, which left the peer waiting for a body that never came (RFC 9112 §7.1). Behaviour change, source compatible:
  code that relied on that header-only output to stream its own `Chunk`s afterwards writes
  `qb::http::MessageHead{msg}` first instead. The repository's one such site, the `http1-loopback` chunked round
  trip, now does.
- **The request serializer refuses a request-target byte the request line cannot carry (Huly QB-494).** SP, HTAB, CR,
  LF, NUL, any other control byte and DEL in the URI's raw query now throw `std::length_error` before a byte is
  written, as an invalid header value already did: `qb::io::uri` keeps the query's raw bytes (its path admits only
  path characters already), so percent-encode them.
  Percent-encoded forms and every printable byte keep their exact bytes. A one-shot client answers such a request
  400 without sending it; the persistent client already answered a serialization failure 400.
  The check takes sixteen bytes per step where SSE2 is the baseline (eight elsewhere) and re-reads the last block
  overlapped instead of looping over a tail, so a query costs one block per sixteen bytes and nothing else.
- **`Body::as<Multipart>()` refuses a document its closing delimiter does not end (Huly QB-491).** A body that stops
  inside a part or its headers now throws, and `try_as<Multipart>()` yields `nullopt`, instead of returning the
  parts read so far as a complete document. Bytes after the closing delimiter (the epilogue) stay ignored.
- **The HTTP/1.1 parser accepts a trailing horizontal tab after the `Content-Length` digits and after `chunked`
  (Huly QB-555).** It is optional whitespace (RFC 9110 §5.6.3), as a trailing space already was; the message frames
  exactly as the space form does. Such a request used to be refused, and such a response read until the connection
  closed. A local patch of the vendored llhttp, recorded in `THIRD-PARTY-NOTICES`.
- **HTTP dates refuse a fixed-width numeric field that is not all digits (Huly QB-599).** `08:4x:37` or a signed
  two-digit year used to parse (as `08:04:37`, or the year 1991 for `-9`); they now yield `nullopt`, as the
  `parse_http_date` contract promises for an unknown format. Cookie `Expires` and `If-Modified-Since` read through it.
- **The HTTP/1.1 status line carries the registered reason phrase, and `Status::str()` returns it (Huly QB-1062).**
  `400 BAD_REQUEST` and `101 SWITCHING_PROTOCOLS` were llhttp's enum identifiers; the line now reads
  `400 Bad Request`, `101 Switching Protocols` -- the IANA registry's text (RFC 9110: 413 `Content Too Large`, 422
  `Unprocessable Content`), a defining document's for 306, 418 and the unregistered codes llhttp maps. Behaviour
  change, source compatible: `str()`, the string conversions, `std::to_string(Status)` and `operator<<` return that
  phrase, as their documentation always said, instead of the identifier -- so does the logging middleware's
  `"404 Not Found"`. The serializer writes it from a static table without building a string. Header names keep
  going out in lower case, now documented: field names are case-insensitive, and `Headers` keys them folded.
- **HTTP coroutine and routing templates require consistent consumer headers (Huly QB-511, QB-535, QB-514, QB-498).**
  Context hook/cancellation bookkeeping, HTTP/2 reclamation state, and coroutine WebSocket waiter storage have changed privately.
  Public method signatures remain, but WebSocket receive and close methods return newly deduced concrete
  awaiter types through `auto`. Rebuild translation units and application boundaries that share these
  template specializations together; ordinary HTTP callback factories keep their existing contracts.

- **Paired schema length bounds share one Unicode scan (Huly QB-549).**
  Cached `minLength` and `maxLength` evaluation uses one validated code-point count,
  retaining ordered keyword errors, offending-value policies and array behavior.
  Standalone length rules and parameter validation keep their existing evaluation.
  Two-byte UTF-8 blocks check all overlong leads together; exact unsigned numeric
  comparisons read the guarded integer storage without generic conversions.
  Cached schema numeric rules specialize their scalar bound once when compiled,
  preserving exact comparisons, diagnostics and non-finite-bound errors.
  Standalone numeric rules retain their JSON storage and object layout.

- **Early WebSocket frame queuing stays outside established dispatch (Huly QB-513).**
  A cold helper builds the owning queue entry; established-message forwarding keeps a
  smaller compiled path while retaining payload ownership and delivery order.

- **HTTP/2 batch completion callbacks may disconnect or enqueue another batch (Huly QB-496).** The completed
  batch now leaves the registry before invoking user code, so a disconnect cannot free its iterator during
  callback return. Ordered responses and callback cardinality are preserved.
- **HTTP/2 pending sends tolerate a failure callback that disconnects or replaces the client (Huly QB-926).**
  The client retains itself while draining the queue and checks the connection and protocol again before each
  send, so a callback cannot make the next request use a retired connection.
- **HTTP/3 callbacks can close or release their client during event delivery (Huly QB-501, QB-924, QB-927).**
  A `disconnect()` reached inside an nghttp3 read marks the client down immediately and waits until that read
  returns to destroy the protocol, close QUIC and fail remaining active work. GOAWAY's pending-request callbacks
  continue to run during the read. Reentrant connect attempts fail, new requests receive `503`, and that explicit
  close does not start an automatic reconnect. A callback that releases the last external `shared_ptr` leaves the
  client alive until the endpoint has finished dispatching the event.
- **HTTP/3 retries start with a retired transport and request cohort (Huly QB-929).** Connect-start failures,
  timeouts and remote closes close the old QUIC transport before failure callbacks can initiate another attempt;
  those callbacks see the old requests failed before they queue new work. On retry, the qb-io endpoint refreshes
  its internally owned native backend.
- **An HTTP/3 connect timer belongs to one attempt (Huly QB-500).** A cancelled attempt reports failure to its
  connection callbacks once. Its timer cannot time out a later attempt on the same client, even if that later
  attempt is still connecting when the old deadline passes.
- **HTTP/3 pending sends stop after a reentrant teardown (Huly QB-931).** The queue drain retains the client and
  rechecks connection, protocol and shutdown state before each submission, including after a failed submit and
  its callback.
- **HTTP/3 can serve sequential requests past the initial QUIC stream limit (Huly QB-934).** For a
  client-initiated request stream delivered through ngtcp2's `stream_open` callback, qb returns its
  bidirectional slot on close; ngtcp2 handles implicit openings itself. A loopback client completed 130
  sequential requests on one connection with the default limit of 100.
- **A synchronous QUIC close during HTTP/3 submission settles the in-between request (Huly QB-932).** The
  client defers teardown until native submission returns, then gives a `503` to the request already removed
  from the pending queue before it could enter the active registry. That notification still runs if an old
  request's failure callback throws during teardown; the saved exception propagates afterward.
- **HTTP/3 connect and disconnect transitions finish notification after a callback throws (Huly QB-933).**
  A throwing connection or request callback no longer strands the close or silently skips the other callbacks
  in that transition; explicit disconnect completes transport cleanup before propagating the saved exception.

- **The compression middleware offers zstd and brotli, and never chooses a codec the build cannot produce (Huly
  QB-93).** `CompressionOptions`'s default list is the codecs of `{zstd, br, gzip, deflate}` this build registers --
  `{gzip, deflate}` unless qb was built with the opt-in `QB_WITH_ZSTD` / `QB_WITH_BROTLI` (qb, Huly QB-79), and empty
  without compression; `max_compression()` holds `{br, gzip, deflate, zstd}` and `fast_compression()`
  `{zstd, deflate, gzip, br}` the same way. A browser rates every codec it lists at 1, so this order is what it gets.
  It is measured (qb's `compress-codecs` bench, a provider per stream, MSVC and g++-14): zstd compresses JSON and HTML
  1.6 to 4 times as fast as gzip at 4 KiB and 6.8 to 14 times as fast from 64 KiB, within 8 % of its ratio, and the
  middleware compresses on the loop that serves the connection; brotli's output is 0 to 17 % smaller than gzip's, as
  fast or faster from 64 KiB and up to 1.7 times slower at 4 KiB. Negotiation now passes over a name the build does
  not register: listed ahead of an accepted codec, it was chosen, refused by `Body::compress`, and the response went
  out uncompressed. The HTTP/1.1 client already advertised every registered codec (`accept_encoding()`). Pinned by
  `tests/unit/middleware/middleware-compression.cpp` -- the three lists in every build (both codecs, neither, no
  compression), a browser's `Accept-Encoding` answered with the first codec of the default order and decoded, an
  unregistered name passed over -- which catches five defects planted one at a time.

- **`LoggingMiddleware` prefixes its two lines with `[<id>] ` when the request has an id (Huly
  QB-166).** When `request_id_slot` is set -- a `RequestIdMiddleware` ran before it -- the request and
  response messages read `[<id>] Request: GET /path` and `[<id>] Response: 200 OK`; without an id they
  are unchanged.

### Fixed

- **Gateway test refusal-port ownership.** Keep the refused upstream's loopback
  port bound without listening until the gateway has stopped. A later ephemeral
  bind can no longer reuse the target; the refusal case also checks that another
  listener cannot take the reserved port. Runtime behavior is unchanged.

- **Redirect callback test isolation.** Run the throwing-completion lifetime
  oracle on a fresh thread-local listener. Pending slots inherited from an earlier
  test no longer fail its setup; the callback-count, capture-release and final
  no-work checks remain intact.

- **Verify the WebSocket benchmark's actual echo (Huly QB-519).** The server serializes the decoded
  message during its callback, while that message is valid. The preflight checks exact wire bytes
  and an inverse client decode, and rejects same-size payload and opcode corruption. The cell is
  renamed from `BM_WS_EchoRoundTrip` to `BM_WS_ServerEchoText`: its timed span covers server decode
  and serialization, without a socket, handshake setup or client decoding. This corrects the
  measurement fixture, not the production codec. Compare both revisions using this same fixture;
  historical measurements from the former cell are not directly comparable.
- **HTTP/1.1 and HTTP/2 clients wait for the final response after informational responses
  (Huly QB-508).** `100 Continue`, repeated `103 Early Hints` and other non-upgrade 1xx
  responses no longer complete a request, advance the HTTP/1.1 queue or cancel its timeout.
  Their fields are discarded; callback and coroutine results contain the final response.
  HTTP/2 accepts informational HEADERS split across CONTINUATION frames and preserves the
  connection's HPACK state. A 1xx with END_STREAM, HTTP/2 status 101, or DATA before final
  headers resets that stream with PROTOCOL_ERROR. HTTP/1.1 status 101 keeps its existing
  upgrade handling. Request bodies are still sent immediately; this adds no Expect handshake
  or informational callback API.

- **HTTP/2 stream errors retire their protocol state before notifying user code.** A handler
  that re-entered RST_STREAM for the same stream could trigger a second error notification
  and leave the outer reset reading freed state. The dormant reserved-push rejection path
  likewise no longer writes to the stream after resetting it. Public server push remains disabled.

- **Wall-clock timing for fragmented benchmark windows (Huly QB-1116).** Select `UseRealTime()`
  for warm and first-request access logging, warm HTTP/3 response/data-credit handling, static-hit,
  parameter-hit and miss routing, and WebSocket masked decoding and echo. Durations and rates use
  the instrumented wall-clock windows, avoiding rate calculations from CPU fragments rounded to
  zero. Work, pauses and validation stay unchanged; timing-boundary overhead remains, so this is
  not a pure operation cost. The `/real_time` series stays separate from historical CPU results.

- **HTTP/1 serialization preserves an explicitly empty query (Huly QB-169).** A request for
  `/path?` keeps its trailing `?`, including when written through `MessageHead`; it previously
  became `/path`. URI fragments remain absent from the wire target. The serializer acquires
  output space once for the method, separator, path and optional query, avoiding repeated
  pipe capacity and alias checks while retaining every validation before the first write.

- **Source and test comments follow the current handlers (Huly QB-1102).** Correct stale
  authentication, Cookie, date, frame-parser, WebSocket and multipart references. Describe
  malformed Base64 as an empty decode result, and distinguish nonempty CONTINUATION sequencing
  from the separate empty-frame test. Request handling and test assertions are unchanged.

- **An HTTP/3 graceful close could overtake its GOAWAY, and carried no HTTP/3 code (Huly QB-91).** A
  shutting-down connection with no request open was closed as soon as the final GOAWAY was handed
  to QUIC; `CONNECTION_CLOSE` overtakes the stream data QUIC still holds and is never retransmitted,
  so the client could miss the one frame that tells it which requests were never processed. The
  close now waits until the peer has acknowledged the control stream that carries the GOAWAY, and
  carries `H3_NO_ERROR` (0x100) instead of 0, which is no HTTP/3 error code. Not witnessed by a
  test: a loopback loses no packet, and qb-io does not report the code of a peer's
  `CONNECTION_CLOSE`.
- **Benchmark workload oracles (Huly QB-584, QB-585).** The fragmented HTTP/1.1
  driver resumes at the parser's actual pause position, including the remaining
  body bytes in the same fragment. Untimed probes check the complete message,
  callbacks and every single split boundary; body-bearing cells require message
  completion. Historical fragmented POST timings measured incomplete work and
  are not comparable to the corrected cell. The routing benchmark also checks
  pass-through middleware count and registration order with an untimed probe
  session, while retaining the original empty callback in the measured session.
  These changes affect benchmark fixtures, not the protocol or router runtime.
- **The HTTP/2 client refuses a response trailer section that frames, routes or authenticates
  (Huly QB-1073).** It checked only the connection-specific fields there: a trailer `content-length`,
  `trailer`, `proxy-authenticate` or `proxy-authorization` was accepted and merged into the
  response's headers. The stream is now reset (`PROTOCOL_ERROR`), as the server does for a request.
- **The HTTP/2 client completes a response whose trailer section was not announced (Huly QB-1073).**
  The `Trailer` header is a SHOULD (RFC 9110 §6.6.2); a header block that ends the stream after the
  DATA frames is the trailer section (RFC 9113 §8.1), split over CONTINUATION frames or not. The
  client reset such a stream ("Multiple HEADERS frames not as trailers"). A second header block that
  leaves the stream open is still refused.
- **An HTTP/2 response with an empty body sends its trailer section (Huly QB-1073).** Its leading
  HEADERS ended the stream, and the announced trailer fields, taken out of them, were sent nowhere.
- **HTTP/3 sends a message whose trailer section is empty or whose body is (Huly QB-1073).** A
  request or response announcing a trailer field it did not set was refused, as was one with trailers
  and no body (nghttp3 ended the stream on the HEADERS without a data reader, and the trailer
  submission failed) -- each after its headers had been queued. The trailer section is now built and
  checked before anything is submitted, and a reader is given whenever trailers follow.
- **HTTP/2 batch admits its members one by one against the pending bound (Huly QB-1063).**
  `qb::http2::Client::push_requests` refused a whole batch with 503s when it would exceed
  `set_max_pending_requests`, its admissible members included. Each member is now admitted as
  `push_request` admits one, as the HTTP/1.1 and HTTP/3 clients do (QB-499). A member past the
  bound gets `503` at its index before anything is allocated for it, the others are sent, and the
  callback runs once, in request order. `push_requests` returns `false` when a member was
  refused, as `push_request` does.
- **HTTP/2 client request trailers are sent once, and always (Huly QB-1061).** The fields a
  request's `Trailer` header announces went out in the leading HEADERS and again in the trailer
  block. When the body fit the flow-control windows, or there was none, that trailer block waited
  for a WINDOW_UPDATE the server had no reason to send, so the request never ended. The client now
  follows the QB-1058 contract, through the same helpers in `protocol/base.h`, shared with the
  server (since Huly QB-1073 `outgoing_trailer_fields` and `prepare_trailed_header_block`). The
  announced fields leave only in the trailer block, which `send_request` sends as soon as the body
  is out. A request that announces fields without setting them waits, on `ClientHttp2Protocol`,
  for `send_request_trailers`; `qb::http2::Client`, which never calls it, sets the new
  `set_explicit_request_trailers(false)`, so the stream ends after the body with an empty trailer
  block instead of waiting for the request timeout. `Http2ClientStream::_expected_trailer_names`
  is gone.
- **HTTP/2 client completes a response that announced trailers and sent none (Huly QB-1061).** A
  response whose `Trailer` header announced fields but whose last DATA frame ended the stream was
  never dispatched: the client waited for a trailer block that could no longer come. END_STREAM on
  DATA now completes it, with no trailer fields, once.
- **HTTP/2 client announces an explicit disconnect with GOAWAY (Huly QB-1059).**
  `qb::http2::Client::disconnect()` closed a live connection with no GOAWAY. It now queues
  `GOAWAY(NO_ERROR)` behind what the connection still had to send, through the new
  `ClientHttp2Protocol::send_shutdown_goaway()`, and lets the io deliver it before the connection
  ends -- its sending side shut down, the server reading the GOAWAY then EOF; a server that stopped
  reading holds that end at most `Client::GOAWAY_FLUSH_LIMIT` (1 s). Every GOAWAY the client sends now names the last stream the
  server initiated that the client accepted (0 while push is disabled), as RFC 9113 §6.8 defines
  it for the sender, instead of the client's own last request.
- **HTTP/2 server sends response trailers in the trailer block (Huly QB-1058).** Every response
  header, announced trailer fields included, went out in the leading HEADERS, and the trailer
  block that ended the stream was empty. The fields a response's `Trailer` header names now leave
  only in the trailer block, after the body; a field trailers forbid stays in the leading block.
  Same contract as HTTP/3. The per-response set that recorded every header sent
  (`Http2ServerStream::headers_sent_in_initial_frame`) is gone.
- **HTTP/2 server answers HEADERS after END_STREAM with STREAM_CLOSED (Huly QB-1058).** A
  HEADERS frame on a stream the client had ended was reset with `PROTOCOL_ERROR`; RFC 9113 §5.1
  prescribes a stream error of type `STREAM_CLOSED`. The client now applies a
  `SETTINGS_INITIAL_WINDOW_SIZE` change through the same `Http2StreamBase` rule as the server.
- **HTTP/2 client's disconnect reaches the server as EOF (Huly QB-1021).** The client is the io of
  every connection it makes, and qb-io's `dispose()` used to stop a standalone client's watcher and
  leave its transport as it was: after an explicit `disconnect()` (or a drained GOAWAY) the socket
  stayed open, and the server kept the connection and its routed contexts alive until the client
  connected again or was destroyed. qb-io's `dispose()` now ends the transport itself (qb QB-1060):
  a connection the client ended has its sending side shut down, so the server reads everything
  queued, then EOF, with no reset. The client relies on it; it does not close the socket itself, a
  full close that reset a server whose bytes it had left unread. The system test
  `AbruptDisconnectWithInflightStreamsIsClean` no longer closes the transport by hand.
- **HTTP/2 batch failure answers its unanswered members with 503 (Huly QB-495).** A failure pass
  (explicit `disconnect()`, connection loss, exhausted reconnection run) detached the batch registry before
  failing the members, so their failures found no batch and recorded nothing, and the final pass
  only answered slots whose status was 0 while an unanswered slot held a default `Response`, a
  `200`: the batch callback (and its coroutine overload) reported those members as empty
  successes. An unanswered slot now holds status 0 until a response fills it; the failure pass
  answers exactly those with `503` and the failure reason, keeps every received response (an
  empty `200` included) and the admission `400`s, and still calls back once.
  `BatchRequestContext`'s layout is unchanged. Witnesses in
  `tests/unit/http2/http2-client-validation.cpp` and `tests/system/http2/http2-client.cpp`.
- **HTTP/2 client renews a connection whose stream identifiers are exhausted (Huly QB-525).** The
  client stream counter grew past 2^31-1: the next id carried the reserved bit, the frame header
  masked it to stream 1 on the wire while the stream map kept the unmasked key, and the request
  never completed. `ClientHttp2Protocol::send_request` now refuses once the last identifier is
  used (`stream_ids_exhausted()`), and `qb::http2::Client` drains that connection like a graceful
  GOAWAY and sends its pending requests on a new one (RFC 9113 §5.1.1). A reset protocol counts
  from 1 again. Witnesses in `tests/unit/http2/http2-client-protocol.cpp` and
  `tests/system/http2/http2-client.cpp`; they reach the bound through `ProtocolTestPeer`, a
  test-only friend the protocol declares.
- **HTTP/2 idle sweep measures idleness from the last progress (Huly QB-531).** Nothing on the
  server ever refreshed a stream's activity time, so the sweep compared every stream's age with
  the 30 s idle budget and cancelled a response still sending like a dead one. Response HEADERS or
  DATA sent and a stream WINDOW_UPDATE received now mark the stream (a flag store on the frame
  path), and the sweep -- which already reads the clock -- stamps the time it observed them; idle
  time runs from there. A request not yet complete keeps an absolute age bound
  (`STREAM_INCOMPLETE_TIMEOUT`), so a slow upload cannot hold a stream. Witnesses in
  `tests/unit/http2/http2-server-protocol.cpp`.
- **A client's graceful GOAWAY lets the server answer its requests (Huly QB-530).** The server
  applied the last-stream-id of a client's GOAWAY to the client's own requests, closing every
  request above it -- all of them for the common `last_stream_id = 0` -- and then the connection,
  before their responses. That id bounds the server-initiated streams the client processed
  (RFC 9113 §6.8): a `NO_ERROR` GOAWAY now drops only the pushes above it and refuses new streams,
  every accepted request is answered, and the connection closes once the last stream finishes. An
  error GOAWAY closes every stream and the connection. Witnesses in
  `tests/unit/http2/http2-server-protocol.cpp`.
- **HTTP/2 server responses: HEAD sends no DATA; a promised stream can be answered (Huly QB-527,
  QB-529).** `send_response` took the body of a HEAD response as content and sent it in DATA
  frames, while HTTP/1.1 and HTTP/3 strip it; a HEAD response now ends the stream on its HEADERS,
  keeping the representation's `content-length` (RFC 9110 §9.3.2). After a successful
  `send_push_promise`, its documented next step -- `send_response` on the promised stream --
  refused the reserved state and reset the stream, so no promise could be fulfilled; the response
  HEADERS now move the promised stream to half-closed (remote) and its end closes it (RFC 9113
  §5.1, §8.4). The push API itself is unchanged (QB-102). Witnesses in
  `tests/unit/http2/http2-protocol-state.cpp` and `http2-server-coverage-deep.cpp`.
- **HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE reaches every sending stream; negative windows are a debt
  (Huly QB-528, QB-532).** The server applied a change of the peer's initial window size to OPEN,
  half-closed (local) and reserved streams but not to half-closed (remote) ones -- the state of a
  response to a finished request -- so a response waiting for credit stayed stuck until a stream
  WINDOW_UPDATE the client had no reason to send. Every stream that can still send now moves by
  the delta (RFC 9113 §6.9.2), through `Http2StreamBase::update_peer_window_size`, which no longer
  refuses a legal negative result nor a decrease near the 2^31-1 maximum; only a window pushed past
  the maximum fails, unchanged. Witnesses in `tests/unit/http2/http2-server-protocol.cpp` and
  `http2-stream-state.cpp`.
- **HTTP/2 keeps the received compression state in step (Huly QB-533, QB-534).** A header block
  the HPACK decoder could not decode reset only its stream, and the connection decoded on with a
  dynamic table possibly changed by the fields ahead of the failure; it is now a connection
  `COMPRESSION_ERROR` (RFC 9113 §4.3). A field that decodes but breaks an HTTP/2 rule still only
  resets its stream. A header block refused without decoding -- over the concurrency cap, during
  shutdown, on a closed or reset stream, after END_STREAM, on both the server and the client --
  left the table behind the peer's encoder, so the next block referencing its entries failed or
  decoded to other fields; refused blocks are now assembled across their CONTINUATION frames,
  decoded and dropped, never routed. Witnesses in `tests/unit/http2/http2-server-protocol.cpp`
  and `http2-client-protocol.cpp`.
- **HTTP/2 header blocks respect the peer's frame size and request trailers follow the body
  (Huly QB-522, QB-521).** Request trailers (explicit and automatic), response trailers and
  PUSH_PROMISE blocks were each written as one frame whatever their size; a block larger than the
  peer's `SETTINGS_MAX_FRAME_SIZE` was refused with FRAME_SIZE_ERROR. Every header block now
  leaves through one emitter that splits it over CONTINUATION frames. Trailers handed to
  `send_request_trailers` while the body still waited for window credit went out at once with
  END_STREAM, and the resumed body followed the end of the stream: the server dispatched a
  truncated request. They now wait for the last DATA frame; a second trailer section is refused,
  and a stream that has sent END_STREAM sends nothing more. Automatic trailer names taken from
  the `Trailer` header value are sent lowercase. Witnesses in
  `tests/unit/http2/http2-client-protocol.cpp` and `http2-server-protocol.cpp`.
- **HTTP/2 framer ends and opens header blocks on empty fragments too; ENABLE_PUSH checked by role
  (Huly QB-497, QB-567).** An empty final CONTINUATION carrying END_HEADERS left the framer
  expecting another CONTINUATION, so the next ordinary frame (a PING, a new request) killed the
  connection with PROTOCOL_ERROR; an empty HEADERS without END_HEADERS escaped the CONTINUATION
  gate. One end-of-block transition now follows every HEADERS, PUSH_PROMISE and CONTINUATION
  frame, empty or not, on both roles (RFC 9113 §6.10). A server's `SETTINGS_ENABLE_PUSH = 1` is a
  connection PROTOCOL_ERROR at the client (RFC 9113 §6.5.2); 0 stays accepted. Witnesses in
  `tests/unit/http2/http2-frame-layer.cpp` and `http2-client-protocol.cpp`.
- **HPACK encoder keeps one compression state with the peer (Huly QB-520, QB-526, QB-563, QB-523,
  QB-524).** A table size change -- the peer lowering `SETTINGS_HEADER_TABLE_SIZE`, or the
  encoder's own capacity -- is announced by a Dynamic Table Size Update at the start of the next
  block, the smallest size reached first (RFC 7541 §4.2, §6.3); the table never exceeds the peer's
  limit. A list with an invalid field is refused whole, with nothing appended and the table
  untouched, so the next block cannot reference an entry the peer never received. A field marked
  never-indexed stays a never-indexed literal on an exact table match (RFC 7541 §6.2.3). Value
  octets 0x80-0xFF are accepted whatever the signedness of `char` (they killed the connection on
  x86-64 GCC/Clang and MSVC builds). `validate_huffman_encoded_data` returns the decoder's verdict:
  eight `'0'` symbols, five zero octets, are valid. Witnesses in
  `tests/unit/http2/hpack-encoder-strategy.cpp`, `hpack-codec.cpp` and `http2-protocol-roundtrip.cpp`.
- **HTTP/3 batches respect the pending-request bound (Huly QB-499).** `Client::push_requests` and
  its coroutine form admit each member as `push_request` would: a member that would take the
  queued + active count past `set_max_pending_requests` completes with a 503 at its index before
  any context or timer is allocated for it. The callback still runs once, in request order, and at
  once when no member was admitted; `push_requests` returns `false` when a member was refused.
- **A moved HTTP/3 connection keeps its callbacks and state (Huly QB-502).** nghttp3 calls back
  with the user data it was given at creation and cannot be told another, so `connection<Owner>`
  now hands it a heap anchor that a move re-points: callbacks reach the destination, and the bound
  local streams, a started shutdown and parked closes travel with it. The source can be destroyed
  at once; the move used to leave every callback on it (a heap-use-after-free under ASan).
- **A moved `dual_stack_server` routes on its own stacks (Huly QB-504).** Explicit move
  construction and assignment keep the router facade bound to the server that owns the stacks; the
  implicit moves copied its pointer to the source.
- **HTTP/3 keeps the brackets of an IPv6 `:authority` (Huly QB-572).** A request to
  `https://[::1]:8443/` sent `:authority: ::1:8443`; the builder now writes the IP literal between
  brackets with the port after them (RFC 3986 section 3.2.2, RFC 9114 section 4.3.1), and the
  persistent client completes a relative target from its base the same way.
- **A WebSocket reconnect after the peer's EOF starts in the same loop pass (Huly QB-1069).** Since
  qb-io's `dispose()` closes a standalone client's transport when the peer ended the connection (Huly
  QB-1060), the cleanup the client defers for it found no socket to close and left the connection
  marked retiring: a `connect()` from the `disconnected` callback waited one more loop pass for a
  launch with nothing to retire. The cleanup now clears that state when the transport is closed
  already.
- **A WebSocket protocol-error observer cannot terminate the process (Huly QB-516).** A frame
  header the parser refuses fails the connection from `getMessageSize()`, which is `noexcept`. The
  failure now marks the connection closed before any application code runs, queues its Close
  once, and contains an exception from an `on(error)` observer of the I/O handler. The public
  client already ran its `on_error` deferred, outside the parser.
- **Lowering a coroutine WebSocket pending cap bounds the queue (Huly QB-518).** A queue already
  above a lowered `set_pending_cap` kept its length, one pop per push; the setter now drops the
  oldest frames down to the new cap at once, on `coro_client` and `coro_session`, and the arrival
  path is unchanged. A cap of 0 still only discards arrivals and never purges what is buffered.
- **A refused coroutine WebSocket upgrade answers an error (Huly QB-610).** A handshake hook that
  returned `false` or threw without choosing a status answered `200 OK`, and one that left `101`
  announced the upgrade it refused. A refusal with a status below 300 is now answered `400 Bad
  Request`; 3xx, 4xx and 5xx are sent as set.
- **A sub-millisecond rate-limit window ends at its own length (Huly QB-536).** The reset, the
  stale-entry sweep and `X-RateLimit-Reset` compared the elapsed time truncated to whole
  milliseconds, so a 500 us window never ended before 1 ms. They compare in the clock's own units.
- **reCAPTCHA `challenge_ts` is the announced instant (Huly QB-537).** The result recorded the
  parsing time. The RFC 3339 timestamp Google sends is now parsed (fraction, `Z` or numeric offset)
  and converted to UTC; an absent or unreadable value leaves `challenge_ts` at the epoch with
  `has_challenge_ts == false`. The verification verdict never depends on it.
- **HSTS follows the connection (Huly QB-539).** `SecurityHeadersMiddleware` decided from the
  request URI's scheme, which an ordinary origin-form request on an HTTP/1.1 TLS connection does
  not carry: configured HSTS was missing on HTTPS. The decision is now the session transport's
  `is_secure()` for HTTP/1.1 and HTTP/2 sessions (RFC 6797 sections 7.1, 7.2), falling back to the
  URI scheme only for a session without a transport (HTTP/3 stream sessions, test doubles).
- **Static files under a filesystem root are served (Huly QB-542).** A root that already ends with
  a separator (`/`, `C:\`) refused every descendant: the containment check demanded a second
  separator. A prefix-sharing sibling of an ordinary root stays refused.
- **The directory listing escapes its link prefix (Huly QB-543).** The request path was written
  raw into `href`, so a legal `&copy;` in it became a character reference. The prefix is now
  escaped for the attribute; percent-encodings are left as they are.
- **One schema-nesting budget per validation (Huly QB-552).** `additionalProperties` and
  `propertyNames` validated through a fresh `SchemaValidator` whose count restarted at zero, so a
  chain of them never met the 64-level bound that `properties`, `items` and the combinators
  enforce. They validate in place now, under the same budget, with the cached rules and without
  copying the sub-schema. The standalone `PropertyNamesRule` is unchanged.
- **A verified token gives back its `User` verbatim (Huly QB-553).** `auth::Manager::verify_token`
  re-read every verified claim as JSON, so an id or username such as `"123"`, `"true"` or `"null"`
  vanished, and a token whose two identifiers looked like JSON was refused. The signed branch now
  reads the token's own payload, as the unsigned branch already did. `JwtMiddleware` keeps its
  claim coercion except for the textual claims (`iss`, `sub`, `aud`, `jti`, `username`).
- **`Headers::has_header` and `remove_header` allocate nothing, whatever the name's length (Huly QB-1068).** Both are
  `noexcept`, and the header map converts a lookup key past its 128-byte stack fold into a `std::string`: a
  `std::bad_alloc` there was `std::terminate`. A longer name is now matched against each stored name. The typed
  `content_type()`'s first read may still allocate; its contract now says so (an allocation failure in that
  `noexcept` read terminates, as one in qb's `push` does).
- **The static files middleware's 304 and 416 responses drop the typed Content-Type too (Huly QB-1068).** They erased
  the raw header, which the typed `content_type()` cached by an earlier read does not follow: a later reader -- the
  compression middleware's content-type check included -- saw the type the response no longer carried. They use
  `remove_header` now.
- **The last field of an HTTP/1.1 trailer section is kept (Huly QB-1067).** The parser stored a field when the next
  one began or when the header section ended; a trailer section has neither after its last field, so it was lost --
  the only one, for a one-field trailer.
- **A refused HTTP/1.1 serialization keeps what was queued before it (Huly QB-1066).** The serializers cleared the
  whole output pipe on a refusal, dropping the responses or requests queued ahead of the refused one -- a
  pipelined response lost because the next was invalid. Every refusal now comes before the first byte is
  written, and none clears the pipe. Behaviour change: the tests that pinned the clearing now pin this.
- **Serializing a `Request` without a method is refused instead of aborting the process (Huly QB-1066).** A
  default-constructed `Request` has `Method::UNINITIALIZED`, and the serializer named the method through llhttp's
  `http_method_name()`, whose switch ends in `abort()`. Such a request, or any method value llhttp does not map,
  now throws `std::length_error`; so does an invalid URI. An empty path is sent as `/` (RFC 9112 §3.2.1), where
  the request line read `GET  HTTP/1.1`.
- **The persistent HTTP/1.1 client delivers a close-delimited response at the peer's close only (Huly QB-1066).**
  It delivered the buffered body as complete on any disconnect, a read or message cap included; it now does so
  only for a graceful close, as the one-shot client does, and the request fails otherwise.
- **`Headers::remove_header` and `CookieJar::remove` find a name passed as a `const std::string` (Huly QB-279).**
  The case-insensitive map's `erase` looked that one key form up unfolded (fixed in qb's `icase_basic_map`), so the
  header or cookie stayed whenever the name passed had an upper-case letter.
- **`set_header` accepts a view of, or the `header()` reference to, the value it replaces (Huly QB-490).** It cleared
  the stored values before building the new one, reading freed storage (a heap-use-after-free under
  AddressSanitizer, garbage bytes otherwise); the new value is now built first.
- **`content_encoding()` keeps a coding refused after the wildcard out of the wildcard (Huly QB-492).** `*, gzip;q=0`
  returned `gzip`: the refusals were collected while walking the field, too late for a `*` listed before them. They
  are collected first; selection still follows the field's order, not the q-values (QB-100).
- **A dispatched HTTP/1.1 message's typed `content_type()` matches its raw `Content-Type` on every framing path (Huly
  QB-506).** Only a chunked message refreshed it; Content-Length, empty, `HEAD` and close-delimited messages kept
  `application/octet-stream`. The parser now refreshes it where the header section ends, and a chunked message
  without a `Content-Type` no longer gains an empty one.
- **The one-shot HTTP/1.1 client answers exactly once (Huly QB-507).** A response delimited by the connection close
  (no Content-Length, no Transfer-Encoding) is delivered at EOF instead of a 502; a session disposed for any other
  reason before a verdict -- a protocol error, a read limit -- answers 502 instead of never, so a coroutine awaiting it
  no longer waits forever; and a compression or serialization failure answers 400 instead of letting the exception
  out of the connect completion.
- **A `HEAD` response that declares `Transfer-Encoding` is sent (Huly QB-493).** The server session added a
  `Content-Length` beside it, which the serializer refuses, and dropped the connection; it now keeps the response's
  own framing and writes its header section only.
- **A copied or moved `Parser` parses into itself (Huly QB-510).** The callbacks reached the parser through a
  self-pointer the implicit copy and move copied verbatim, so a copy wrote into its source -- or into a destroyed
  object. They now find it through the state llhttp executes; copy and move are complete at every phase.
- **`MultipartParser` keeps its end state when bytes follow the closing delimiter in the same feed (Huly QB-491).**
  It returned without committing it, so `succeeded()` was false for any document followed by a CRLF.
- **The vendored llhttp's provenance note says what the code is (Huly QB-554).** The files claimed llhttp 9.2.1 with
  only the symbol prefix changed; they are llhttp at upstream commit 8371b40 (between 9.2.1 and 9.3.0, whose version
  macros still read 9.2.1), with a local `HTTP_UNINITIALIZED` enumerator, an `api.c` wasm table as upstream wrote it
  later, and the QB-555 patch. `THIRD-PARTY-NOTICES` lists each difference and the procedure that regenerates the
  sources, verified byte for byte.
- **API documentation checks reject comment-only names and invalid later citations (Huly QB-561, QB-562).**
  The shipped guard indexes C++ code without comments or literals and examines every
  citation on a line before accepting it.
- **Module build and CI paths cover the code they claim to check (Huly QB-557–560, QB-621).**
  The C llhttp parser receives sanitizer compile flags; scheduled tests check out paired
  `develop` branches; doc-lint runs after checker or workflow edits. The pull request template
  points to the public superbuild recipe and clang-tidy includes module headers.
- **HTTP/1.1 callback reentry preserves the next connection cycle (Huly QB-509).** A closing response
  publishes disconnected state before its callback. Failure notifications settle a detached old cohort,
  while new requests and explicit connect intents survive for the next cycle. Reentrant connect starts
  after old callback/protocol dispatch returns, including with automatic reconnect disabled. Destruction
  still abandons pending connect observers; explicit disconnect reports cancellation once.
- **Lifecycle hook registration stays stable during dispatch (Huly QB-511).** Hooks added by a hook
  become visible after the outermost dispatch returns, preserving active callable state, registration
  order, and isolation between request contexts.
- **Retained request contexts keep route-parameter names valid (Huly QB-512).** Compiled chains retain
  their matching name storage through teardown, 405/error transitions, and `REQUEST_COMPLETE`, including
  contexts retained after their router or session is gone. Standalone copied `PathParameters` still borrow
  key names. A pre-handler hook's completion or error chain is preserved when routing resumes.
- **Conditional cancellation reaches the selected child (Huly QB-535).** Selection is per context and
  reaches nested pending leaves once. Predicate completion/cancellation and a throw after synchronous
  child completion cannot replace newer work. The existing child `cancel()` remains a notification,
  without native-operation preemption guarantees for a shared middleware instance.
- **Destroyed WebSocket awaiters release their waiter reservations (Huly QB-514).** Abandoned receive,
  next-frame, and close waiters no longer block a successor or consume its later completion. A second
  live waiter still fails explicitly; frame buffering and actor cancellation behavior are unchanged.
- **WebSocket close validates before publishing coroutine state (Huly QB-515).** Rejected codes and
  invalid UTF-8 reasons leave a valid later close or peer-close echo available. This does not add a full
  allocation/serialization rollback guarantee for queued bytes or the base WebSocket close state.
- **HTTP/2 full output drain releases completed stream contexts (Huly QB-498).** EOS uses the same
  completed/native-closed collection as write progress. Registry ownership is removed before hooks, and
  reentry or newly queued output cannot invalidate an iterator or earn cleanup before its later write.
  Collection selects batches of 32 IDs with 128 bytes of stack ID scratch and no heap scratch,
  refinds and rechecks each ID, and releases one detached context after POST before considering the next.
  Same-drain rescans catch silent eligibility changes from hooks or destruction, including the no-hook
  case, within a removal budget fixed to the registry size at entry. Selection remains unordered. First-POST
  session extraction cancels the remaining contexts. Public API and Session data members are unchanged;
  this is not a measured performance-gain claim.
- **Neutral HTTP/2 peer resets cancel unfinished routed work (Huly QB-568).** `RST_STREAM(NO_ERROR)`
  reaches the stock session lifecycle without becoming a public stream-error event. Context ownership
  is removed before cancellation; custom protocol I/O handlers acquire no required new callback.

- **JSON Schema validation preserves Unicode and numeric meaning (Huly QB-549, QB-550, QB-551).**
  `minLength`/`maxLength` count Unicode code points rather than UTF-8 bytes, rejecting malformed
  programmatic strings without echoing them in an error. Numeric bounds compare signed, unsigned,
  and floating values without rounding 64-bit integers through `double`; numeric exclusive bounds
  work on their own while the earlier boolean form remains supported. `uniqueItems` and `enum`
  use recursive JSON equality, so mixed numeric representations compare by value even inside objects.
  Long multibyte strings now require a linear Unicode scan where the former byte-count check
  was constant-time; the short-ASCII path remains fast.
- **Static file index paths stay inside the configured root (Huly QB-538).** Directory index selection now checks
  the canonical target and applies the symlink policy before serving the file; its MIME type follows the configured
  index name.
- **Static file validators follow HTTP precedence (Huly QB-540).** A present `If-None-Match` now takes precedence
  over `If-Modified-Since`, including when the entity tag differs or the header value is empty.
- **Request validation keeps error policies and verdicts consistent (Huly QB-544, QB-546).** A body schema now
  receives the request validator's Full, Preview, or None policy and byte budget in either configuration order.
  Nested `additionalProperties` errors keep their already-shaped value when their field path is prefixed, so a
  compound Preview is captured once.
  A parameter rule that returns `false` without adding an error now emits one named for that rule, so both direct
  parameter validation and routed requests reject it; explicit rule errors retain their detail.
- **Validation previews keep complete UTF-8 characters (Huly QB-545).** Truncating a valid multibyte value at
  the preview byte limit no longer turns a JSON validation response into a 500.
- **Sanitized Content-Type refreshes its typed view (Huly QB-547).** A changed raw header is reflected in
  `Request::content_type()` before downstream validation and handlers read it.

- **Out-of-range native unsigned token times are rejected by `auth::Manager` (Huly QB-983).** In the explicitly
  signature-unchecked verification mode, an unsigned `nbf` above `INT64_MAX` could become negative when converted to
  `int64_t` and pass the time check. The manager now checks the unsigned range before converting it; in-range signed,
  unsigned, and string claims keep their existing behavior.

- **WebSocket client connection hardening (Huly QB-513, QB-609, QB-517).** A client destroyed
  during an in-flight transport connect no longer leaves a callback that can access it. A
  nonzero connect timeout now covers the transport and the HTTP Upgrade as one deadline, with
  one failure completion when the server withholds its response. A retry started from that
  failure callback waits for the retired transport to finish closing and drops its buffered bytes.
  Parsed handshake errors, established notifications and disconnect callbacks run after parser
  dispatch, so they may release the client;
  a request hook that cancels or replaces an attempt cannot send its retired Upgrade. A peer
  close before the 101 reports a failed connect, and clients reject a 101 response that selects
  an extension they did not offer. The qb-io integer and typed `disconnect(reason)` overloads
  remain available through the WebSocket client.

- **HTTP/3 `set_verify_peer(false)` takes effect in optimized AppleClang consumers (Huly QB-939).** In an
  AppleClang 21 Release build of a large client translation unit, the inlined setter wrote eight bytes before
  `_verify_peer`. The client still verified a self-signed certificate and failed the QUIC handshake with TLS
  alert 48. The setter now lives in the module binary, preserving its API and object layout while writing the
  intended field.
- **JSON response serialization errors reach the router instead of terminating the process (Huly QB-489).**
  The rvalue `Body` JSON assignment was `noexcept` despite strict UTF-8 validation in the serializer. It now
  propagates the error like const JSON assignment, and both paths clear partial output before throwing. A
  `Context::json` handler can therefore finish through the router's 500 path. Unit tests pin invalid and valid
  UTF-8, the rvalue termination boundary, partial-body cleanup, and the routed error response.
- **One-shot HTTP clients choose TLS for mixed-case HTTPS at an explicit port (Huly QB-505).** The shared
  case-insensitive scheme comparison selects the secure transport. Other schemes fail locally with 400; HTTPS on
  a build without SSL fails locally with 503. Neither rejection opens a connection. Loopback tests cover TLS and
  plaintext servers, including the SSL-disabled build. The paired qb-io default-port lookup (QB-919) now also
  handles portless mixed-case URLs.

- **A large incompressible body survives compression, and a truncated one is refused (Huly QB-464).**
  `Body::compress` and `Body::uncompress` stopped as soon as their INPUT was consumed, not when the codec said the
  stream was done. A codec may take every byte and still hold output -- deflate's stored blocks and the gzip header
  outgrow the `size + 32` window on incompressible data -- so a 1 MiB random body came back 1 048 438 bytes long
  under gzip (1 048 446 under deflate), and `uncompress` accepted the truncated stream as a shorter, valid-looking
  body. The HTTP/1.1 client compresses the request it sends under a `Content-Encoding`, so it sent such a body cut
  short, and every `uncompress` -- the client's on a response, the `CompressionMiddleware`'s on a request -- took a cut
  stream for the whole body. The middleware's own responses were spared: it keeps a result only when it is SMALLER
  than the body, which a stream cut at the `size + 32` window never is. Both loops now run until `done`; `uncompress`
  grows its output geometrically and throws `std::runtime_error` when the stream ends before its end marker. Pinned by
  `tests/unit/message/body-codec.cpp` (1 MiB random and 8 MiB compressible, through every registered codec) and
  `tests/unit/message/body-uncompress-malformed.cpp` (every truncation point of a gzip stream is an error). The zstd
  and brotli codecs (qb, Huly QB-79) failed the same way on the old loops: the random body came back 1 048 575 bytes
  long under zstd, the 8 MiB one 28 bytes long under brotli.

- **A server's listening socket going down now reaches the server, and stops the watcher (Huly QB-252).** The
  acceptor routes `event::disconnected` to the HTTP/1.1 and HTTP/2 servers through `qb::has_own_on`, which could
  not see their private handlers, so it threw "Acceptor has been disconnected" instead; the event loop contained
  the exception, and the throw had left `dispose()` before it stopped the watcher -- the listening socket stayed
  armed on a disposed acceptor, a client then waiting in the backlog made every loop pass dispatch it, and the
  derived server never heard that it had stopped accepting. Both servers now befriend the detector; the HTTP/2
  server forwards `qb::http::event::disconnected` to the derived server and logs, as the HTTP/1.1 one does (its
  handler used to be empty).

- **The router's "deferred completion" system test defers (Huly QB-300).** `AsyncHandlerCompletesOverTheLoop`
  (`tests/system/routing/router-e2e-advanced.cpp`) completed its response from `qb::io::async::callback(...,
  qb::duration::zero())`, which calls the lambda inline before it returns: the response was finished inside the
  handler, and only the immediate path was ever exercised. The route now arms a 1 ms callback and the response
  carries its phase -- whether the handler had returned (`X-Handler-Returned`) and how many loop dispatches completed
  between arming and completion (`X-Dispatches-Between`, from the listener's `total_events_processed()`) -- which the
  test asserts ("yes", above zero). The zero-delay route stays as the control,
  `ZeroDelayCallbackCompletesInlineBeforeTheHandlerReturns`, asserting the other phase ("no", 0). Test only.

### Removed

- **`Http2ServerStream::server_will_send_trailers` (Huly QB-102)** -- a member declared "REVIEW if needed" and
  read nowhere. `ServerHttp2Protocol::send_push_promise` stays: it is a documented, tested public API (push is
  disabled by default, and our client advertises `SETTINGS_ENABLE_PUSH = 0`).

### Documentation

- **The HTTP book and agent reference now match the shipped routing, body, validation, cancellation, and WebSocket contracts (Huly QB-600–606, QB-615, QB-618–620, QB-622).** Coroutine middleware takes only `ctx`; direct group/controller mutations require an explicit recompile; schema validators remain core-local; Body append and assignment sets are distinct; cancellation and error-result paths now state their actual status behavior. WebSocket examples use public headers, `qb::io::uri`, and the callback event argument, and the support policy no longer embeds a stale minor line.

- **`content_encoding()` says what it does (Huly QB-100).** The API sheet said "no q-value weighting" and
  `headers.h` said q-values were not parsed: q=0 or a malformed q refuses a coding, and among the acceptable
  codings the FIRST in the header's order wins, not the highest q -- `CompressionMiddleware` ranks by q itself.
- **Six `readme/` citations re-derived (Huly QB-254).** Each range started on the blank line above the block it
  meant (`03-routing-overview`, `09-custom-middleware`, `10-request-context`, `11-authentication` twice,
  `14-async-http-client`); found by the strengthened `scripts/cite-check.py`, which now reads a range's first line,
  the `src:` form's blank targets, bare basenames, slash-joined lists and citations embedded in prose tokens.

## [3.2.1] - 2026-09-24

### Fixed

- **A malformed HTTP/3 message closed the whole connection, not its stream, for what this module
  checks itself (Huly QB-234).** More than `MAX_HEADERS_COUNT` fields, a field value over its
  length limit, a request method the module does not know, a `trailer` field inside the trailer
  section: each of the four validation sites of the protocol connection failed its nghttp3
  callback, which fails the engine's read, and the read's answer to that is `CONNECTION_CLOSE` --
  every other exchange multiplexed on the connection went down with the malformed one, on the
  server (a request) and on the client (a response); behind a gateway that multiplexes several
  users onto one upstream connection, one user's malformed request failed the others'. RFC 9114
  section 4.1.2 makes a malformed message a STREAM error, and the stream alone is refused now: reset
  with `H3_MESSAGE_ERROR`, what still arrives on it dropped, the message never handed to the router
  or to the response callback, the connection and its other streams untouched, the peer seeing the
  reset (a client's 502) -- the shape the body-over-limit site took in 3.2.0. **The other tier is
  the library's.** nghttp3's own validator runs before any callback (pseudo-header order, presence
  and uniqueness, field-name syntax and a 256-byte name cap in its QPACK decoder, the
  connection-specific fields, content-length arithmetic, `:status`), and what it rejects comes back from `nghttp3_conn_read_stream2` as a negative read:
  by its contract a connection error after which only `nghttp3_conn_del` is legal, so those
  malformations still close the connection -- as they do in every nghttp3-based server, ngtcp2's
  reference server included -- and the docs now say which checks belong to which tier. That close
  carried the raw library code (105, 107) as the QUIC application error code; it carries the H3
  code nghttp3 infers from it (`H3_MESSAGE_ERROR`, `H3_FRAME_ERROR`, the QPACK codes) now, on the
  read and on the write path. Tests: four direct-connection cases feeding the frames a malformed peer
  sends (`*RefusesTheStreamNotTheConnection`; the header-count limit in both polarities), each
  failing against the previous code, one pinning the library tier's error code
  (`AMalformationNghttp3RejectsClosesTheConnectionWithMessageError`), and the loopback
  `ClientRejectsResponseContentLengthMismatch` proving the client's connection serves the next
  request after a refused response.

## [3.2.0] - 2026-09-21

### Added

- **`qb::http::RetryPolicy` (`retry_policy.h`) and the HTTP/2 client's reconnection run (Huly
  QB-103).** The same shape as `qb::redis::RetryPolicy` -- `max_attempts` (-1 = unlimited),
  `initial_delay` 100 ms, `max_delay` 30 s, `multiplier` 2, `jitter` +-25 %, `on_retry(attempt,
  next_delay)`, the `with_*` builders -- plus one pure function, `next_delay(attempt, rng)`, the wait
  after `attempt` failed attempts (the redis arithmetic, in integer milliseconds), so the policy is
  unit-tested on its own. `qb::http2::Client` gains `enable_auto_reconnect(RetryPolicy)` /
  `disable_auto_reconnect()` (the redis names; `set_auto_reconnect(bool)` stays and keeps the
  policy), `is_reconnecting()` and `reconnect_attempts()`. A run is the sequence of attempts between
  a connection loss and the next connection that comes up: attempt 1 immediate, then the policy's
  waits; once exhausted the waiting requests fail with a 503 `Reconnection attempts exhausted (N)`
  and the client stays down until the next `connect()`, explicit or the auto-connect of a later
  push. An explicit `disconnect()` starts no run (the HTTP/1.1 client's `_intentional_disconnect`
  rule): its verdict is `"Connection closed"` and a push after it connects on its own. The
  `connect_timeout` field of the redis policy is not carried: `set_connect_timeout()` applies to
  every attempt. Tests: `unit/retry-policy/retry-policy.cpp` (the arithmetic, its caps,
  its jitter bounds, its pathological inputs) and ten system cases at the end of
  `system/http2/http2-client.cpp` (the run observed end to end against a server that only speaks
  http/1.1: 40/80/160 ms waits measured, the verdict, the count; `max_attempts` 0; the server coming
  back during a wait; a disconnect cancelling the scheduled attempt; a disconnect while connecting;
  jitter spreading a run; a peer drop with a request in flight served by the run; an explicit
  disconnect failing it once and starting none; a deferred connect and a follow-up push both
  served; auto-reconnect off).

### Fixed

- **An HTTP/3 server's `graceful_shutdown()` cut the response it was waiting for.** A connection
  that was shutting down closed as soon as its last handler had answered, that is once the
  response had been HANDED to the QUIC transport. Handed is not sent: the transport's send queue
  holds whatever the congestion window or the pacer will not let out yet, and `CONNECTION_CLOSE`,
  which neither holds back, overtook it. Any response wider than one flight was truncated, every
  time -- a 256 KiB body arrived as a 503 `QUIC connection close received` -- and so was a
  response of a few bytes whenever the pacer deferred its second packet, which a real round trip
  does as a rule and a loopback does on a loaded host (seen once on the arm64 CI guest, as a
  failure of `GracefulShutdownWaitsForActiveAsyncContext`; never in 400 quiet repetitions). The
  connection now closes when its last request stream has CLOSED, which the transport reports once
  the peer has acknowledged the final byte. `graceful_shutdown()` therefore returns with such a
  connection still open and the close follows the acknowledgement; a peer that has gone away is
  ended by the transport's idle timeout, as before. Test:
  `GracefulShutdownDeliversResponseWiderThanTheCongestionWindow`, which fails against the previous
  code on every run and on every platform.
- **An HTTP/3 connection kept every exchange it had ever carried, client and server.** The
  protocol connection keeps state beside each stream -- the request, the response and the copy of
  the body the HTTP/3 engine reads from -- and releases it when the engine reports the stream
  closed. nghttp3 has no view of the transport and reports that only when it is TOLD the QUIC
  stream closed; nothing told it, so the release callback was dead code and the state lived as long
  as the connection: forty requests of 4 KiB over one connection left 43 entries on each side where
  3 requests leave 6. A long-lived connection grew by the size of everything it served. The QUIC
  stream-closed event now reaches the engine (`connection::close_stream()`; a close delivered
  while an engine call is on the stack is parked and replayed when it unwinds, because the engine's
  write vectors point into the stream being freed). `Server::http3_stream_state_count()` and
  `Client::get_stream_state_count()` expose the figure, which follows the requests in flight, not
  the requests served. Test: `StreamStateFollowsRequestsInFlightNotRequestsServed` (43 against 6 on
  both sides without the fix).
- **A body over the HTTP/3 limit closed the whole connection, not the stream.** `set_max_body_size`
  is documented as resetting the stream, and the stream was reset -- then the callback that saw
  the overflow failed, which fails the HTTP/3 engine's read, and the read's answer to that is
  `CONNECTION_CLOSE`: every other exchange multiplexed on the connection went down with the
  oversized one, on the server (a request body) and on the client (a response body). The peer did
  not even see the same error twice: the pacer can hold a `RESET_STREAM` back, nothing holds a
  `CONNECTION_CLOSE`, so it reported now the stream reset (502) and now a lost connection (503) --
  61 times in 300 for `ServerRejectsRequestBodyOverLimit` on a loaded arm64 guest, never on a quiet
  host. The stream alone is refused now: reset in both directions, what still arrives on it dropped,
  the message never handed to the router or to the response callback; the connection and its other
  streams are untouched. Test: `BodyOverLimitRefusesTheStreamNotTheConnection` (the same
  connection serves the next request; without the fix it is gone and the follow-up answers 503).
- **The HTTP/2 client's automatic reconnection was immediate and unbounded, and started from
  inside the handler that observed the failure (Huly QB-103).** `attempt_reconnection()` called
  `connect()` on the spot -- the [`2/client.cpp` L703](https://github.com/isndev/qbm-http/blob/438e977f167e057a757101bd4de504d407dd23de/src/qbm/http/2/client.cpp#L703) comment said "you might want exponential
  backoff" -- so a client with work pending against a server in incident reconnected as fast as
  the failure came back, for as long as its callbacks re-queued. Every attempt now fires from the
  client's own one-shot timer (the connect and request deadlines' mechanism), on the next pass at
  the earliest, so the transport that dropped is disposed before the next one is opened.
- **A request pushed from a failure callback connected on its own, bypassing any reconnection
  policy.** `push_request()` auto-connects when nothing is connecting, and a failure handler had
  already cleared `_is_connecting` when it ran the callbacks, so the retry pattern -- push it back
  on failure -- was itself the immediate reconnection. During a failure pass such a push queues
  behind the attempt the run decides on; with auto-reconnect off it connects at once, as before.
- **Every connection loss failed the re-queued work two or three times.** The `disconnected`
  handler ran a second failure pass over what the first pass's callbacks had just pushed back, the
  `dispose` handler (raised by the same `dispose()`, right after) ran a third with
  `"Client disposed"` and reset the state of a reconnection the disconnected pass had already
  started; the h2 connection-error and non-graceful GOAWAY paths failed once more through
  `disconnect()`'s own pass. One pass now, with the message that says why, from a single
  `close_connection()`; the transport's `disconnected` keeps the re-queued work and decides on the
  reconnection; `dispose` does nothing the disconnected handler has not done.
- **`disconnect()` while a connect was in flight left the connect callback unanswered (a coroutine
  awaiting `connect()` hung) and let the late completion bring the client back up.** The connector
  carries the epoch it was started with; a completion the client gave up on -- its own connect
  deadline fired first, or `disconnect()` -- is dropped and its socket closes. The callbacks get
  `"Connection closed"` at the disconnect.
- **A transport whose TCP+TLS leg came up but whose handshake failed (no h2 over ALPN, no
  protocol) was left open, its watcher registered.** The next attempt's `start()` then found an
  active watcher on a dead fd. It is closed at the failure, and the `disconnected` it raises finds
  the state settled and the pending work preserved.
- **A reconnection sent the previous connection's unflushed bytes ahead of the h2 preface.** The
  client is the io object of every connection it makes and never reset its buffers: a request
  pushed and disconnected in the same tick stayed in `out()`, went out first on the next
  connection, and the server closed that connection with a protocol error (measured: the server
  session's reason -1). `start_connection()` resets `in()`/`out()` now, as the pgsql client's
  `prepare_reconnect()` does.
- **Each attempt of a run leaked its protocol instances.** `start_connection()` switches to a fresh
  handshake protocol and a success to a fresh h2 one; the base keeps every instance until told
  otherwise, so an unlimited run against a dead server grew by two objects an attempt. The
  scheduled attempt clears them before it connects -- from the timer, never from inside a
  protocol's handler.
- The `[Unreleased]` compare link named `v3.0.0`; the module has shipped `v3.1.0` since.

## [3.1.0] - 2026-08-30

Lockstep release with the qb 3.1.0 train; no change in this repository (the version says
compatible, this section says unchanged).

## [3.0.1] - 2026-08-29

Lockstep patch with the qb 3.0.1 train (cut for qb-examples, Huly QB-4). In this repository only
tooling: a nightly CI run against qb's `develop` of the day, and `scripts/gen-llms-txt.py` strips
HTML comments by scanning rather than by regex.

## [3.0.0] - 2026-08-20

Tracks changes not yet part of a tagged release. Since 2026-08-11 that is **both** branches:
`main` was fast-forwarded to `develop` for the release, so the module version is **3.0.0** on either,
in lockstep with the qb framework; see the qb CHANGELOG for what makes that release major.

### Fixed

- **The >100MB body-rejection path was exercised by no lane and no CI job.**
  `{Request,Response}SerializeLimitsTest.BodyExceedingLimitIsRejected` are the only cases that
  *enforce* `protocol_limits::MAX_BODY_SIZE` rather than compare it to a literal, and both sat
  behind `QBM_HTTP_RUN_HUGE_BODY`, which nothing set — so both silently reported `SKIPPED` inside a
  binary ctest called `Passed`. A security limit nothing exercises is a limit nobody knows is
  broken. `tests/CMakeLists.txt` now registers
  `qbm-http-test-unit-http1-serialize-limits-huge-body`, a ctest entry that sets the variable and
  filters to those two cases, so a plain `ctest` runs them; `ctest -LE huge-body` opts back out on a
  memory-constrained runner without dropping the other cases in the same binary. It carries
  PASS/FAIL regexes requiring `2 tests` to have run, because an env var that failed to propagate or
  a filter that matched nothing would otherwise exit 0 and read as coverage — which is how this path
  came to have none.
- **Two installed HTTP/2 headers failed with a raw template diagnostic in an SSL-off install.**
  `qbm/http/2/client.h` names `qb::io::transport::stcp` in its base-clause with no `QB_HAS_SSL`
  guard anywhere in the file, so `#include`ing it (or `2/http2.h`, which pulls it in) directly
  against an SSL-off prefix produced
  `error: no member named 'stcp' in namespace 'qb::io::transport'` — naming neither SSL nor
  HTTP/2. It never fired through the umbrella, because `qbm/http/http.h` already wraps both in
  `#ifdef QB_HAS_SSL`; the installed-header sweep is what reaches them. Eleven sibling headers
  already self-diagnose with an `#error` (`ws/ws.h`, `auth.h`, the HTTP/3 set) — these two were the
  exceptions, and now match.
- **`CMakeLists.txt` had no `cmake_minimum_required()`, and a standalone configure died on an
  unhelpful error.** CMake reported `No cmake_minimum_required command is present` alongside
  `Unknown CMake command "qb_status_message"` — which reads like a missing include rather than
  "wrong entry point". This module is built from the qb-dev superproject, which loads qb's CMake
  helpers first; an *installed* qb ships none of them (`lib/cmake/qb/` carries only `qbConfig`,
  `qbConfigVersion`, `qbTargets` and the `Find` modules), so pointing `CMAKE_PREFIX_PATH` at one
  does not help — the exact mistake the old error invited. There is now a
  `cmake_minimum_required(VERSION 3.24)` and a guard that names the constraint and points at the
  superproject root and the `package` preset.

- **`qbm/http/chunk.h` was not self-contained.** It specialises
  `qb::allocator::pipe<char>::put<qb::http::Chunk>` while including only `<cstddef>`, so a TU whose
  first http include was this header failed on `no template named 'pipe'`. It now includes
  `<qb/system/allocator/pipe.h>`. Found by qb's new installed-header gate
  (`qb/scripts/check-installed-headers.sh`), which compiles every installed header **alone** against
  an installed prefix; the superproject's `package-consume.yml` runs it over the whole `qbm` tree.

### Removed

- **BREAKING — `qbm/http/routing/router.tpp` no longer exists.** Its 39 template definitions moved
  verbatim to the tail of `routing/router.h`, at exactly the position the `#include "./router.tpp"`
  on that file's last line used to splice them into; the preprocessed token stream of `router.h` is
  byte-identical, which is how the move was verified. Nothing is lost and no definition changed.

  This only breaks a consumer who included the fragment **directly** — `#include
  <qbm/http/routing/router.tpp>`. That was never a supported spelling (the file opened
  `namespace qb::http` and defined members of a class it did not declare, so it could not compile
  alone; qb's installed-header gate carried it as a named "by-design fragment" exclusion). Replace
  it with `#include <qbm/http/routing/router.h>`, or with the `<qbm/http/http.h>` umbrella.

  With this the tree contains zero `.tpp` — qb retired its own four in the same release. The
  reason is the one recorded in the qb CHANGELOG: a file included by both the library TU and every
  consumer TU is one non-template line away from a duplicate symbol, and a separate file cannot
  supply what such definitions actually need, which is a *position*.

### Changed
- **`listen()` arms the accept watcher, so a separate `start()` is no longer required** (recorded
  2026-09-20, from `src/qbm/http/1.1/http.h` and `src/qbm/http/2/http2.h`): an extra `start()` stays
  harmless, and `listen_no_start()` is the opt-out for a server that must finish wiring before it
  accepts.

- **Logging call sites use qb's prefixed `QB_LOG_*` macros** (1 sites). qb 3.0.0 renamed
  `LOG_DEBUG` / `LOG_VERB` / `LOG_INFO` / `LOG_WARN` / `LOG_CRIT` to `QB_LOG_*` because the
  unprefixed spellings — three of which are also POSIX `<syslog.h>` names — reached every consumer
  of this module's umbrella header and silently replaced a consumer's own. qb still defines the
  unprefixed names as `#ifndef`-guarded aliases, and that guard is exactly why these call sites had
  to move: a consumer who defines `LOG_INFO` first now keeps their definition, and this module's
  headers would otherwise have started logging through *it*.

- **BREAKING — the public include prefix is now `<qbm/http/...>`** (was `<http/...>`). Every consumer
  edits its `#include` lines: `#include <http/http.h>` becomes `#include <qbm/http/http.h>`. The CMake
  target is unchanged (`qbm::http`), and so is the installed location `<prefix>/include/qbm/http/`.
  The old spelling existed only because `qb_register_module` made this module's include root its
  PARENT directory — the superproject's `qbm/`, which does not exist in this repository at all — and
  mirrored it with `<prefix>/include/qbm` on the consumer's include path. That put the maximally
  generic top-level name `http` in every consumer's include namespace. Now the module's own `src/`
  IS the include root and is copied verbatim to `<prefix>/include`, so `<qbm/http/...>` is the same
  string in this tree and in an installed prefix, and the two cannot drift.
- **The source tree moved to `src/qbm/http/`** — one pure `git mv`, 100 % rename detection, zero
  content change, so `git blame` and every line-numbered citation survive intact. `1.1/`, `2/`, `3/`, `auth/`, `middleware/`, `routing/`, `validation/`, `ws/` and the message types
  at the root moved with it; `not-qb/llhttp/` deliberately did NOT — the fork's `.c` sources and its
  generator-input `api.h` must not become reachable from an include root, and only its single public
  header now sits at `src/qbm/http/vendor/llhttp.h`. `<prefix>/include/qbm/http/.github/workflows/`,
  which the install really was creating as empty directories, is now structurally impossible.
  `tests/`, `readme/`, `scripts/` and `cmake/` live BESIDE `src/`, never inside it, which is what
  makes a stray `#include <tests/fixture.h>` impossible rather than merely unlikely.
  The test suite now includes the shipped spelling instead of resolving `"../http.h"` by string
  concatenation onto a `-I <mod>/tests` flag.
- **`project(qbm-http VERSION ...)` is now `3.0.0`**, tracking `QB_FRAMEWORK_VERSION`. It had been
  left at `2.6.0` while the framework moved on. The module is not standalone-configurable (it calls
  `qb_register_module` / `qb_add_test`, which an installed qb does not ship), so its version can only
  ever mean "the qb this was built against" — and the structural breaks queued for 3.0.0 land hardest
  in the modules, where a package still claiming `2.6.0` would be actively misleading.
- **`scripts/doc-lint.sh` now validates the *value* of the `Verified-against:` markers**, not just
  their presence. It previously checked only that the marker existed, which is how every page in this
  module sat at `qb 2.6.0` across two version bumps unnoticed. The expected version is read from
  `project(qbm-http VERSION ...)` — the one authoritative version available when this repo is checked
  out alone, as it is in its own CI — and cross-checked against `QB_FRAMEWORK_VERSION` whenever a qb
  tree is reachable. A version it cannot determine is a hard stop, never a skip.
- **The default outbound `User-Agent` is derived from the framework version.** It was the hard-coded
  literal `"qb/2.6.0"` in two separate places (`src/qbm/http/1.1/client.cpp`, `src/qbm/http/1.1/http.h`), so every request from
  a post-2.6.0 build advertised a version that was simply wrong. It is now
  `qb::http::default_user_agent` (`headers.h`), composed at compile time from `QB_VERSION`, so it
  cannot drift again; `headers.h` hard-`#error`s if `QB_VERSION` is absent. Callers that set their own
  `User-Agent` are still never overridden.

## [2.6.0] - 2026-08-02

This cycle reworks the accessor surface, the routing/middleware registration API, and the coroutine
handler ergonomics, and hardens the request-stringify, http2 back-pressure, and JWT/auth paths.

### Added

- Concept-driven routing verbs. Each verb (`get/post/put/del/patch/options/head`) on the router,
  route group, and controller now resolves through a single template constrained by
  `RouteHandlerLike` (in `src/qbm/http/routing/coro_task.h`) plus a member-function overload:
  ```cpp
  router().get("/users", [](auto ctx) { ctx->json(...); });          // sync lambda / fn-ptr / std::function
  router().get("/feed",  [](auto ctx) -> qb::io::async::task<void> { // coroutine, auto-detected
      auto reply = co_await qb::http::GET(req);
      ctx->json(reply.response.body().as<qb::json>());
  });
  router().get("/me", this, &MyController::handle_me);               // member-function overload
  ```
  Coroutine handlers are detected via `if constexpr (CoroRouteHandler<...>)`; no explicit wrapper call
  is needed. `del` maps to `qb::http::method::DEL` (the `DELETE` keyword is avoided).
- `*_or` by-value accessor variants for every "miss returns static-empty ref" accessor, so a custom
  fallback no longer collapses into a dangling temporary:
  `Headers::header_or(name, fallback)`, `Request::query_or(name, fallback)` /
  `Request::cookie_value_or(name, fallback)`, `qb::io::uri::query_or(name, fallback)`, and the
  `Context` typed `path_param_or` / `query_param_or` / `get_or`.
- `Context` response sinks `json()` / `text()` / `html()` as by-value move-sinks that set the right
  content type and finalize the task (`complete(AsyncTaskResult::COMPLETE)`); plus `redirect()`,
  `no_content()`, chainable `status()`, and the `bad_request/unauthorized/forbidden/not_found/internal_server_error`
  shorthands.
- Unified middleware entry point `qb::http::middleware::make<Tag, SessionType>(args...)` dispatching to
  the per-family factories via tags in `qb::http::middleware::tags::*`; unknown tag is a compile error.

### Changed

- Accessor base/`_or` split. The reference-returning accessors (`header`, `query`, `cookie_value`,
  `uri::query`, `Context::path_param`) now always bind to a process-wide static empty string on a miss
  (`qb::http::detail::empty_string_value`) — never a temporary, never a fallback argument. The former
  fallback-argument overloads are gone; use the new `*_or` variants for a custom default.
- `Context::get_ptr<T>` renamed to `Context::get_if<T>` (both mutable and `const` overloads, plus the
  typed-`Slot<T>` overload), mirroring `std::get_if` semantics.
- Middleware factory functions renamed from `create_*_middleware` to `*_middleware`
  (e.g. `create_cors_middleware` → `cors_middleware`, `create_jwt_auth_middleware` → `jwt_auth_middleware`).
  The auth/JWT families remain gated on `QB_HAS_SSL`.
- `Headers` de-templated. It is now a plain class (no `StringType` parameter); values are owning
  `std::string` and the historical zero-copy `std::string_view` mode was retired (the input pipe
  relocates buffer bytes between reads, so views cannot survive the shared `Context`/middleware/coroutine
  lifecycle). `refresh_content_type()` re-syncs the cached `ContentType` after raw `headers()` mutation.
- Coroutine HTTP/1.1 client and http2 client request timeouts are `qb::duration` (the legacy
  `double`-seconds signatures and the blocking `Response GET(Request, double)` helpers were removed).
- `controller<C>(...)` is now `[[nodiscard]]` and `requires DerivedFrom<C, Controller<S>>`.
- Removed the per-verb explicit `RouteHandlerFn` / `std::function` sync overloads, the `MEMBER_HANDLER`
  macro, and the explicit `coro_handler<S>(...)` / `coro_middleware<S>(...)` wrappers — all folded into
  the concept-driven verb template and the `(path, obj, member)` overload.
- `StaticFilesOptions::root_directory` is now `std::filesystem::path` and is resolved through
  `qb::io::sys::resolve_resource` when the middleware is constructed: a relative root is anchored
  against the cwd first then the executable's own directory, so a static-file server serves its
  bundled assets from **any** working directory (absolute roots unchanged).
- `http::listen` takes `std::filesystem::path cert_file` / `key_file` (HTTP/1.1 with `{}` defaults,
  HTTP/2 and HTTP/3) instead of `std::string`, matching the framework's filesystem-path policy.

### Fixed

- `Method` string conversions are abort-safe for the default/unmapped state. A default-constructed
  `Method` is `Value::UNINITIALIZED`; its `operator std::string` / `operator std::string_view`
  (and `std::to_string`) route through `name_view()`, which returns `"UNINITIALIZED"` instead of
  calling vendored llhttp `http_method_name()` (which would `abort()` on the unmapped value).
  `Status` string ops return `"Unknown Status"` on a null code.

### Security

- http2 back-pressure DoS guard. The client bounds outstanding (pending + active) requests via
  `set_max_pending_requests()` (default 1024); past the cap, `push_request()` / `push_requests()`
  reject with `503 Service Unavailable`, matching http1/http3.
- JWT NumericDate hardening. `verify_token` parses `exp`/`nbf`/`iat` through `parse_int64_claim`, which
  accepts integer, unsigned (rejecting values above the int64 max), and float NumericDate (truncated
  toward zero, rejecting non-finite or out-of-`[-2^63, 2^63)` values). Numeric-claim reconstruction
  accepts a `strtod` result only when the string is JSON-number-shaped, `errno == 0`, and finite —
  deliberately rejecting `inf` / `nan` / hex-floats so they stay strings rather than silently becoming
  float claims. The `iat` future-check applies clock-skew leeway.
- `jwt_auth_middleware` selects the key slot off the resolved `auth::Options::Algorithm` enum (via
  case-insensitive `algorithm_from_string`, falling back to `HMAC_SHA256`): HMAC algorithms use
  `secret_key`, asymmetric algorithms use `public_key`, instead of matching a raw string prefix.

## [2.0.0]

Aligns qbm-http with the qb 2.0 framework and hardens the HTTP/2, HTTP/3, WebSocket, and parsing paths.

### Changed

- Time handling migrated to the canonical chrono model: cookie `max_age`, CORS max-age, and rate-limit
  windows are `qb::duration`; the HTTP date API uses `qb::wall_time`; JWT leeway and expiry remain
  `std::chrono::seconds` (RFC NumericDate). The retired `qb::Timestamp` / `qb::Duration` types are gone.
- HTTP/3 build integration: `QBM_HTTP_HAS_HTTP3` is defined PUBLIC so consumers can gate on it.
- Percent-decoding deduplicated into `qb::http::utility`.
- Builds clean under `-Wall -Wextra`.

### Fixed

- HTTP/2: stream use-after-free in handler-throw containment; iterator invalidation during push-promise
  creation; trailer deduplication via a populated initial-frame header set; removed a dead
  `associated_push_promises` field.
- HTTP/1.1: throwing routing/response handlers are contained in the server session.
- Rate-limit client-id extractor made type-safe.

### Security

- HPACK: reject Huffman padding longer than 7 bits (RFC 7541 §5.2).
- Multipart: enforce part-count and total-size limits.
- WebSocket: bound message reassembly by default (denial-of-service hardening).
- HTTP/3: contain exceptions in nghttp3 callbacks and fail closed on RNG error; bound the client
  pending-request queue.
- Reject control characters in quoted header-attribute values.

[Unreleased]: https://github.com/isndev/qbm-http/compare/v3.3.0...HEAD
[3.3.0]: https://github.com/isndev/qbm-http/compare/v3.2.1...v3.3.0
[3.2.1]: https://github.com/isndev/qbm-http/compare/v3.2.0...v3.2.1
[3.2.0]: https://github.com/isndev/qbm-http/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/isndev/qbm-http/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/isndev/qbm-http/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/isndev/qbm-http/compare/v2.6.0...v3.0.0
[2.6.0]: https://github.com/isndev/qbm-http/releases/tag/v2.6.0
