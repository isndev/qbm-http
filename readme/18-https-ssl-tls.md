# Enabling HTTPS (SSL/TLS)

> **Audience:** Adopter · **Status:** stable · **Verified-against:** qbm-http @ qb 3.3.0 (C++20 default, C++23 supported)

Serve and consume HTTPS by layering OpenSSL on top of the qb-io secure transports — server certificate setup, client trust and verification, and ALPN negotiation.

**Prerequisites:** [Core concepts](./01-core-concepts.md), [Asynchronous HTTP client](./14-async-http-client.md) — **See also:** [HTTP/2 protocol specifics](./17-http2-protocol.md), [HTTP/3 protocol](./19-http3-protocol.md), [WebSocket](./20-websocket.md), [Authentication system](./11-authentication.md)

TLS is not bolted onto qbm-http; it is the qb-io secure transport layer (`qb::io::transport::stcp` for streams, `qb::io::transport::saccept` for acceptors) exposed through the same server and client types you already use. A plaintext HTTP/1.1 server and an HTTPS server differ by one transport parameter and one extra argument to `listen`; an `http://` client and an `https://` client differ only by the URI scheme. Everything below — certificates, ALPN, peer verification — is configured through that thin seam.

## The SSL feature gate

HTTPS, secure WebSocket (`wss://`), the HTTP/2 client/server transports, HTTP/3, and JWT/auth require an **OpenSSL-enabled framework**. The HTTP/2 wire codec is still compiled without SSL for protocol tests; it provides no plaintext h2c endpoint. The build derives `QB_HAS_SSL` from OpenSSL detection upstream and propagates it `PUBLIC` to your target, so the `#ifdef QB_HAS_SSL` gates inside `<qbm/http/http.h>` resolve the same way in your code as in the module.

<!-- src: qbm/http/CMakeLists.txt:79-88,100-111,131-144; qbm/http/src/qbm/http/http.h:46-49 -->
```cpp
#include <qbm/http/http.h>

#ifndef QB_HAS_SSL
#  error "This translation unit needs an OpenSSL-enabled qb build for HTTPS."
#endif
```

Practical consequences:

- `qb::http::ssl::Server`, `qb::http::ssl::make_server`, the `qb::http::async::HTTPS` session type, `qb::http2::*`, and `qb::http::ws::*` exist **only** in an SSL build. Without `QB_HAS_SSL`, `<qbm/http/http.h>` does not even include `src/qbm/http/2/http2.h` or `src/qbm/http/ws/ws.h`.
- Plain HTTP/1.1 servers and clients still compile and run in an SSL-less build; you simply cannot open a secure listener or make an `https://` request.
- This module is a **compiled library** (`qb_register_module` with a `SOURCES` list, not a header-only target). Five translation units are SSL-only and appended to the build only when the gate is on: `src/qbm/http/auth/manager.cpp`, `src/qbm/http/ws/ws.cpp`, `src/qbm/http/2/http2.cpp`, `src/qbm/http/2/client.cpp`, `src/qbm/http/detail/server_tls.cpp`. The `2/protocol/*.cpp` files are **not** among them — the HTTP/2 wire codec (frame layer, HPACK, stream state machine) is transport-independent and compiles unconditionally, so its unit tests keep running in an SSL-less build even though no transport can reach it there. There is nothing to `#define` yourself; the gate follows the framework build.

Gate your own SSL-dependent code on `QB_HAS_SSL`, never on `QBM_HTTP_HAS_SSL` — the latter is a `PRIVATE` module-internal marker and is not visible to consumers. See [the module front door](../README.md) for the full feature matrix.

## Certificates

A TLS server needs a certificate chain and the matching private key, both PEM-encoded. `qb::io::ssl::Context::server(cert, key)` loads them from files by path (a `std::filesystem::path` — the same type `listen(uri, cert, key)` forwards), delegating to `Context::identity`, which also checks that the key matches the certificate. Each path is resolved through `qb::io::sys::resolve_resource()` before OpenSSL opens it: an absolute path is used unchanged, while a relative path is looked up against the current working directory first, then against the running executable's own directory. A server shipped next to its `cert.pem` / `key.pem` therefore loads them regardless of the cwd it was launched from — the same resolution applies to `Context::trust`, to the legacy raw `create_server_context`, and to the CA, client-certificate, and DH-parameter helpers below.

<!-- src: qb/src/qb/io/tcp/ssl/context.cpp:392-408,490-505,463-479; qb/src/qb/io/tcp/ssl/socket.cpp:210-223; qb/src/qb/io/system/file.h:379-389 -->

- **Production** — obtain a certificate from a trusted CA (Let's Encrypt, your internal PKI, a commercial CA). Deploy the leaf certificate (concatenated with any intermediates) and the private key as PEM files.
- **Development** — a self-signed certificate is fine for local testing. Browsers and verifying clients reject it unless you add it to a trust store or disable verification (see [Peer verification](#peer-verification-and-trust)).

```bash
# Self-signed cert + key valid for localhost, no passphrase (dev only).
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout key.pem -out cert.pem -sha256 -days 365 \
  -subj "/CN=localhost"
```

The same `cert.pem` / `key.pem` pair drives every server flavor below — HTTP/1.1 over TLS, HTTP/2, and (when QUIC is present) HTTP/3.

## The qb-io secure transports

qbm-http never touches OpenSSL directly for the common path. Two qb-io transports do the work, and the HTTP server/client types are templated over them:

| Transport | Role | Used by |
| --- | --- | --- |
| `qb::io::transport::saccept` | Secure acceptor — accepts a TCP connection and drives the TLS handshake, yielding a `qb::io::tcp::ssl::socket` per client. | `qb::http::ssl::Server`, `qb::http2::Server` |
| `qb::io::transport::stcp` | Secure stream — an SSL/TLS socket as a read/write stream, including SSL-buffer draining on read. | `qb::http::async::HTTPS`, the persistent `http1::Client` (https), `qb::http2::Client` |

<!-- src: qb/src/qb/io/transport/saccept.h:45-54; qb/src/qb/io/transport/stcp.h:44-47 -->

Both expose `static constexpr bool is_secure()` returning `true`, which is how the server `listen` method (below) decides whether to build a TLS context at all. The context type lives in `qb::io::ssl` and is `Context` — RAII, value-semantic, reference-counted, secure-by-default:

<!-- src: qb/src/qb/io/tcp/ssl/context.h:157,173,183,194,202 -->
```cpp
namespace qb::io::ssl {
class Context {
public:
    // Server: load this server's certificate chain and private key. TLS 1.2+, VerifyMode::none.
    static Context server(std::filesystem::path cert, std::filesystem::path key);

    // Client: secure by default — TLS 1.2+, system trust store, VerifyMode::peer.
    static Context client();

    // Escape hatches over a raw SSL_CTX: adopt() TAKES your reference, share() adds one.
    static Context adopt(SSL_CTX *raw) noexcept;
    static Context share(SSL_CTX *raw) noexcept;
};
}
```

There is **no user-visible `SSL_CTX_free`**: copies share one `SSL_CTX`, which is freed once the last copy and the last `SSL` minted from it are gone. `Context::client()` already sets TLS 1.2+, the system trust store, and peer verification, so a secure default costs no configuration.

The older raw-pointer factories `qb::io::ssl::create_server_context(method, cert, key)` and `create_client_context(method)` still exist and still take an explicit `TLS_server_method()` / `TLS_client_method()`, but they are the **escape hatch**, not the common path — `listen` uses `Context`, and `listener::init` documents the `Context` overload as preferred.

<!-- src: qb/src/qb/io/tcp/ssl/socket.h:104,116; qb/src/qb/io/tcp/ssl/listener.h:104-106 -->

The caller owns the returned raw `SSL_CTX`. Handing one to `listener::init(SSL_CTX*)` **transfers** that single reference into the listener's `qb::io::ssl::Context` (through `Context::adopt`, which takes no extra reference), so you must not `SSL_CTX_free` it afterwards. It is not a `unique_ptr`: the listener member is a value-semantic, reference-counted `Context` shared with every accepted connection, and the `SSL_CTX` is freed exactly once, when the last copy of the context and the last `SSL` minted from it are gone.

<!-- src: qb/src/qb/io/tcp/ssl/listener.h:49,98-110,121; qb/src/qb/io/tcp/ssl/listener.cpp:38-43; qb/src/qb/io/tcp/ssl/context.h:185-194 -->

## Serving HTTPS over HTTP/1.1

The secure HTTP/1.1 server is `qb::http::ssl::Server<Session>`, defaulting to `qb::http::ssl::DefaultSecureSession`. Use the `qb::http::ssl::make_server()` factory and the server's `listen(uri, cert, key)` overload — that one call builds a `qb::io::ssl::Context` from the cert and key with ALPN `{"http/1.1"}` folded in, installs it on the `saccept` transport, and starts listening.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1381-1387 -->
```cpp
#include <qbm/http/http.h>
#include <qb/io/async.h>
#include <filesystem>
#include <iostream>

int main(int argc, char *argv[]) {
    if (argc < 3) {
        std::cerr << "usage: " << argv[0] << " <cert.pem> <key.pem>\n";
        return 1;
    }
    const std::filesystem::path cert = argv[1];
    const std::filesystem::path key  = argv[2];

    qb::io::async::init();

    auto server = qb::http::ssl::make_server();   // unique_ptr<ssl::Server<DefaultSecureSession>>

    server->router().get("/secure-ping", [](auto ctx) {
        ctx->response().body() = "pong over TLS";
        ctx->complete();
    });
    server->router().compile();

    // One call: builds SSL_CTX from cert+key, installs ALPN {"http/1.1"}, listens.
    if (!server->listen(qb::io::uri("https://0.0.0.0:8443"), cert, key)) {
        std::cerr << "failed to start TLS listener on :8443\n";
        return 1;
    }
    std::cout << "HTTPS/1.1 listening on https://0.0.0.0:8443\n";

    server->start();
    qb::io::async::run();
    return 0;
}
```

`listen` returns `false` if the certificate or key fails to load, so check the result. Under the hood it does exactly this for a secure transport:

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1404-1408 -->
```cpp
using tpt = std::decay_t<decltype(this->transport())>;
if constexpr (tpt::is_secure()) {
    if (!reload_certificates(std::move(cert_file), std::move(key_file)))
        return false;
}
```

`reload_certificates` builds a fresh `Context::server` and passes it to `set_tls_context`.
The shared server helper checks usability and the TLS role, pins server ALPN to `http/1.1`,
then publishes the new context through `reload_context`. A failed certificate load leaves
the serving context in place. The `if constexpr (tpt::is_secure())` keeps this operation
out of plaintext listeners, which only bind the socket.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1432-1435,1446-1450; qbm/http/src/qbm/http/detail/server_tls.cpp:11-36; qb/src/qb/io/tcp/ssl/context.h:183,271,273 -->

The SSL-off build takes the `#else` arm, which discards `cert_file`/`key_file` and only listens.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1400,1409-1413 -->

### Tuning the context before listening

The convenience `listen(uri, cert, key)` covers the common case. For cipher policy, a minimum TLS version or mTLS, build a fresh `qb::io::ssl::Context` and pass it to `listen(uri, context)`. The server pins the ALPN list its protocol supports; all other configuration and callbacks remain. The fluent context setters return `Context&` and become no-ops after a configuration error, so one `ok()` check covers the chain:

<!-- src: qb/src/qb/io/tcp/ssl/context.h:63,73,157,183,212-214,224,229-230,232,271,273; qb/src/qb/io/tcp/ssl/listener.h:121 -->
```cpp
#include <qbm/http/http.h>
#include <qb/io/tcp/ssl/context.h>

auto server = qb::http::ssl::make_server();
// ... routes, compile() ...

auto ctx = qb::io::ssl::Context::server(cert, key)
               .min_version(qb::io::ssl::TlsVersion::v1_2)
               .max_version(qb::io::ssl::TlsVersion::v1_3)
               .ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
               // Mutual TLS: require a client certificate and verify it against this CA.
               .trust("client-ca.pem")
               .verify(qb::io::ssl::VerifyMode::peer_require)
               .alpn({"http/1.1"});
if (!ctx.ok()) { /* ctx.error() says why */ }

if (!server->listen(qb::io::uri("tcp://0.0.0.0:8443"), std::move(ctx))) { /* handle error */ }
```

Use `listen_no_start(uri, context)` to bind while deferring accepts until `start()`. Both overloads require an explicitly typed `Context`; the historical path overload `listen(uri,{})` remains unambiguous. These APIs are absent on plaintext servers and SSL-off builds.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1432,1456,1467; qbm/http/src/qbm/http/2/http2.h:1746,1765,1776 -->

### Rotating certificates and policy

Call `server->reload_certificates(new_cert, new_key)` on the server's owner thread. It synchronously loads a **new** context, pins ALPN, and installs it for future accepts without closing or rebinding the listener. A missing file, invalid context or mismatched key returns `false` and leaves the serving context unchanged. Established connections continue normally. A socket accepted before rotation still uses the old certificate and policy, even if its TLS handshake begins afterwards.

This convenience method replaces the **entire configuration with `Context::server` defaults**: it does not preserve custom mTLS policy, cipher lists, callbacks, SNI selection, session caches or ticket configuration. To retain a custom policy, construct a complete fresh context and call `set_tls_context(std::move(context))`. The new context has independent session state; resumption across rotation is not guaranteed. File loading can be prepared off the event loop, but installation must happen on its owner thread.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1432,1446; qbm/http/src/qbm/http/2/http2.h:1746,1757 -->

**Copies of `Context` share `SSL_CTX`; copying does not clone configuration.** The HTTP setter changes the supplied context's ALPN before installation. Supply an unpublished context, never a copy of one serving another listener or accepted sockets. After publication, treat it as immutable. Rotation swaps the listener's reference to a new context rather than modifying the old object. There is no cross-thread synchronization added by these methods.

Fresh raw contexts wrapped through `Context::adopt` or `Context::share` are supported when their method is TLS server or generic. Client-only methods and DTLS are rejected before publication. The setter checks context usability and role, then configures server ALPN explicitly; it does not validate every possible handshake condition. In particular, a static certificate is not required by this check because SNI or custom authentication may supply identity. The application must configure that policy correctly.

<!-- src: qbm/http/src/qbm/http/detail/server_tls.cpp:11 -->

For SNI, configure every child context with `{"http/1.1"}` for HTTPS or `{"h2", "http/1.1"}` for HTTP/2 before publishing it. The setter retains `on_sni` but cannot rewrite the contexts its callback chooses. For an SNI rotation, build a new root and a new table of child contexts, captured by value in its callback; returning an empty context keeps the root for an unknown host. Already accepted connections retain the old root and its table. HTTP/3 and dual-stack rotation are outside this operation's scope.

<!-- src: qb/src/qb/io/tcp/ssl/context.h:204-205,229-230,254; qbm/http/src/qbm/http/2/http2.h:1746 -->

`Context` also covers curves, DH parameters, server session caching and timeout, and typed callbacks for keylog, custom verification, and SNI routing (`on_sni` returns the `Context` to switch to). `native()` borrows the raw `SSL_CTX` for anything it does not wrap.

<!-- src: qb/src/qb/io/tcp/ssl/context.h:233-236,250,252,254,280 -->

**The raw `SSL_CTX` path still exists as an escape hatch.** `qb::io::ssl::create_server_context` plus the free helpers (`set_cipher_list`, `set_ciphersuites_tls13`, `set_tls_protocol_versions`, `configure_mtls_server_context`) all take an `SSL_CTX*`, and `listener::init(SSL_CTX*)` adopts it — but its own documentation says to prefer the `Context` overload, and ALPN on that path needs the separate `set_supported_alpn_protocols` member because `adopt()` treats a bare context as client-role. Reach for it only for an OpenSSL feature `Context` does not expose. The listener mirrors the free helpers as members once a context is installed — `set_cipher_list`, `set_ciphersuites_tls13`, `configure_mtls`, `set_supported_alpn_protocols` — and adds OCSP stapling, SNI host selection, and session caching; see `qb/src/qb/io/tcp/ssl/socket.h` and `qb/src/qb/io/tcp/ssl/listener.h`.

<!-- src: qb/src/qb/io/tcp/ssl/socket.h:116,144,153,163,179; qb/src/qb/io/tcp/ssl/listener.h:104-106,110,209,216,235,319; qb/src/qb/io/tcp/ssl/context.h:189-191 -->

The same secure HTTP/1.1 transport carries secure WebSocket (`wss://`): the connection upgrades over TLS exactly as plaintext WebSocket upgrades over TCP. See [WebSocket](./20-websocket.md).

## Serving HTTPS over HTTP/2

HTTP/2 in qbm-http is **TLS-only with ALPN** — there is no plaintext `h2c`. `qb::http2::Server::listen` mirrors the HTTP/1.1 overload but advertises `{"h2", "http/1.1"}`, so a client that negotiates `h2` gets HTTP/2 and one that does not falls back to HTTP/1.1 on the same port.

<!-- src: qbm/http/src/qbm/http/2/http2.h:1706-1712 -->
```cpp
#include <qbm/http/http.h>   // pulls in <qbm/http/2/http2.h> under QB_HAS_SSL
#include <qb/io/async.h>

qb::io::async::init();
auto server = qb::http2::make_server();

server->router().get("/hello", [](auto ctx) {
    ctx->response().body() = "served over HTTP/2";
    ctx->complete();
});
server->router().compile();

// listen(uri, cert, key): builds SSL_CTX, sets ALPN {"h2","http/1.1"}, listens.
if (!server->listen(qb::io::uri("https://0.0.0.0:9443"), cert, key)) { /* handle error */ }

server->start();
qb::io::async::run();
```

The protocol the session ends up speaking is decided after the handshake by inspecting the negotiated ALPN string — `"h2"` switches the session to the HTTP/2 protocol, anything else falls back to HTTP/1.1. For HPACK, streams, and flow control specifics see [HTTP/2 protocol specifics](./17-http2-protocol.md).

## Consuming HTTPS

### One-shot and coroutine clients

The callback and coroutine free functions (`qb::http::GET`, `POST`, `REQUEST`, …) pick the transport from the request URI scheme automatically, ignoring ASCII case. A mixed-case HTTPS URI routes through the secure `async::HTTPS` session (`stcp` transport); HTTP routes through plaintext. Qb-io supplies the default port when a mixed-case URI omits one. Unsupported schemes are rejected before connecting, and a build without SSL support rejects HTTPS with 503 instead of using TCP. No SSL setup is required on the client for the common case — the system's default CA store verifies the server certificate.

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1927-1956,1891-1893,1840-1841 -->
```cpp
#include <qbm/http/http.h>

qb::http::GET(
    qb::http::Request{qb::io::uri("https://api.example.com/data")},
    [](qb::http::async::Reply &&reply) {
        if (reply.response.status() == qb::http::status::OK) {
            // verified TLS response body in reply.response.body()
        }
    });
```

Every one-shot verb and the generic `REQUEST` take an optional `bool verify_peer = true`; an overload of each takes a `qb::http::tls_truncation` after it, every argument given (Huly QB-1284). Leaving it at the default performs full certificate-chain and hostname verification; passing `false` disables both and **must only be used for trusted or self-signed endpoints you control**:

<!-- src: qbm/http/src/qbm/http/1.1/http.h:1935 -->
```cpp
// Dev only: accept a self-signed server certificate.
qb::http::GET(std::move(req), on_reply,
              qb::duration::zero() /* no timeout */,
              /*verify_peer=*/false);
```

The coroutine overloads carry the same `verify_peer` parameter and `co_await` the same way. See [Asynchronous HTTP client](./14-async-http-client.md) for the full client surface, including `run_sync`.

On all three persistent clients, a request that waits for the TLS handshake spends part of its request timeout.
Each request keeps the limit in force at its push, including each member of a batch. For coroutines the push
occurs at the first await. A later `set_request_timeout()` affects only future requests. Zero or less gives
them no request limit. The connect timeout still applies.
<!-- src: qbm/http/src/qbm/http/1.1/client.h:340-346; qbm/http/src/qbm/http/2/client.h:652-658; qbm/http/src/qbm/http/3/client.h:607-613 -->

### Persistent HTTP/1.1 client

`qb::http1::Client` reuses one connection across requests. It defaults `verify_peer` to `true`; toggle it with `set_verify_peer(bool)` **before** connecting, since it is applied when the secure connection opens. The connect timeout is a `qb::duration` (default 30 seconds).

<!-- src: qbm/http/src/qbm/http/1.1/client.h:193, 197, 337, 364 -->
```cpp
#include <qbm/http/http.h>

auto client = qb::http1::make_client("https://service.internal:8443");
client->set_verify_peer(false);                       // self-signed internal endpoint
client->set_connect_timeout(std::chrono::seconds(10));
client->connect([client](bool ok, const std::string &err) {
    if (!ok) { /* err */ return; }
    // ... client->push_request(req, [client](auto res) { ... }): the callback holds the client until its answer ...
});
```

### HTTP/2 client

`qb::http2::Client` is HTTPS-only — `make_client` requires an `https://` base URI and the client offers **only** `{"h2"}` in ALPN, failing the connection if the server does not negotiate `h2`. It defaults `verify_peer` to `true`; call `set_verify_peer(false)` before `connect()` for trusted self-signed servers.

<!-- src: qbm/http/src/qbm/http/2/client.h:371, 641-644 -->
```cpp
#include <qbm/http/http.h>

auto client = qb::http2::make_client("https://h2.example.com");
client->set_verify_peer(true);                        // default; verify the chain
client->connect([client](bool connected, const std::string &/*err*/) {
    if (!connected) return;
    // ... client->push_request(req, [client](auto res) { ... }): the callback holds the client until its answer ...
});
```

## ALPN negotiation in one paragraph

ALPN is a TLS extension where the client advertises the application protocols it supports and the server picks one during the handshake. qbm-http wires it for you: an HTTP/1.1 secure server selects from `{"http/1.1"}`, an HTTP/2 server selects from `{"h2", "http/1.1"}` and switches the session based on what was selected, the HTTP/2 client advertises `{"h2"}` only, and HTTP/3 negotiates `"h3"` over QUIC (a separate transport — see [HTTP/3 protocol](./19-http3-protocol.md)). Both server `listen` forms and rotation pin the appropriate list through the shared server helper. Prepare any SNI-selected child with the same list before publication; for raw contexts without qb server-role state, use `qb::io::ssl::set_alpn_protos_server` explicitly.

<!-- src: qbm/http/src/qbm/http/detail/server_tls.cpp:27-36; qbm/http/src/qbm/http/1.1/http.h:1432-1435; qbm/http/src/qbm/http/2/http2.h:1746-1748 -->

## Peer verification and trust

Client-side certificate verification is **secure by default** across every client surface — the one-shot verbs, the persistent `http1::Client`, and the `http2::Client` all default `verify_peer` to `true`, performing certificate-chain and hostname checks against the system CA store.

- Disable verification (`verify_peer=false` / `set_verify_peer(false)`) **only** for endpoints you trust and control, typically self-signed development servers. It turns off both chain and hostname checks and exposes the connection to interception.
- For private PKI, prefer adding your CA to the trust store over disabling verification. At the qb-io level you can load CAs into a client `SSL_CTX` with `qb::io::ssl::load_ca_certificates(ctx, path)` or `load_ca_directory(ctx, dir)`, set SNI/ALPN on the socket (`set_sni_hostname`, `set_alpn_protocols`), and present a client certificate (`configure_client_certificate`) for mTLS.

<!-- src: qb/src/qb/io/tcp/ssl/socket.h:125,135,190,1279,1292 -->

## How a TLS connection ends

Since qb 3.4 a TLS connection that qb ends -- a response with `Connection: close`, a session its inactivity timeout or a drain closes, a client's `disconnect()`, an HTTP/2 connection, a `wss` session -- ends its TLS stream with a `close_notify` alert before the TCP FIN, once everything queued is written: a browser, curl or any OpenSSL program reads a clean end of stream (`SSL_ERROR_ZERO_RETURN`) where it read `SSL_ERROR_SSL` with `SSL_R_UNEXPECTED_EOF_WHILE_READING`, which it cannot tell from a truncated stream (Huly QB-1270). No `close_notify` is sent when output still queued is dropped -- that stream is cut -- nor when the peer ended the connection with a bare EOF or a reset; a peer that sent its own `close_notify` is answered with this side's. A response the server abandons is cut too, even with nothing queued: an HTTP/1.1 streamed response (`ctx->begin_stream()`) that is aborted, or whose connection ends before its `end()`, ends its TLS session without the alert, so the peer reads the unexpected EOF, as HTTP's own framing (no last-chunk, a short body) says -- see [streaming a body](./16-advanced-topics.md#streaming-a-body-as-it-is-produced-begin_stream). HTTP/2 resets such a stream alone, and WebSocket ends with its Close frame.

## Pitfalls

- **Do not assume HTTP/2 or HTTP/3 are always available.** They are SSL-gated (HTTP/3 additionally needs QUIC and libnghttp3). In an SSL-less build `qb::http2::*` and `qb::http::ws::*` are not even declared. Gate dependent code on `QB_HAS_SSL` (and `QBM_HTTP_HAS_HTTP3`), not on guesswork.
- **Do not gate on `QBM_HTTP_HAS_SSL`.** That marker is `PRIVATE` to the module build and invisible to consumers. The consumer-facing gate is the `PUBLIC` `QB_HAS_SSL`.
- **There is no plaintext `h2c`.** An HTTP/2 server is TLS-only; an HTTP/2 client that cannot negotiate `h2` over ALPN fails the connection rather than downgrading.
- **`listen` returning `false` usually means the cert/key failed to load.** A bad path, wrong permissions, or a key that does not match the certificate all surface as a `false` return and a context-creation log line — check the result and verify your PEM files.
- **`verify_peer=false` is a footgun, not a default.** It disables chain *and* hostname verification. Reserve it for trusted self-signed endpoints; never ship it pointed at the public internet.
- **`set_verify_peer` must be set before connecting.** On both `http1::Client` and `http2::Client` it is captured when the secure connection opens; changing it after `connect()` has no effect on the live connection.
- **The raw `SSL_CTX` you pass to `transport().init(...)` is adopted by the listener.** Do not `SSL_CTX_free` it yourself: `init(SSL_CTX*)` transfers your single reference into the listener's `qb::io::ssl::Context` (no up-ref), and that reference-counted context frees it. It is not a `unique_ptr` — the context is copied by reference count into every accepted connection. Prefer `init(qb::io::ssl::Context)`, where there is no raw handle to reason about. <!-- src: qb/src/qb/io/tcp/ssl/listener.cpp:38-43; qb/src/qb/io/tcp/ssl/listener.h:49,104-106,121 -->

## See also

- [Asynchronous HTTP client](./14-async-http-client.md) — the full client surface, `verify_peer`, and coroutine overloads.
- [HTTP/2 protocol specifics](./17-http2-protocol.md) — TLS+ALPN `h2`, HPACK, streams, flow control.
- [HTTP/3 protocol](./19-http3-protocol.md) — QUIC, the `h3` ALPN, and the dual-stack server.
- [WebSocket](./20-websocket.md) — `wss://` over the same secure HTTP/1.1 transport.
- [Authentication system](./11-authentication.md) — JWT issue/verify, another `QB_HAS_SSL`-gated surface.
- [Module front door](../README.md) — the build and feature matrix.
