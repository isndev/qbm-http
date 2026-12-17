/**
 * @file qbm/http/tests/system/http2/http2-protocol-identity.cpp
 * @brief A protocol installed later is not the one the session negotiated, even at the address of the one that was
 *        cleared -- the HTTP/2 protocol and the HTTP/1.1 fallback of an HTTP/2 server (Huly QB-1248).
 *
 * The session keeps its pointers to the protocols it installed -- each also says which protocol the connection
 * negotiated -- and reads the lifetime of the object with them: once the application cleared the session's protocols
 * and installed one of its own, the session does not act on it (a reset), nor speak HTTP for the server's drain, even
 * when that protocol sits where the session's was. That last condition is the case's whole point, and an allocator
 * gives it when it likes: as two cases of http2-client.cpp, these skipped 183 and 152 times in 200 processes on macOS
 * (xzone malloc), and 1 in 40 and 9 in 40 under MSVC's heap -- each skip a run that proved nothing.
 *
 * This binary replaces the global allocation functions so that the condition is made, not hoped for: every block
 * carries the size asked in a header of its own -- the unsized operator delete, which clang on Apple calls, knows it
 * too --, a case PARKS the block of the protocol it is about to clear -- its operator delete keeps that one block
 * instead of freeing it -- and the next allocation of exactly that size takes it back: the replacement, as large as
 * the session's own protocol (the protocol and a lifetime), is constructed in the cleared one's storage, that storage
 * never freed in between. The case asserts the size and the address; its verdicts are reached on every run. Nothing
 * is read or written after a free.
 *
 * Platforms: compiled wherever the module builds (Linux, macOS, Windows), registered `REQUIRES ssl live`. Built
 * with the module's other allocation-failure binaries under the same CMake gate: every Release build, and ASan and
 * TSan on Apple (shared sanitizer runtimes); NOT under clang's Thread-, Memory- or DataFlowSanitizer off Apple nor its
 * LeakSanitizer alone, whose static runtimes define every new/delete form strong -- there the registration names it,
 * and the cases do not run. All twenty forms are replaced: the ten non-aligned ones (plain, array, nothrow, sized),
 * each pair over the header, and the ten aligned ones over the C library's aligned allocation. Every module of the
 * program must take its blocks from these: true where the executable's definitions replace the runtime's for the whole
 * program (ELF, Mach-O) and where qb and the module link statically into it (the default); a block a DLL's own
 * operator new handed out and the executable freed would not carry the header.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <utility>

#include <gtest/gtest.h>
#if defined(_WIN32)
#include <malloc.h> // _aligned_malloc(), _aligned_free()
#endif

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

#include <qbm/http/2/client.h>
#include <qbm/http/2/http2.h>
#include <qbm/http/http.h>

#include <qb/io/tcp/ssl/socket.h>

using namespace std::chrono_literals;

namespace http2_protocol_identity_test {

/// The header every block of this binary carries before the memory it hands out: the size asked, the default new
/// alignment kept for what follows it. A block knows its size without asking the C library, whatever delete frees it.
struct alignas(__STDCPP_DEFAULT_NEW_ALIGNMENT__) Header {
    std::size_t size;
};

/// The block a case named, while it waits to be freed (`t_named`), and once its operator delete kept it (`t_parked`).
thread_local void const *t_named  = nullptr;
thread_local Header     *t_parked = nullptr;

void *
allocate(std::size_t const size) {
    if (t_parked != nullptr && t_parked->size == size)
        return std::exchange(t_parked, nullptr) + 1;
    auto *const block = static_cast<Header *>(std::malloc(sizeof(Header) + (size == 0 ? 1 : size)));
    if (block == nullptr)
        throw std::bad_alloc{};
    block->size = size;
    return block + 1;
}

void
release(void *const memory) noexcept {
    if (memory == nullptr)
        return;
    Header *const block = static_cast<Header *>(memory) - 1;
    if (memory == t_named && t_parked == nullptr) {
        t_named  = nullptr;
        t_parked = block; // kept, not freed: the next allocation of its size takes it back
        return;
    }
    std::free(block);
}

/// The block of `object` -- the whole object's address, as its operator new handed it out -- is kept when it is freed,
/// for the next allocation of its size on this thread.
void
park(void const *const object) noexcept {
    t_named = object;
}

/// The size of the block kept, 0 when none is.
[[nodiscard]] std::size_t
parked_size() noexcept {
    return t_parked != nullptr ? t_parked->size : 0;
}

/// A block kept and never taken back is freed here: the case's end.
void
unpark() noexcept {
    t_named = nullptr;
    std::free(std::exchange(t_parked, nullptr));
}

/// An over-aligned block: the C library's aligned allocation, with no header -- no block a case parks is over-aligned.
void *
allocate_aligned(std::size_t const size, std::align_val_t const alignment) {
    const auto align = static_cast<std::size_t>(alignment);
#if defined(_WIN32)
    void *const block = _aligned_malloc(size == 0 ? 1 : size, align);
#else
    void *block = nullptr;
    if (::posix_memalign(&block, align < sizeof(void *) ? sizeof(void *) : align, size == 0 ? 1 : size) != 0)
        block = nullptr;
#endif
    if (block == nullptr)
        throw std::bad_alloc{};
    return block;
}

/// An over-aligned block, given back to the allocation that made it.
void
release_aligned(void *const memory) noexcept {
#if defined(_WIN32)
    _aligned_free(memory);
#else
    std::free(memory);
#endif
}

class Server;
class Session : public qb::http2::use<Session>::session<Server> {
public:
    explicit Session(Server &server);
};

/// The HTTP/2 server of the first case: its router is the case's.
class Server : public qb::http2::use<Server>::server<Session> {};
Session::Session(Server &server)
    : session(server) {}

using Context = qb::http::Context<Session>;

/// A middleware that holds the request it is given: answered by no one, in flight.
class Holding : public qb::http::IMiddleware<Session> {
    std::shared_ptr<Context> &_held;

public:
    explicit Holding(std::shared_ptr<Context> &held)
        : _held(held) {}
    void
    process(std::shared_ptr<Context> context) override {
        _held = std::move(context);
    }
    std::string
    name() const override {
        return "Holding";
    }
    void
    cancel() noexcept override {}
};

template <typename Pred>
bool
pump(Pred pred, std::chrono::milliseconds const limit = 5000ms) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!pred() && std::chrono::steady_clock::now() < end)
        qb::io::async::run(EVRUN_NOWAIT);
    return pred();
}

// The second case's server: an HTTP/2 server whose session falls back to HTTP/1.1; its handler holds the request and
// swaps the session's protocol from a deferred callback, on the server's own thread -- outside the read dispatch, where
// a clear destroys at once.
struct Seen {
    std::atomic<bool>        done{false};
    std::atomic<bool>        spoke_before{false};
    std::atomic<bool>        speaks_after_clear{true};
    std::atomic<std::size_t> kept{0};
    std::size_t              replacement_size = 0;
    std::atomic<bool>        at_the_cleared_block{false};
    std::atomic<bool>        speaks_after_replacement{true};
    std::atomic<bool>        drain_answered{false};
    std::atomic<bool>        drained{false};
};

class FallbackServer;
class FallbackSession : public qb::http2::use<FallbackSession>::session<FallbackServer> {
public:
    explicit FallbackSession(FallbackServer &server);
};
class FallbackServer : public qb::http2::use<FallbackServer>::server<FallbackSession> {
public:
    Seen                                               *seen = nullptr; ///< the run's, set before start()
    std::shared_ptr<qb::http::Context<FallbackSession>> held;
    FallbackServer() {
        router().get("/swap", [this](auto ctx) {
            auto session = ctx->session();
            held         = std::move(ctx);
            qb::io::async::callback([this, session] { swap(*session); }, std::chrono::milliseconds(20));
        });
        router().compile();
    }

private:
    void
    swap(FallbackSession &session) {
        struct AsLargeAsTheSessionsOwn final : FallbackSession::Http1Protocol {
            using FallbackSession::Http1Protocol::Http1Protocol;
            std::shared_ptr<void> lifetime;
        };
        const void *const installed = dynamic_cast<const void *>(session.protocol()); // its block: the whole object's
        seen->spoke_before          = session.http2_speaks_http();
        park(installed);
        session.clear_protocols();
        seen->kept                     = parked_size();
        seen->replacement_size         = sizeof(AsLargeAsTheSessionsOwn);
        seen->speaks_after_clear       = session.http2_speaks_http();
        auto *const replacement        = session.template switch_protocol<AsLargeAsTheSessionsOwn>(session);
        seen->at_the_cleared_block     = dynamic_cast<const void *>(replacement) == installed;
        seen->speaks_after_replacement = session.http2_speaks_http();
        unpark();
        std::optional<qb::http::drain_outcome> outcome;
        const bool began     = this->drain(qb::duration::zero(), [&outcome](qb::http::drain_outcome o) { outcome = o; });
        seen->drain_answered = began && outcome.has_value();
        seen->drained        = outcome.has_value() && *outcome == qb::http::drain_outcome::drained;
        seen->done           = true;
    }
};
FallbackSession::FallbackSession(FallbackServer &server)
    : session(server) {}

} // namespace http2_protocol_identity_test

// The replaceable allocation functions of the whole program, all twenty. The ten non-aligned ones, the nothrow and sized
// forms included, each over the header above -- the sized forms ignore the size they are given: the header has it,
// whichever form frees the block. The aligned ones below take and give back their own blocks.
void *
operator new(std::size_t size) {
    return http2_protocol_identity_test::allocate(size);
}
void *
operator new[](std::size_t size) {
    return http2_protocol_identity_test::allocate(size);
}
void *
operator new(std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http2_protocol_identity_test::allocate(size);
    } catch (...) {
        return nullptr;
    }
}
void *
operator new[](std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http2_protocol_identity_test::allocate(size);
    } catch (...) {
        return nullptr;
    }
}
void
operator delete(void *memory) noexcept {
    http2_protocol_identity_test::release(memory);
}
void
operator delete[](void *memory) noexcept {
    http2_protocol_identity_test::release(memory);
}
void
operator delete(void *memory, std::size_t) noexcept {
    http2_protocol_identity_test::release(memory);
}
void
operator delete[](void *memory, std::size_t) noexcept {
    http2_protocol_identity_test::release(memory);
}
void
operator delete(void *memory, std::nothrow_t const &) noexcept {
    http2_protocol_identity_test::release(memory);
}
void
operator delete[](void *memory, std::nothrow_t const &) noexcept {
    http2_protocol_identity_test::release(memory);
}
// The aligned forms, each over the C library's aligned allocation: a form left to a sanitizer's runtime would hand out
// blocks the replaced ones give back, or the reverse (qb's tests/shared/qb_test_global_allocation.h gives the reasons).
void *
operator new(std::size_t size, std::align_val_t alignment) {
    return http2_protocol_identity_test::allocate_aligned(size, alignment);
}
void *
operator new[](std::size_t size, std::align_val_t alignment) {
    return http2_protocol_identity_test::allocate_aligned(size, alignment);
}
void *
operator new(std::size_t size, std::align_val_t alignment, std::nothrow_t const &) noexcept {
    try {
        return http2_protocol_identity_test::allocate_aligned(size, alignment);
    } catch (...) {
        return nullptr;
    }
}
void *
operator new[](std::size_t size, std::align_val_t alignment, std::nothrow_t const &) noexcept {
    try {
        return http2_protocol_identity_test::allocate_aligned(size, alignment);
    } catch (...) {
        return nullptr;
    }
}
void
operator delete(void *memory, std::align_val_t) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}
void
operator delete[](void *memory, std::align_val_t) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}
void
operator delete(void *memory, std::size_t, std::align_val_t) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}
void
operator delete[](void *memory, std::size_t, std::align_val_t) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}
void
operator delete(void *memory, std::align_val_t, std::nothrow_t const &) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}
void
operator delete[](void *memory, std::align_val_t, std::nothrow_t const &) noexcept {
    http2_protocol_identity_test::release_aligned(memory);
}

// A protocol installed later is not the one the session negotiated, even at the address of the one that was cleared:
// the session reads the lifetime of the object it installed, not the pointer alone -- for a reset, and for the server's
// drain, which a session switched to another protocol is out of (it counted such a session, waited for it and aborted
// it at its deadline). The replacement is constructed in the cleared protocol's storage, kept for it (park()).
TEST(Http2ProtocolIdentity, AProtocolInstalledWhereTheSessionsWasIsNotTakenForIt) {
    using namespace http2_protocol_identity_test;
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    std::shared_ptr<Context> held;
    Server                   server;
    struct Teardown { // the held context and the sessions go while the router is alive, ASSERT exits included
        std::shared_ptr<Context> &held;
        Server                   &server;
        ~Teardown() {
            held.reset();
            server.sessions().clear();
        }
    } teardown{held, server};
    auto group = server.router().group("/replaced");
    group->use(std::make_shared<Holding>(held));
    group->get("/hold", [](auto context) { context->text("late handler must not run"); });
    server.router().add_lifecycle_hook([](auto &context, qb::http::HookPoint point) {
        if (point == qb::http::HookPoint::POST_HANDLER_EXECUTION && context.is_cancelled())
            context.suppress_response();
    });
    server.router().compile();
    server.transport().init(qb::io::ssl::Context::server(qb::http::test::ssl_cert_path().string(), qb::http::test::ssl_key_path().string())
                                .alpn({"h2", "http/1.1"}));
    ASSERT_EQ(server.transport().listen_v4(0, "127.0.0.1"), 0);
    server.start();
    std::optional<qb::http::drain_outcome> outcome;
    auto client = qb::http2::make_client("https://localhost:" + std::to_string(server.transport().local_endpoint().port()));
    client->set_verify_peer(false);
    client->set_request_timeout(5s);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri("/replaced/hold")}, [](auto) {}));
    ASSERT_TRUE(pump([&] { return held != nullptr; })) << "the request never reached the server";
    auto session = held->session();
    ASSERT_NE(session, nullptr);
    session->stop();
    const auto        stream_id = static_cast<std::uint32_t>(held->request().stream_id);
    const void *const cleared   = dynamic_cast<const void *>(session->protocol()); // its block: the whole object's address
    ASSERT_TRUE(session->http2_speaks_http());

    park(cleared);
    session->clear_protocols(); // outside the read dispatch: destroyed at once, its block kept
    const std::size_t kept = parked_size();
    EXPECT_EQ(session->protocol(), qb::io::async::no_protocol());
    EXPECT_FALSE(session->http2_speaks_http()) << "no protocol at all";
    struct AsLargeAsTheSessionsOwn final : Session::Http2Protocol {
        using Session::Http2Protocol::Http2Protocol;
        std::shared_ptr<void> lifetime;
    };
    EXPECT_EQ(kept, sizeof(AsLargeAsTheSessionsOwn)) << "the session's protocol was not freed with its size, or is not as large";
    auto *const replacement = session->template switch_protocol<AsLargeAsTheSessionsOwn>(*session);
    ASSERT_NE(replacement, nullptr);
    EXPECT_EQ(dynamic_cast<const void *>(replacement), cleared) << "the replacement is not in the cleared protocol's storage";
    unpark();
    EXPECT_FALSE(session->reset_stream(stream_id)) << "the session ran a protocol it did not install";
    EXPECT_FALSE(session->http2_speaks_http()) << "the replacement is taken for the protocol the session negotiated";
    ASSERT_TRUE(server.drain(qb::duration::zero(), [&](qb::http::drain_outcome o) { outcome = o; }));
    ASSERT_TRUE(outcome.has_value());
    EXPECT_TRUE(*outcome == qb::http::drain_outcome::drained) << "the drain waited for a session that no longer speaks HTTP";

    held.reset();
    session->disconnect();
    client->disconnect();
    static_cast<void>(pump([&] { return !client->is_connected(); }));
}

// The same for the HTTP/1.1 fallback of an HTTP/2 server: once the application cleared the session's protocols and
// installed one of its own in the fallback's storage, the session does not speak HTTP for the server's drain.
// Everything happens on the server's thread, from a deferred callback.
TEST(Http2ProtocolIdentity, AProtocolInstalledWhereTheFallbacksWasDoesNotSpeakHttpForTheDrain) {
    using namespace http2_protocol_identity_test;
    ASSERT_TRUE(qb::http::test::certs_available());
    const std::string                            cert = qb::http::test::ssl_cert_path().string();
    const std::string                            key  = qb::http::test::ssl_key_path().string();
    Seen                                         seen; // declared before the server's thread: it outlives it
    qb::http::test::ServerThread<FallbackServer> thread([cert, key, &seen](FallbackServer &srv) -> bool {
        srv.seen = &seen;
        srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2", "http/1.1"}));
        if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        srv.start();
        return true;
    });
    ASSERT_TRUE(thread.ready());
    qb::io::tcp::ssl::socket sock{qb::io::ssl::Context::client().alpn({"http/1.1"})};
    sock.set_insecure();
    ASSERT_EQ(sock.connect_v4("127.0.0.1", thread.port()), 0);
    ASSERT_EQ(sock.get_alpn_selected_protocol(), "http/1.1");
    const std::string request = "GET /swap HTTP/1.1\r\nHost: localhost\r\n\r\n";
    ASSERT_EQ(sock.write(request.data(), request.size()), static_cast<int>(request.size()));
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!seen.done.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_TRUE(seen.done.load()) << "the swap did not run";
    EXPECT_TRUE(seen.spoke_before.load());
    EXPECT_EQ(seen.kept.load(), seen.replacement_size) << "the fallback was not freed with its size, or is not as large";
    EXPECT_FALSE(seen.speaks_after_clear.load()) << "no protocol at all";
    EXPECT_TRUE(seen.at_the_cleared_block.load()) << "the replacement is not in the fallback's storage";
    EXPECT_FALSE(seen.speaks_after_replacement.load()) << "the replacement is taken for the fallback the session installed";
    ASSERT_TRUE(seen.drain_answered.load());
    EXPECT_TRUE(seen.drained.load()) << "the drain waited for a session that no longer speaks HTTP";
}
