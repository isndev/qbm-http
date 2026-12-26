/**
 * @file qbm/http/tests/system/server/server-pipelined-queue.cpp
 * @brief The requests pipelined behind the one an HTTP/1.1 session answers: what the session's queue holds, and when it
 *        reads its connection no more (Huly QB-1280).
 *
 * A session queues the requests that arrive while it answers one, each decoded whole. The queue counts what its requests
 * hold -- their objects, their targets, their bodies' buffers, every field, cookie and query value they parsed -- and past
 * its bound, a body's or a header section's, the session suspends its reading until the queue has drained. The clients
 * are raw sockets; `/queue`, answered on the server's loop, tells whether the pipelined connection is read, how many
 * requests were framed on it and how many octets were read from it. Over plain TCP and over TLS.
 *
 * The binary replaces the global allocation functions (qb's tests/shared/qb_test_global_allocation.h), alone: they count
 * the heap the process holds, and refuse the next allocation one thread makes of a size that is a multiple of another.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/tcp/socket.h>

#include <qbm/http/http.h>

#include "../../shared/loopback_server.h"
#ifdef QB_HAS_SSL
#include "../../shared/ssl_test_resource.h"
#include <qb/io/tcp/ssl/socket.h>
#endif

#define QB_TEST_GLOBAL_ALLOCATION_LIVE // live(): the heap the process holds
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

using namespace std::chrono_literals;

namespace pipelined_queue_test {

/// Not 0: the next allocation made on g_fail_thread whose size is a multiple of it is refused, once.
std::atomic<std::size_t> g_fail_multiple{0};
std::atomic<bool>        g_fail_fired{false};
std::thread::id          g_fail_thread; ///< written before g_fail_multiple is set, read after it is seen set

/// Arms the refusal on the calling thread: its next allocation of a size that is a multiple of @p multiple.
void
fail_next_multiple_of(std::size_t const multiple) noexcept {
    g_fail_fired  = false;
    g_fail_thread = std::this_thread::get_id();
    g_fail_multiple.store(multiple, std::memory_order_release);
}

/// Whether the allocation of @p size octets the program is about to make is made: false for the armed one.
bool
admits(std::size_t const size) noexcept {
    const auto multiple = g_fail_multiple.load(std::memory_order_acquire);
    if (multiple == 0 || size == 0 || size % multiple != 0 || std::this_thread::get_id() != g_fail_thread
        || g_fail_multiple.exchange(0) != multiple)
        return true;
    g_fail_fired = true;
    return false;
}

} // namespace pipelined_queue_test

bool
qb::test::global_allocation::admit(std::size_t const size) noexcept {
    return pipelined_queue_test::admits(size);
}

namespace pipelined_queue_test {

/// The stock session, which tells how its queue stands.
class TrackedSession;
using PlainServer = qb::http::Server<TrackedSession>;
/// The server's sessions, on its loop: each enters at its construction and leaves at its destruction.
std::vector<TrackedSession *> g_sessions;
class TrackedSession : public qb::http::use<TrackedSession>::session<PlainServer> {
public:
    using Base = qb::http::use<TrackedSession>::session<PlainServer>;
    explicit TrackedSession(PlainServer &server)
        : Base(server) {
        g_sessions.push_back(this);
    }
    ~TrackedSession() {
        g_sessions.erase(std::remove(g_sessions.begin(), g_sessions.end(), this), g_sessions.end());
    }
    /// What the server counts @p request held while it waited in a session's queue.
    [[nodiscard]] static std::size_t
    held_octets(qb::http::Request const &request) noexcept {
        return Base::Protocol::held_octets(request);
    }
    /// Whether the connection is read, the requests framed on it, the octets read from it: what `/queue` answers.
    [[nodiscard]] std::string
    queue_state() const {
        return "reading " + std::to_string(this->is_reading()) + " framed " + std::to_string(this->messages_processed()) + " read "
               + std::to_string(this->bytes_read());
    }
};
using PlainServerThread = qb::http::test::ServerThread<PlainServer>;
using PlainContext      = std::shared_ptr<qb::http::Context<TrackedSession>>;

/// The requests a test holds unanswered (their session keeps them; these only point at them), on the server's loop.
std::vector<std::weak_ptr<qb::http::Context<TrackedSession>>> g_held;

/// The answers @p received holds whole, body included: a read may stop between a head and its body (Huly QB-1354).
[[nodiscard]] std::size_t
whole_answers(std::string_view const received) {
    constexpr std::string_view kLength = "content-length: ";
    std::size_t                n       = 0;
    for (std::size_t at = 0; received.substr(at).starts_with("HTTP/1.1 "); ++n) {
        const auto end    = received.find("\r\n\r\n", at);
        const auto length = received.find(kLength, at);
        if (end == std::string_view::npos || length > end)
            break;
        const std::size_t body = std::stoull(std::string(received.substr(length + kLength.size(), 20)));
        if (received.size() - (end + 4) < body)
            break;
        at = end + 4 + body;
    }
    return n;
}

/// A raw client: what it sent is bytes, what it saw is bytes, and whether the server ended the connection.
class RawClient {
    qb::io::tcp::socket _sock;

public:
    std::string received;
    bool        connected = false;
    bool        closed    = false; ///< EOF or an error ended the read side

    explicit RawClient(std::uint16_t port) {
        connected = _sock.connect_v4("127.0.0.1", port) == 0;
        if (connected)
            (void) _sock.set_nonblocking(true);
    }

    /// Sends @p bytes, waiting while the socket's buffers are full, for @p budget at most: the octets sent.
    std::size_t
    send(std::string_view bytes, std::chrono::milliseconds budget = 5000ms) {
        std::size_t off = 0;
        const auto  end = std::chrono::steady_clock::now() + budget;
        while (off < bytes.size() && std::chrono::steady_clock::now() < end) {
            const int n = _sock.write(bytes.data() + off, bytes.size() - off);
            if (n > 0)
                off += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
        return off;
    }

    /// Reads until @p done holds, the connection ends, or @p budget elapses.
    template <typename Pred>
    void
    read_until(Pred &&done, std::chrono::milliseconds budget = 5000ms) {
        char       buffer[4096];
        const auto end = std::chrono::steady_clock::now() + budget;
        while (!done() && !closed && std::chrono::steady_clock::now() < end) {
            const int got = _sock.read(buffer, sizeof(buffer));
            if (got > 0) {
                received.append(buffer, static_cast<std::size_t>(got));
                continue;
            }
            // tcp::socket::read() answers -1 at EOF too, with the error cleared to 0.
            const int error = got == 0 ? 0 : qb::io::socket::get_last_errno();
            if (error == 0 || !qb::io::socket::not_recv_error(error)) {
                closed = true;
                break;
            }
            std::this_thread::sleep_for(1ms);
        }
    }

    void
    read_to_close(std::chrono::milliseconds budget = 5000ms) {
        read_until([] { return false; }, budget);
    }

    [[nodiscard]] std::size_t
    responses() const {
        return whole_answers(received);
    }

    void
    close() {
        _sock.close();
    }

    qb::io::tcp::socket &
    socket() {
        return _sock;
    }
};

std::string
get(std::string const &target) {
    return "GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n";
}

/// The session that has framed the most requests, @p asking aside.
TrackedSession *
busiest_but(TrackedSession const *asking) {
    TrackedSession *busiest = nullptr;
    for (auto *const session : g_sessions)
        if (session != asking && (!busiest || session->messages_processed() > busiest->messages_processed()))
            busiest = session;
    return busiest;
}

/// The server under test: `/ping` answers, `/hold` keeps its request unanswered and `/hold-up` an upload, `/release-one`
/// answers the oldest request held with the size of its body, `/queue` tells the state of the connection that has framed
/// the most requests (TrackedSession::queue_state()), `/resume` resumes the reading of that connection, `/weigh` answers what its request is
/// counted while queued, and
/// `/hold-arm` keeps its request and arms the allocation failure on the server's loop: its next allocation of a size that
/// is a multiple of a request's. @p body_limit, when not 0, is the server's body limit, @p fields its field count limit.
class QueueServer {
public:
    std::unique_ptr<PlainServerThread> thread;
    std::uint16_t                      port = 0;

    explicit QueueServer(std::size_t body_limit = 0, std::size_t fields = 0) {
        g_held.clear();
        thread = std::make_unique<PlainServerThread>([] { return qb::http::make_server<TrackedSession>(); },
                                                     [body_limit, fields](PlainServer &srv) -> bool {
                                                         if (body_limit != 0 || fields != 0) {
                                                             qb::http::request_limits limits;
                                                             limits.max_body_size     = body_limit != 0 ? body_limit : limits.max_body_size;
                                                             limits.max_headers_count = fields != 0 ? fields : limits.max_headers_count;
                                                             srv.set_request_limits(limits);
                                                         }
                                                         srv.router().get("/ping", [](PlainContext ctx) { ctx->text("pong"); });
                                                         srv.router().get("/hold", [](PlainContext ctx) { g_held.push_back(ctx); });
                                                         srv.router().post("/hold-up", [](PlainContext ctx) { g_held.push_back(ctx); });
                                                         srv.router().get("/hold-arm", [](PlainContext ctx) {
                                                             g_held.push_back(ctx);
                                                             fail_next_multiple_of(sizeof(qb::http::Request));
                                                         });
                                                         srv.router().get("/weigh", [](PlainContext ctx) {
                                                             ctx->text("weighs " + std::to_string(TrackedSession::held_octets(ctx->request())));
                                                         });
                                                         srv.router().get("/release-one", [](PlainContext ctx) {
                                                             int released = 0;
                                                             while (released == 0 && !g_held.empty()) {
                                                                 auto held = g_held.front().lock();
                                                                 g_held.erase(g_held.begin());
                                                                 if (held) {
                                                                     held->text("got " + std::to_string(held->request().body().size()));
                                                                     ++released;
                                                                 }
                                                             }
                                                             ctx->text("released " + std::to_string(released));
                                                         });
                                                         srv.router().get("/queue", [](PlainContext ctx) {
                                                             TrackedSession const *const busiest = busiest_but(ctx->session().get());
                                                             ctx->text(busiest ? busiest->queue_state() : std::string("none"));
                                                         });
                                                         srv.router().get("/resume", [](PlainContext ctx) {
                                                             if (TrackedSession *const busiest = busiest_but(ctx->session().get()))
                                                                 busiest->resume_reading();
                                                             ctx->text("resumed");
                                                         });
                                                         srv.router().compile();
                                                         if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                                                             return false;
                                                         srv.start();
                                                         return true;
                                                     });
        if (thread->ready())
            port = thread->port();
    }
};

/// What `/queue` answers of the connection that has framed the most requests.
struct QueueState {
    bool        reading = true;
    std::size_t framed  = 0;
    std::size_t read    = 0;
};

/// Asks `/queue` on a connection of its own.
QueueState
queue_state(std::uint16_t port) {
    RawClient probe(port);
    probe.send(get("/queue"));
    probe.read_until(
        [&probe] {
            return probe.received.find("reading ") != std::string::npos && probe.received.find(" read ") != std::string::npos
                   && probe.received.back() >= '0' && probe.received.back() <= '9';
        },
        1000ms);
    probe.close();
    QueueState        state;
    const auto        at = probe.received.find("reading ");
    std::stringstream in(at == std::string::npos ? std::string() : probe.received.substr(at));
    std::string       word;
    int               reading = 1;
    in >> word >> reading >> word >> state.framed >> word >> state.read;
    state.reading = reading != 0;
    return state;
}

/// Asks `/queue` until @p met holds or @p budget elapses: the last state read.
template <typename Pred>
QueueState
wait_for_queue(std::uint16_t port, Pred &&met, std::chrono::milliseconds budget = 5000ms) {
    const auto end   = std::chrono::steady_clock::now() + budget;
    auto       state = queue_state(port);
    while (!met(state) && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(1ms);
        state = queue_state(port);
    }
    return state;
}

/// Sends a pipelined wire from a thread of its own -- it waits on the client's buffers while the server reads nothing --
/// in slices of 100 ms, for 60 s at most. finish() waits for it; the destructor stops it at its next slice and joins it, so
/// a failed assertion ends its test, not the binary.
class BackgroundSender {
    std::atomic<bool> _stop{false};
    std::thread       _thread;

public:
    BackgroundSender(RawClient &client, std::string const &wire)
        : _thread([this, &client, &wire] {
            const auto end = std::chrono::steady_clock::now() + 60s;
            for (std::size_t at = 0; at < wire.size() && !_stop && std::chrono::steady_clock::now() < end;)
                at += client.send(std::string_view(wire).substr(at), 100ms);
        }) {}
    BackgroundSender(BackgroundSender const &)            = delete;
    BackgroundSender &operator=(BackgroundSender const &) = delete;
    ~BackgroundSender() {
        _stop = true;
        finish();
    }
    void
    finish() {
        if (_thread.joinable())
            _thread.join();
    }
};

/// Answers the oldest request held (`/release-one`), asking until one is: the next is held once the one before it is answered.
bool
release_one(std::uint16_t port, std::chrono::milliseconds budget = 5000ms) {
    const auto end = std::chrono::steady_clock::now() + budget;
    do {
        RawClient caller(port);
        caller.send(get("/release-one"));
        caller.read_until([&caller] { return caller.responses() == 1; }, 1000ms);
        caller.close();
        if (caller.received.find("released 1") != std::string::npos)
            return true;
        std::this_thread::sleep_for(1ms);
    } while (std::chrono::steady_clock::now() < end);
    return false;
}

/// Resumes the reading of the connection that has framed the most requests, as a program's own work may (`/resume`).
bool
resume_busiest(std::uint16_t port) {
    RawClient caller(port);
    caller.send(get("/resume"));
    caller.read_until([&caller] { return caller.received.find("resumed") != std::string::npos; }, 1000ms);
    caller.close();
    return caller.received.find("resumed") != std::string::npos;
}

} // namespace pipelined_queue_test

using namespace pipelined_queue_test;

// The requests pipelined behind the one being answered are queued, decoded, under a count (128) and a bound in octets
// (Huly QB-1280). Past one body bound of queued octets the session suspends its reading -- qb-io's pause_reading(): the
// request that passed the bound is the last its read pass frames -- until the queue has drained, and what the peer sends
// meanwhile waits in its own buffers. Under a body limit of
// 64 KiB -- four fields a section keep a header section's raw bound under it --, 24 uploads of 32 KiB, counted 34 KB,
// behind a held request: the held one and the two uploads whose count passes the bound are framed, three requests, what
// the same read brought of the next ones left unframed, and the connection is read no more; an answer's drain does not
// end the hold; answered one by one, every upload is served whole and in order, the reads resuming as it drains.
TEST(HttpServerPipelinedQueue, UploadsPipelinedPastOneBodyBoundStopTheReadsUntilTheQueueDrains) {
    constexpr std::size_t kLimit = 64 * 1024, kBody = 32 * 1024, kUploads = 24;
    QueueServer           server(kLimit, 4);
    ASSERT_NE(server.port, 0);
    const std::string upload =
        "POST /hold-up HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(kBody) + "\r\n\r\n" + std::string(kBody, 'u');
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kUploads; ++i)
        wire += upload;
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    BackgroundSender sender(pipelined, wire);

    const auto held = wait_for_queue(server.port, [](QueueState const &q) { return !q.reading; });
    EXPECT_FALSE(held.reading) << "the session read on past the queue's bound: " << held.framed << " requests framed, " << held.read
                               << " octets read";
    EXPECT_EQ(held.framed, 3u) << "the held request and the two uploads that pass the bound, and not one more";
    EXPECT_LE(held.read, get("/hold").size() + 4 * upload.size());

    ASSERT_TRUE(release_one(server.port)); // the held request is answered: its response drains, and the hold stays
    pipelined.read_until([&] { return pipelined.responses() == 1; });
    const auto after = queue_state(server.port);
    EXPECT_FALSE(after.reading) << "the drain of an answer gave the reads back to a queue past its bound";
    EXPECT_EQ(after.framed, held.framed);

    for (std::size_t answered = 1; answered <= kUploads && pipelined.responses() == answered; ++answered) {
        ASSERT_TRUE(release_one(server.port)) << "upload " << answered << " never reached its handler";
        pipelined.read_until([&] { return pipelined.responses() > answered; });
    }
    sender.finish();
    EXPECT_EQ(pipelined.responses(), kUploads + 1) << pipelined.received.substr(0, 512);
    const std::string got   = "got " + std::to_string(kBody);
    std::size_t       whole = 0;
    for (auto at = pipelined.received.find(got); at != std::string::npos; at = pipelined.received.find(got, at + 1))
        ++whole;
    EXPECT_EQ(whole, kUploads) << "an upload was not served whole";
    EXPECT_EQ(queue_state(server.port).read, wire.size()) << "the reads did not resume once the queue drained";

    // The queue's octets went with its requests: small ones behind a new held request are all read, nothing held.
    pipelined.send(get("/hold") + get("/ping") + get("/ping") + get("/ping"));
    const auto light = wait_for_queue(server.port, [](QueueState const &q) { return q.framed == kUploads + 5; });
    EXPECT_EQ(light.framed, kUploads + 5) << "a queue that drained kept the octets of its requests";
    EXPECT_TRUE(light.reading);
    ASSERT_TRUE(release_one(server.port));
    pipelined.read_until([&] { return pipelined.responses() == kUploads + 5; });
    EXPECT_EQ(pipelined.responses(), kUploads + 5);
    pipelined.close();
}

// A session's reading has one state, whoever suspends it: a program's own resume_reading() -- the end of the work it had
// suspended the reading for -- lifts the queue's suspension too, while the queue is past its bound. The bound holds all
// the same: every request queued past it suspends the reading, so each resume frames one request more, and no other.
TEST(HttpServerPipelinedQueue, AProgramsOwnResumeFramesOneRequestMoreAndTheReadsStopAgain) {
    constexpr std::size_t kLimit = 64 * 1024, kBody = 32 * 1024, kUploads = 12;
    QueueServer           server(kLimit, 4);
    ASSERT_NE(server.port, 0);
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kUploads; ++i)
        wire += "POST /hold-up HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(kBody) + "\r\n\r\n" + std::string(kBody, 'u');
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    BackgroundSender sender(pipelined, wire);
    const auto       held = wait_for_queue(server.port, [](QueueState const &q) { return !q.reading; });
    ASSERT_FALSE(held.reading);
    ASSERT_EQ(held.framed, 3u);

    for (std::size_t more = 1; more <= 4; ++more) {
        ASSERT_TRUE(resume_busiest(server.port));
        const auto again = wait_for_queue(server.port, [&](QueueState const &q) { return !q.reading && q.framed >= held.framed + more; });
        EXPECT_FALSE(again.reading) << "resume " << more << ": the session read on past the queue's bound";
        ASSERT_EQ(again.framed, held.framed + more) << "resume " << more << " framed another number of requests than one";
    }

    for (std::size_t answered = 0; answered <= kUploads && pipelined.responses() == answered; ++answered) {
        ASSERT_TRUE(release_one(server.port)) << "request " << answered << " never reached its handler";
        pipelined.read_until([&] { return pipelined.responses() > answered; });
    }
    sender.finish();
    EXPECT_EQ(pipelined.responses(), kUploads + 1) << pipelined.received.substr(0, 512);
    pipelined.close();
}

// What the queue counts is what its requests hold: their fields too. Requests of no body whose fields weigh 64 KB each,
// behind a held one, end the reads past the bound as uploads do -- a header section's raw bound under nine fields, 91 KB,
// the wider one --, and are all served once it is answered.
TEST(HttpServerPipelinedQueue, RequestsWhoseFieldsPassTheQueuesBoundStopTheReadsToo) {
    constexpr std::size_t kRequests = 24;
    QueueServer           server(64 * 1024, 9);
    ASSERT_NE(server.port, 0);
    std::string fielded = "GET /ping HTTP/1.1\r\nHost: h\r\n";
    for (int field = 0; field < 8; ++field)
        fielded += "X-F" + std::to_string(field) + ": " + std::string(8000, 'v') + "\r\n";
    fielded += "\r\n";
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kRequests; ++i)
        wire += fielded;
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    BackgroundSender sender(pipelined, wire);

    const auto held = wait_for_queue(server.port, [](QueueState const &q) { return !q.reading; });
    EXPECT_FALSE(held.reading) << "fields alone never held the reads: " << held.framed << " requests framed";
    EXPECT_EQ(held.framed, 3u) << "the held request and the two whose fields pass the bound, and not one more";

    ASSERT_TRUE(release_one(server.port));
    pipelined.read_until([&] { return pipelined.responses() == kRequests + 1; }, 30000ms);
    sender.finish();
    EXPECT_EQ(pipelined.responses(), kRequests + 1);
    pipelined.close();
}

// The control: a hundred small requests behind a held one are counted 104 KB, under the bound -- the session reads them
// all, and they are all served once the held one is answered.
TEST(HttpServerPipelinedQueue, ManySmallRequestsPipelinedBehindAHeldOneAreAllServed) {
    constexpr std::size_t kRequests = 100;
    QueueServer           server(64 * 1024);
    ASSERT_NE(server.port, 0);
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kRequests; ++i)
        wire += get("/ping");
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    pipelined.send(wire);

    const auto framed = wait_for_queue(server.port, [](QueueState const &q) { return q.framed == kRequests + 1; });
    EXPECT_EQ(framed.framed, kRequests + 1) << "the small requests were not all read";
    EXPECT_TRUE(framed.reading);

    ASSERT_TRUE(release_one(server.port));
    pipelined.read_until([&] { return pipelined.responses() == kRequests + 1; });
    EXPECT_EQ(pipelined.responses(), kRequests + 1);
    std::size_t pongs = 0;
    for (auto at = pipelined.received.find("pong"); at != std::string::npos; at = pipelined.received.find("pong", at + 1))
        ++pongs;
    EXPECT_EQ(pongs, kRequests);
    pipelined.close();
}

/// Cookie lines of one-octet values under distinct names, under the cookie header's 16 KiB, in two lines of 8000 octets.
std::string
cookie_lines() {
    std::string lines;
    std::size_t at = 0;
    for (int line = 0; line < 2; ++line) {
        std::string value;
        for (;; ++at) {
            std::string pair;
            for (std::size_t i = at + 1; i != 0; i = (i - 1) / 26)
                pair.insert(pair.begin(), static_cast<char>('a' + (i - 1) % 26));
            pair += "=v";
            if (value.size() + 2 + pair.size() > 8000)
                break;
            value += (value.empty() ? "" : "; ") + pair;
        }
        lines += "Cookie: " + value + "\r\n";
    }
    return lines;
}

/// @p path and a query of one-octet values under distinct keys, as many as 8000 octets of target hold.
std::string
query_target(std::string const &path) {
    std::string target = path + "?";
    for (std::size_t at = 0;; ++at) {
        std::string pair;
        for (std::size_t i = at + 1; i != 0; i = (i - 1) / 26)
            pair.insert(pair.begin(), static_cast<char>('a' + (i - 1) % 26));
        pair += "=v";
        if (target.size() + 1 + pair.size() > 8000)
            break;
        target += (at == 0 ? "" : "&") + pair;
    }
    return target;
}

// A request holds what it parsed as well as its octets: a node and strings for each field value, each cookie, each query
// value, and the queue charges each entry (Huly QB-1280). A request of 24 KB on the wire -- two Cookie lines of some 2400
// cookies, a target of some 1450 query values -- is counted past a bound of 1 MiB on its own: of 48 of them behind a held
// one, the first queued is the last the read pass frames, and the connection is read no more.
// What the process holds meanwhile is no more than the bound, that request as the server counts it, and the connection's
// buffers. Once the held one is answered, every request is served.
TEST(HttpServerPipelinedQueue, RequestsOfManyCookiesAndQueryValuesStopTheReadsAtTheBound) {
    constexpr std::size_t kLimit = 1024 * 1024, kRequests = 48, kSlack = 1024 * 1024;
    QueueServer           server(kLimit);
    ASSERT_NE(server.port, 0);
    const std::string heavy = "GET " + query_target("/weigh") + " HTTP/1.1\r\nHost: h\r\n" + cookie_lines() + "\r\n";
    std::string       wire  = get("/hold");
    for (std::size_t i = 0; i < kRequests; ++i)
        wire += heavy;
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    const auto       before = qb::test::global_allocation::live();
    BackgroundSender sender(pipelined, wire);

    const auto held = wait_for_queue(server.port, [](QueueState const &q) { return !q.reading; });
    const auto live = static_cast<std::size_t>(
        std::max<long long>(static_cast<long long>(qb::test::global_allocation::live()) - static_cast<long long>(before), 0));
    EXPECT_FALSE(held.reading) << "the session read on past the queue's bound: " << held.framed << " requests framed";
    EXPECT_EQ(held.framed, 2u) << "the held request and the first queued, and not one more";

    ASSERT_TRUE(release_one(server.port));
    pipelined.read_until([&] { return pipelined.responses() == kRequests + 1; }, 30000ms);
    sender.finish();
    EXPECT_EQ(pipelined.responses(), kRequests + 1);
    const auto at = pipelined.received.find("weighs ");
    ASSERT_NE(at, std::string::npos) << pipelined.received.substr(0, 256);
    const std::size_t weight = std::stoull(pipelined.received.substr(at + 7, 20));
    EXPECT_GT(weight, 20 * heavy.size()) << "the entries of a request were not counted";
    ::testing::Test::RecordProperty("framed", static_cast<int>(held.framed));
    ::testing::Test::RecordProperty("held_kib", static_cast<int>(live / 1024));
    ::testing::Test::RecordProperty("weight", static_cast<int>(weight));
    ::testing::Test::RecordProperty("wire", static_cast<int>(heavy.size()));
    EXPECT_LE(live, kLimit + (held.framed - 1) * weight + kSlack)
        << live << " octets held for " << held.framed - 1 << " requests queued, each counted " << weight;
    pipelined.close();
}

// The queue's bound is one body bound or one header section's raw bound, the wider, so that a body limit set low for an
// API of small uploads does not hold back requests of no body (Huly QB-1280). Under a body limit of 1 KiB, fifty GETs of
// ten fields behind a held one -- each counted some 5.5 KB -- are all read, nothing held, and all served.
TEST(HttpServerPipelinedQueue, RequestsOfNoBodyAreHeldToAHeaderSectionsBoundUnderALowBodyLimit) {
    constexpr std::size_t kRequests = 50;
    QueueServer           server(1024);
    ASSERT_NE(server.port, 0);
    std::string browser = "GET /ping HTTP/1.1\r\nHost: h\r\n";
    for (int field = 0; field < 10; ++field)
        browser += "X-B" + std::to_string(field) + ": " + std::string(120, 'b') + "\r\n";
    browser += "\r\n";
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kRequests; ++i)
        wire += browser;
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    pipelined.send(wire);

    const auto framed = wait_for_queue(server.port, [](QueueState const &q) { return q.framed == kRequests + 1; });
    EXPECT_EQ(framed.framed, kRequests + 1) << "requests of no body were held back under the body limit";
    EXPECT_TRUE(framed.reading);

    ASSERT_TRUE(release_one(server.port));
    pipelined.read_until([&] { return pipelined.responses() == kRequests + 1; });
    EXPECT_EQ(pipelined.responses(), kRequests + 1);
    pipelined.close();
}

// A request the queue cannot take -- the allocation that grows it fails -- ends its connection, DisconnectedReason::Undefined
// (Huly QB-1284), and the queue's count with it. The allocation is the queue's: the next one the server's loop makes of a size that is a
// multiple of a request's, armed as the held request reaches its handler. Nothing is answered on that connection, the next one is served.
TEST(HttpServerPipelinedQueue, ARequestTheQueueCannotTakeEndsItsConnection) {
    QueueServer server;
    ASSERT_NE(server.port, 0);
    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    pipelined.send(get("/hold-arm") + get("/ping"));
    pipelined.read_to_close();
    const bool fired = g_fail_fired.load();
    g_fail_multiple  = 0;
    EXPECT_TRUE(fired) << "the queue's allocation was not reached";
    EXPECT_TRUE(pipelined.closed) << "the connection outlived its queue";
    EXPECT_EQ(pipelined.responses(), 0u) << pipelined.received.substr(0, 256);
    pipelined.close();

    RawClient next(server.port);
    ASSERT_TRUE(next.connected);
    next.send(get("/ping"));
    next.read_until([&next] { return next.received.find("pong") != std::string::npos; });
    EXPECT_NE(next.received.find("pong"), std::string::npos) << "the server serves no more";
    next.close();
}

#ifdef QB_HAS_SSL
namespace pipelined_queue_test {

/// The queue's hold over TLS (Huly QB-1280): TrackedSession and QueueServer's routes on an HTTPS server. A TLS
/// session's write passes take what a record OpenSSL holds and make a read after it, which arms readability where the
/// plain one does not: the hold must stand through them all the same.
class TrackedSecureSession;
using SecureServer = qb::http::ssl::Server<TrackedSecureSession>;
std::vector<TrackedSecureSession *>                                 g_secure_sessions;
std::vector<std::weak_ptr<qb::http::Context<TrackedSecureSession>>> g_secure_held;
class TrackedSecureSession : public qb::http::use<TrackedSecureSession>::ssl::session<SecureServer> {
public:
    using Base = qb::http::use<TrackedSecureSession>::ssl::session<SecureServer>;
    explicit TrackedSecureSession(SecureServer &server)
        : Base(server) {
        g_secure_sessions.push_back(this);
    }
    ~TrackedSecureSession() {
        g_secure_sessions.erase(std::remove(g_secure_sessions.begin(), g_secure_sessions.end(), this), g_secure_sessions.end());
    }
    /// queue_state()'s, and whether output waits for the socket (its watcher watches writability).
    [[nodiscard]] std::string
    queue_state() const {
        return "reading " + std::to_string(this->is_reading()) + " framed " + std::to_string(this->messages_processed()) + " read "
               + std::to_string(this->bytes_read()) + " writing " + std::to_string(this->is_writing());
    }
};
using SecureContext = std::shared_ptr<qb::http::Context<TrackedSecureSession>>;

/// `/hold-up` keeps an upload unanswered, `/hold` a request, `/release-one` answers the oldest held, `/release-big` answers
/// it with `kBigAnswer` octets, `/queue` tells the state of the connection that has framed the most requests: QueueServer's
/// routes, over TLS.
constexpr std::size_t kBigAnswer = 4 * 1024 * 1024;
class SecureQueueServer {
public:
    std::unique_ptr<qb::http::test::ServerThread<SecureServer>> thread;
    std::uint16_t                                               port = 0;

    SecureQueueServer(std::size_t body_limit, std::size_t fields) {
        g_secure_held.clear();
        const std::string cert = qb::http::test::ssl_cert_path().string();
        const std::string key  = qb::http::test::ssl_key_path().string();
        thread                 = std::make_unique<qb::http::test::ServerThread<SecureServer>>(
            [] { return qb::http::ssl::make_server<TrackedSecureSession>(); },
            [cert, key, body_limit, fields](SecureServer &srv) -> bool {
                auto tls = qb::io::ssl::Context::server(cert, key);
                if (!tls.ok())
                    return false;
                srv.transport().init(std::move(tls));
                qb::http::request_limits limits;
                limits.max_body_size     = body_limit;
                limits.max_headers_count = fields;
                srv.set_request_limits(limits);
                srv.router().get("/hold", [](SecureContext ctx) { g_secure_held.push_back(ctx); });
                srv.router().post("/hold-up", [](SecureContext ctx) { g_secure_held.push_back(ctx); });
                srv.router().get("/release-one", [](SecureContext ctx) {
                    int released = 0;
                    while (released == 0 && !g_secure_held.empty()) {
                        auto held = g_secure_held.front().lock();
                        g_secure_held.erase(g_secure_held.begin());
                        if (held) {
                            held->text("got " + std::to_string(held->request().body().size()));
                            ++released;
                        }
                    }
                    ctx->text("released " + std::to_string(released));
                });
                srv.router().get("/release-big", [](SecureContext ctx) {
                    auto held = g_secure_held.empty() ? SecureContext{} : g_secure_held.front().lock();
                    if (held) {
                        g_secure_held.erase(g_secure_held.begin());
                        held->text(std::string(kBigAnswer, 'b'));
                    }
                    ctx->text(held ? "released 1" : "released 0");
                });
                srv.router().get("/queue", [](SecureContext ctx) {
                    TrackedSecureSession const *busiest = nullptr;
                    for (auto *const session : g_secure_sessions)
                        if (session != ctx->session().get() && (!busiest || session->messages_processed() > busiest->messages_processed()))
                            busiest = session;
                    ctx->text(busiest ? busiest->queue_state() : std::string("none"));
                });
                srv.router().compile();
                if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                    return false;
                srv.start();
                return true;
            });
        if (thread->ready())
            port = thread->port();
    }
};

/// A TLS client driven from the test's thread alone (one SSL object is never used from two threads): the octets it
/// still has to send go out as the socket takes them, at each pump, and what it reads is kept. ssl::socket's read answers
/// octets, 0 for nothing yet, or < 0 at the end.
class SecureRawClient {
    qb::io::tcp::ssl::socket _sock;
    std::string              _wire;
    std::size_t              _sent = 0;

public:
    std::string received;
    bool        connected = false;
    bool        closed    = false;

    explicit SecureRawClient(std::uint16_t port) {
        _sock.set_insecure();
        connected = _sock.connect_v4("127.0.0.1", port) == 0 && _sock.handshake_complete();
        if (connected)
            _sock.set_nonblocking(true);
    }

    /// Queues @p bytes behind what is still to send.
    void
    queue(std::string_view bytes) {
        _wire.append(bytes);
    }

    [[nodiscard]] bool
    all_sent() const noexcept {
        return _sent == _wire.size();
    }

    /// One write of what is still to send, then the reads that find octets.
    void
    pump() {
        if (_sent < _wire.size()) {
            const int n = _sock.write(_wire.data() + _sent, _wire.size() - _sent);
            if (n > 0)
                _sent += static_cast<std::size_t>(n);
        }
        char buffer[16384];
        for (int got = 1; got > 0 && !closed;) {
            got = _sock.read(buffer, sizeof(buffer));
            if (got > 0)
                received.append(buffer, static_cast<std::size_t>(got));
            else if (got < 0)
                closed = true;
        }
    }

    /// Pumps until @p done holds, the connection ends, or @p budget elapses.
    template <typename Pred>
    void
    pump_until(Pred &&done, std::chrono::milliseconds budget = 5000ms) {
        const auto end = std::chrono::steady_clock::now() + budget;
        while (!done() && !closed && std::chrono::steady_clock::now() < end) {
            pump();
            if (!done())
                std::this_thread::sleep_for(1ms);
        }
    }

    [[nodiscard]] std::size_t
    responses() const {
        return whole_answers(received);
    }

    void
    close() {
        _sock.disconnect();
    }
};

/// Asks @p target on a TLS connection of its own: the answer.
std::string
secure_ask(std::uint16_t port, std::string const &target, std::string const &until) {
    SecureRawClient probe(port);
    probe.queue(get(target));
    probe.pump_until(
        [&] {
            const auto at = probe.received.find(until);
            return at != std::string::npos && probe.received.back() >= '0' && probe.received.back() <= '9';
        },
        1000ms);
    probe.close();
    return probe.received;
}

/// `/queue` over TLS, as queue_state() reads it, and whether the session's output waits for the socket.
struct SecureQueueState : QueueState {
    bool writing = false;
};
SecureQueueState
secure_queue_state(std::uint16_t port) {
    const auto        answer = secure_ask(port, "/queue", " writing ");
    SecureQueueState  state;
    const auto        at = answer.find("reading ");
    std::stringstream in(at == std::string::npos ? std::string() : answer.substr(at));
    std::string       word;
    int               reading = 1, writing = 0;
    in >> word >> reading >> word >> state.framed >> word >> state.read >> word >> writing;
    state.reading = reading != 0;
    state.writing = writing != 0;
    return state;
}

/// `/release-one` over TLS until a request is answered, as release_one(); @p client pumped between the asks, its
/// requests still to send going out meanwhile.
bool
secure_release_one(std::uint16_t port, SecureRawClient &client, std::chrono::milliseconds budget = 5000ms) {
    const auto end = std::chrono::steady_clock::now() + budget;
    do {
        if (secure_ask(port, "/release-one", "released ").find("released 1") != std::string::npos)
            return true;
        client.pump();
        std::this_thread::sleep_for(1ms);
    } while (std::chrono::steady_clock::now() < end);
    return false;
}

} // namespace pipelined_queue_test

// The hold over TLS: the uploads of UploadsPipelinedPastOneBodyBoundStopTheReadsUntilTheQueueDrains on an HTTPS server.
// The held request and the two uploads whose count passes the bound are framed, three requests, and the connection is
// read no more -- through the write passes of an answer larger than the socket takes too, the client reading none of it: a
// write pass over TLS watches readability for itself. Answered one by one, every upload is served whole and in order, the
// reads resuming as the queue drains.
TEST(HttpServerPipelinedQueue, OverTlsUploadsPipelinedPastOneBodyBoundStopTheReadsUntilTheQueueDrains) {
    ASSERT_TRUE(qb::http::test::certs_available());
    constexpr std::size_t kLimit = 64 * 1024, kBody = 32 * 1024, kUploads = 24;
    SecureQueueServer     server(kLimit, 4);
    ASSERT_NE(server.port, 0);
    const std::string upload =
        "POST /hold-up HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(kBody) + "\r\n\r\n" + std::string(kBody, 'u');
    std::string wire = get("/hold");
    for (std::size_t i = 0; i < kUploads; ++i)
        wire += upload;
    SecureRawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    pipelined.queue(wire);

    SecureQueueState held;
    const auto       end = std::chrono::steady_clock::now() + 5s;
    do {
        pipelined.pump();
        held = secure_queue_state(server.port);
    } while (held.reading && std::chrono::steady_clock::now() < end);
    EXPECT_FALSE(held.reading) << "the session read on past the queue's bound: " << held.framed << " requests framed, " << held.read
                               << " octets read";
    EXPECT_EQ(held.framed, 3u) << "the held request and the two uploads that pass the bound, and not one more";

    // The held request is answered with more than the socket takes, the client reading none of it: the session's write
    // passes leave output queued. Seen queued, the session is looked at once more 100 ms later.
    ASSERT_NE(secure_ask(server.port, "/release-big", "released ").find("released 1"), std::string::npos);
    auto       writing = secure_queue_state(server.port);
    const auto queued  = std::chrono::steady_clock::now() + 5s;
    while (!writing.writing && std::chrono::steady_clock::now() < queued)
        writing = secure_queue_state(server.port);
    ASSERT_TRUE(writing.writing) << "the case proves nothing: the socket took the answer whole";
    std::this_thread::sleep_for(100ms);
    writing = secure_queue_state(server.port);
    EXPECT_FALSE(writing.reading) << "a write pass that left output queued gave the reads back to a queue past its bound";
    EXPECT_EQ(writing.framed, held.framed) << "a paused session framed what it read during the writes of an answer";
    pipelined.pump_until([&] { return pipelined.responses() == 1; }, 20000ms);
    ASSERT_EQ(pipelined.responses(), 1u);
    const auto after = secure_queue_state(server.port);
    EXPECT_FALSE(after.reading) << "the writes of an answer gave the reads back to a queue past its bound";
    EXPECT_EQ(after.framed, held.framed);

    for (std::size_t answered = 1; answered <= kUploads && pipelined.responses() == answered; ++answered) {
        ASSERT_TRUE(secure_release_one(server.port, pipelined)) << "upload " << answered << " never reached its handler";
        pipelined.pump_until([&] { return pipelined.responses() > answered; });
    }
    pipelined.pump_until([&] { return pipelined.all_sent() && pipelined.responses() == kUploads + 1; });
    EXPECT_EQ(pipelined.responses(), kUploads + 1) << pipelined.received.substr(0, 512);
    const std::string got   = "got " + std::to_string(kBody);
    std::size_t       whole = 0;
    for (auto at = pipelined.received.find(got); at != std::string::npos; at = pipelined.received.find(got, at + 1))
        ++whole;
    EXPECT_EQ(whole, kUploads) << "an upload was not served whole";
    EXPECT_EQ(secure_queue_state(server.port).read, wire.size()) << "the reads did not resume once the queue drained";
    pipelined.close();
}
#endif
