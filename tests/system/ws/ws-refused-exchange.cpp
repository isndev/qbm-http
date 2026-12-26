/**
 * @file qbm/http/tests/system/ws/ws-refused-exchange.cpp
 * @brief A WebSocket connection with an allocation refused, on the module's own clients and servers: the program goes on, the
 *        one who connected hears how it ended, and its next connection is served (Huly QB-1284).
 *
 * A client connects, sends a text once it is connected, closes once its echo is there, and hears the end; its server, on the
 * same loop, greets it with its upgrade -- a frame that comes with the 101, and waits until "connected" is said -- and sends
 * the text back. Each allocation made from connect() to that end -- the connector's, the handshake's, the frames', the
 * coroutines', the client's and the server's alike -- is refused in turn, once; then the same client connects again, and the
 * whole of it is said, in order. Three clients, by callback, by callbacks that run the loop under "connected", and by
 * coroutine, against two servers, by callback and by coroutine. Nobody waits for a deadline: what cannot go on ends when its
 * memory is refused.
 *
 * The connection has a loop used already, or a thread of its own, whose loop and pool of coroutine frames are new: what a warm
 * one serves itself is asked for there. It is the client's first, or it takes the place of one still up. And a server that ends
 * the connection in the place of an answer to the upgrade is told of all the same.
 *
 * The binary replaces the global operator new, so it shares its binary with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>

#include <qbm/http/ws/coro.h>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

namespace ws_refused_exchange_test {

using namespace std::chrono_literals;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;

/// The program's own code is granted what it asks for, and the count goes on after it.
class Granted {
    std::size_t const _kept = std::exchange(t_fail_in, 0);

public:
    Granted() = default;
    ~Granted() {
        t_fail_in = _kept;
    }
    Granted(Granted const &)            = delete;
    Granted &operator=(Granted const &) = delete;
};

/// Past the first 4 KiB of a pipe, and of a frame.
std::string const kText(20000, 't');
std::string const kGreeting(100, 'g');

inline qb::http::ws::MessageText
text_of(std::string const &what) {
    qb::http::ws::MessageText text;
    text << what;
    return text;
}

struct ByCallback {
    class Server;
    class Session : public qb::io::use<Session>::tcp::client<Server> {
    public:
        using Protocol    = qb::http::protocol<Session>;
        using WS_Protocol = qb::http::ws::protocol<Session>;
        explicit Session(IOServer &server)
            : client(server) {}
        void
        on(Protocol::request &&request) {
            if (this->switch_protocol<WS_Protocol>(*this, request))
                *this << text_of(kGreeting);
            else
                disconnect();
        }
        void
        on(WS_Protocol::message &&event) {
            *this << event.ws;
        }
    };
    class Server : public qb::io::use<Server>::tcp::server<Session> {
    public:
        void
        on(IOSession &) {}
    };
};

struct ByCoroutine {
    class Server;
    class Session : public qb::http::ws::coro_session<Session, Server> {
    public:
        using base = qb::http::ws::coro_session<Session, Server>;
        using base::base;
        qb::io::async::task<void>
        run() {
            *this << text_of(kGreeting);
            for (;;) {
                auto const frame = co_await this->next_frame();
                if (frame.kind != qb::http::ws::IncomingFrame::Kind::Message)
                    co_return;
                *this << text_of(frame.payload);
            }
        }
    };
    class Server : public qb::io::use<Server>::tcp::server<Session> {
    public:
        void
        on(IOSession &) {}
    };
};

/// A server that ends the connection in the place of an answer to the upgrade.
struct ByNoAnswer {
    class Server;
    class Session : public qb::io::use<Session>::tcp::client<Server> {
    public:
        using Protocol = qb::http::protocol<Session>;
        explicit Session(IOServer &server)
            : client(server) {}
        void
        on(Protocol::request &&) {
            disconnect();
        }
    };
    class Server : public qb::io::use<Server>::tcp::server<Session> {
    public:
        void
        on(IOSession &) {}
    };
};

/// What the one who connected heard, in order.
struct Heard {
    std::vector<std::string> said;
    std::string              text;
    bool                     threw = false; ///< by connect() itself, or in the program's own coroutine
    bool                     ended = false;
    bool                     rests = false; ///< the connection is left up once its greeting is there

    void
    say(char const *what) {
        const Granted granted;
        said.emplace_back(what);
    }
};

/// The client by callback: a text sent under "connected", the connection closed under its echo. @p Pumps: its "connected"
/// runs the loop until the connection has ended, and hears everything else from in there.
template <bool Pumps>
struct CallbackClientT {
    qb::http::ws::client   client;
    std::shared_ptr<Heard> heard;

    CallbackClientT() {
        client.on_connected([this](auto &) {
            heard->say("connected");
            if (heard->rests)
                return;
            asks([this] { client << text_of(kText); });
            if constexpr (Pumps)
                for (int turn = 0; turn < 200 && !heard->ended; ++turn)
                    qb::io::async::run(EVRUN_NOWAIT);
        });
        client.on_message([this](auto &event) {
            if (std::string_view(event.data, event.size) == kGreeting) {
                heard->say("greeting");
                heard->ended = heard->rests;
                return;
            }
            {
                const Granted granted;
                heard->text.assign(event.data, event.size);
            }
            heard->say("message");
            asks([this] { client.close(); });
        });
        client.on_closed([this](auto &) { heard->say("closed"); });
        client.on_error([this](auto &) {
            heard->say("error");
            heard->ended = true;
        });
        client.on_disconnected([this](auto &) {
            heard->say("disconnected");
            heard->ended = true;
        });
    }

    /// What the program asks for from its callbacks: refused, it ends the connection itself.
    template <typename Ask>
    void
    asks(Ask const &ask) {
        try {
            ask();
        } catch (std::bad_alloc const &) {
            heard->say("its own call threw");
            client.disconnect();
        }
    }

    void
    connect(qb::io::uri const &server, std::size_t const nth) {
        t_fired   = false;
        t_fail_in = nth;
        try {
            client.connect(server);
        } catch (std::bad_alloc const &) {
            heard->threw = heard->ended = true;
        }
    }

    static std::vector<std::string>
    whole() {
        return {"connected", "greeting", "message", "closed", "disconnected"};
    }
};
using CallbackClient = CallbackClientT<false>;
using PumpingClient  = CallbackClientT<true>;

/// The client by coroutine: the same, in one coroutine.
struct CoroutineClient {
    qb::http::ws::coro_client<> client;
    std::shared_ptr<Heard>      heard;

    static qb::io::async::task<void>
    all_of_it(CoroutineClient &self, std::shared_ptr<Heard> heard, qb::io::uri server, std::size_t const nth) {
        t_fired   = false;
        t_fail_in = nth;
        try {
            auto const up = co_await self.client.connect(server);
            heard->say(up.ok ? "connected" : "error");
            if (up.ok) {
                if (!heard->rests)
                    self.client << text_of(kText);
                auto frame = co_await self.client.receive();
                if (frame.kind == qb::http::ws::IncomingFrame::Kind::Message && frame.payload == kGreeting) {
                    heard->say("greeting");
                    if (heard->rests) {
                        heard->ended = true;
                        co_return;
                    }
                    frame = co_await self.client.receive();
                }
                if (frame.kind == qb::http::ws::IncomingFrame::Kind::Message) {
                    {
                        const Granted granted;
                        heard->text = frame.payload;
                    }
                    heard->say("message");
                    auto const end = co_await self.client.close_async();
                    heard->say(end.ok && end.clean ? "closed" : "disconnected");
                } else {
                    heard->say("disconnected");
                }
            }
        } catch (std::bad_alloc const &) {
            heard->threw = true;
        }
        t_fail_in = 0;
        self.client.disconnect();
        heard->ended = true;
    }

    void
    connect(qb::io::uri const &server, std::size_t const nth) {
        qb::io::async::coro_scheduler().spawn(all_of_it(*this, heard, server, nth));
    }

    static std::vector<std::string>
    whole() {
        return {"connected", "greeting", "message", "closed"};
    }
};

template <typename ServerKind, typename ClientKind>
struct Pair {
    using Kind   = ServerKind;
    using Client = ClientKind;
};

template <typename PairT>
class WsRefusedExchange : public ::testing::Test {
protected:
    using Server = typename PairT::Kind::Server;
    using Client = typename PairT::Client;

    std::unique_ptr<Server> server;
    qb::io::uri             origin;
    int                     refused = 0, whole = 0, threw = 0;

    /// The server, on the loop of the thread that calls it, which calls close() too.
    void
    open() {
        qb::io::async::init();
        server = std::make_unique<Server>();
        ASSERT_EQ(server->transport().listen_v4(0, "127.0.0.1"), 0) << qb::io::socket::strerror(qb::io::socket::get_last_errno());
        origin = qb::io::uri("ws://127.0.0.1:" + std::to_string(server->transport().local_endpoint().port()) + "/");
        server->start();
    }
    void
    close() {
        server.reset();
        turns(20);
    }
    void
    SetUp() override {
        open();
    }
    void
    TearDown() override {
        close();
    }

    static void
    turns(int count) {
        while (count--)
            qb::io::async::run(EVRUN_NOWAIT);
    }

    /// One connection of @p client, from its connect() to its end, or to its greeting when it is left up.
    std::shared_ptr<Heard>
    connects(Client &client, std::size_t const nth, bool const rests = false) {
        auto heard   = std::make_shared<Heard>();
        heard->rests = rests;
        client.heard = heard;
        client.connect(origin, nth);
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!heard->ended && std::chrono::steady_clock::now() < deadline)
            if (!qb::io::async::run(EVRUN_NOWAIT))
                std::this_thread::sleep_for(1ms);
        turns(3); // what would be said once more is said here
        t_fail_in = 0;
        EXPECT_TRUE(heard->ended) << "nobody told the one who connected how it ended; it heard: " << ::testing::PrintToString(heard->said);
        return heard;
    }

    /// Whatever was refused: nothing said twice, nothing before "connected" but an error, a text whole.
    static void
    sound(Heard const &heard) {
        SCOPED_TRACE("heard: " + ::testing::PrintToString(heard.said));
        for (auto const &what : heard.said)
            EXPECT_EQ(std::count(heard.said.begin(), heard.said.end(), what), 1) << what;
        const auto at = [&](char const *what) {
            return std::find(heard.said.begin(), heard.said.end(), what) - heard.said.begin();
        };
        const auto end = std::ptrdiff_t(heard.said.size());
        if (at("greeting") != end) {
            EXPECT_LT(at("connected"), at("greeting"));
        }
        if (at("message") != end) {
            EXPECT_LT(at("greeting"), at("message"));
            EXPECT_TRUE(heard.text == kText) << "part of a text: " << heard.text.size();
        }
        if (at("closed") != end) {
            EXPECT_LT(at("connected"), at("closed"));
        }
    }

    /// One connection of a client with its @p nth allocation refused, and the next one with none; returns whether one was.
    /// @p replaces: the connection takes the place of one that is up.
    bool
    goes_on(std::size_t const nth, bool const replaces = false) {
        auto client = std::make_unique<Client>();
        if (replaces) {
            EXPECT_EQ(connects(*client, 0, true)->said, (std::vector<std::string>{"connected", "greeting"}));
        }
        const auto heard = connects(*client, nth);
        const bool fired = t_fired;
        sound(*heard);
        const auto again = connects(*client, 0);
        EXPECT_EQ(again->said, Client::whole()) << "the connection after it";
        EXPECT_TRUE(again->text == kText);
        client.reset();
        if (!fired) {
            EXPECT_EQ(heard->said, Client::whole());
            return false;
        }
        ++refused;
        threw += heard->threw;
        whole += heard->said == Client::whole();
        return true;
    }

    /// Each allocation of one connection refused in turn, by @p one: goes_on(), on the loop it is given.
    template <typename One>
    void
    each_refused(One const &one) {
        for (std::size_t nth = 1;; ++nth) {
            SCOPED_TRACE("allocation " + std::to_string(nth));
            ASSERT_LT(nth, 5000u) << "no end to the allocations of one connection";
            if (!one(nth) || this->HasFailure())
                break;
        }
        std::cout << "[refused in turn] " << refused << ": " << threw << " by the program's own call, " << whole << " told all the same"
                  << std::endl;
        EXPECT_GT(refused, 0);
    }
};

using Pairs = ::testing::Types<Pair<ByCallback, CallbackClient>, Pair<ByCallback, PumpingClient>, Pair<ByCallback, CoroutineClient>,
                               Pair<ByCoroutine, CallbackClient>, Pair<ByCoroutine, PumpingClient>, Pair<ByCoroutine, CoroutineClient>>;
struct Names {
    template <typename PairT>
    static std::string
    GetName(int) {
        using Client = typename PairT::Client;
        return std::string(std::is_same_v<Client, CallbackClient>  ? "Callback"
                           : std::is_same_v<Client, PumpingClient> ? "Pumping"
                                                                   : "Coroutine")
               + "ClientOf" + (std::is_same_v<typename PairT::Kind, ByCallback> ? "Callback" : "Coroutine") + "Server";
    }
};
TYPED_TEST_SUITE(WsRefusedExchange, Pairs, Names);

} // namespace ws_refused_exchange_test

bool
qb::test::global_allocation::admit([[maybe_unused]] std::size_t bytes) noexcept {
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL != 0
    // MSVC's debug library asks for a proxy in moves that are noexcept: granted, and any other request of its size with
    // it -- in that library's build alone; every other build refuses each request, that host's release one included.
    if (bytes == sizeof(std::_Container_proxy))
        return true;
#endif
    using namespace ws_refused_exchange_test;
    return t_fail_in == 0 || --t_fail_in != 0 || (t_fired = true, false);
}

using namespace ws_refused_exchange_test;

TYPED_TEST(WsRefusedExchange, FromConnectToTheEndEachAllocationRefused) {
    this->each_refused([&](std::size_t const nth) { return this->goes_on(nth); });
}

TYPED_TEST(WsRefusedExchange, OnAThreadOfItsOwnEachAllocationRefused) {
    this->close();
    this->each_refused([&](std::size_t const nth) {
        bool one = false;
        std::thread([&] {
            this->open();
            one = this->goes_on(nth);
            this->close();
        }).join();
        return one;
    });
}

TYPED_TEST(WsRefusedExchange, InThePlaceOfAConnectionThatIsUpEachAllocationRefused) {
    this->each_refused([&](std::size_t const nth) { return this->goes_on(nth, true); });
}

// The connection ends before the upgrade is answered: the error, and its end, are said from the loop's queue, or from the
// client's timer when there is no memory for a place in it.
using WsRefusedUpgrade = WsRefusedExchange<Pair<ByNoAnswer, CallbackClient>>;
TEST_F(WsRefusedUpgrade, IsToldEachAllocationRefused) {
    auto const hears = [this](std::size_t const nth) {
        CallbackClient client;
        auto           heard = connects(client, nth);
        for (auto const until = std::chrono::steady_clock::now() + 20ms; std::chrono::steady_clock::now() < until;)
            qb::io::async::run(EVRUN_NOWAIT); // what the timer says is said here
        return heard;
    };
    auto const all = hears(0)->said;
    EXPECT_EQ(std::count(all.begin(), all.end(), "error"), 1) << ::testing::PrintToString(all);
    int refused = 0;
    for (std::size_t nth = 1;; ++nth) {
        SCOPED_TRACE("allocation " + std::to_string(nth));
        ASSERT_LT(nth, 5000u);
        auto const heard = hears(nth);
        if (!t_fired) {
            EXPECT_EQ(heard->said, all);
            break;
        }
        ++refused;
        sound(*heard);
        EXPECT_EQ(std::count(heard->said.begin(), heard->said.end(), "error"), heard->threw ? 0 : 1) << ::testing::PrintToString(heard->said);
        if (HasFailure())
            break;
    }
    EXPECT_GT(refused, 0);
}
