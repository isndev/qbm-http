/**
 * @file qbm/http/tests/shared/context_server.h
 * @brief The module's three servers on the test's own loop, for a case about the context a route keeps (Huly QB-1284).
 *
 * Each kit names the server, its session, the module's own client, and what its protocol offers a program to take a
 * context from its session, or to end the connection.
 *
 * Header-only, test-only. Contains no TEST()/main().
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>

#include <gtest/gtest.h>

#include "./loopback_server.h"
#include "./ssl_test_resource.h"

#include <qbm/http/1.1/client.h>
#include <qbm/http/2/client.h>
#include <qbm/http/2/http2.h>
#include <qbm/http/http.h>
#if defined(QBM_HTTP_HAS_HTTP3)
#include <qbm/http/3/client.h>
#include <qbm/http/3/http3.h>
#endif

namespace qb::http::test::context_server {

using namespace std::chrono_literals;
template <typename Done>
[[nodiscard]] bool
pump(Done const &done, std::chrono::milliseconds const budget = 5s) {
    for (const auto end = std::chrono::steady_clock::now() + budget; !done();) {
        if (std::chrono::steady_clock::now() >= end)
            return false;
        if (!qb::io::async::run(EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

struct Http1 {
    struct Server;
    struct Session : qb::http::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http::use<Server>::server<Session> {};
    using Client = qb::http1::Client;

    template <typename Program>
    static std::string
    listen(Program &server) {
        const auto origin = "http://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin)));
        server.start();
        return origin;
    }
    /// What a program has to take a context from its session: the transport leaves for another owner.
    template <typename Program, typename Its>
    static void
    let_go(Program &server, Its &session, std::uint64_t) {
        static_cast<void>(server.extractSession(session.id()));
    }
    template <typename Program, typename Its>
    static void
    disconnect(Program &, Its &session) {
        session.disconnect();
    }
};

struct Http2 {
    struct Server;
    struct Session : qb::http2::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http2::use<Server>::server<Session> {};
    using Client = qb::http2::Client;

    template <typename Program>
    static std::string
    listen(Program &server) {
        const auto origin = "https://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        server.start();
        return origin;
    }
    template <typename Program, typename Its>
    static void
    let_go(Program &, Its &session, std::uint64_t const stream) {
        static_cast<void>(session.reset_stream(static_cast<std::uint32_t>(stream)));
    }
    template <typename Program, typename Its>
    static void
    disconnect(Program &, Its &session) {
        session.disconnect();
    }
};

/// Servers whose session classes answer the hand-over of their connection themselves, in place of the module's sessions.
struct Http1OwnHandover : Http1 {
    static constexpr const char *name = "Http1OwnHandover";
    struct Server;
    struct Session : qb::http::use<Session>::session<Server> {
        bool told = false;
        explicit Session(Server &server)
            : session(server) {}
        void
        on(qb::io::async::event::extracted &&) {
            told = true;
        }
    };
    struct Server : qb::http::use<Server>::server<Session> {};
};
struct Http2OwnHandover : Http2 {
    static constexpr const char *name = "Http2OwnHandover";
    struct Server;
    struct Session : qb::http2::use<Session>::session<Server> {
        bool told = false;
        explicit Session(Server &server)
            : session(server) {}
        void
        on(qb::io::async::event::extracted &&) {
            told = true;
        }
    };
    struct Server : qb::http2::use<Server>::server<Session> {};
};

/// The HTTP/2 server, met by a client that speaks HTTP/1.1 alone.
struct Http1OnHttp2 : Http2 {
    using Client = qb::http1::Client;
};

#if defined(QBM_HTTP_HAS_HTTP3)
struct Http3 {
    struct Server;
    struct Session : qb::http3::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http3::use<Server>::server<Session> {};
    using Client = qb::http3::Client;

    static std::string
    listen(Server &server) {
        const auto origin = "https://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_udp_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        return origin;
    }
    static void
    let_go(Server &, Session &session, std::uint64_t) {
        session.cancel_context("the program's");
    }
    static void
    disconnect(Server &server, Session &session) {
        server.close_connection(session.connection_id());
    }
};
#endif

struct Names {
    template <typename Protocol>
    static std::string
    GetName(int) {
        if constexpr (requires { Protocol::name; })
            return Protocol::name;
        else
            return std::is_same_v<Protocol, Http1>          ? "Http1"
                   : std::is_same_v<Protocol, Http2>        ? "Http2"
                   : std::is_same_v<Protocol, Http1OnHttp2> ? "Http1OnHttp2"
                                                            : "Http3";
    }
};
#if defined(QBM_HTTP_HAS_HTTP3)
using Protocols = ::testing::Types<Http1, Http2, Http3>;
#else
using Protocols = ::testing::Types<Http1, Http2>;
#endif

} // namespace qb::http::test::context_server
