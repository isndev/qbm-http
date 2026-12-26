/**
 * @file drain_question.h (qbm-http tests)
 * @brief What a session's end reads while a server's drain is pending (Huly QB-1284): the suites' door to the drain's
 *        question, a server run on the case's own thread, and the scenarios the HTTP/1.1 and HTTP/2 servers' suites
 *        share -- the two servers ask through one piece of code (qb::http::detail::drain_state), and are held to one
 *        behaviour.
 *
 * A suite gives its server type and a session type that counts the server's question and can answer it as a session
 * whose program switched it to a protocol of its own (the members `asked`, `questions` and `out` below), and a
 * function that binds and starts the server.
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/tcp/socket.h>
#include <qb/uuid.h>

#include <qbm/http/http.h>

// The door (declared by detail/drain.h, defined here, in the tests alone).
struct qb::http::detail::drain_test_peer {
    /// What the drain's question has read: the remembered ids it looked up, its walks of the table, their slots.
    template <typename Server>
    [[nodiscard]] static auto
    reads(Server const &server) {
        return server._drain._question_reads;
    }
    /// The sessions the server has yet to ask, in the order it asks them.
    template <typename Server>
    [[nodiscard]] static std::vector<qb::uuid>
    to_ask(Server const &server) {
        auto const &drain = server._drain;
        return {drain._took_part.begin() + static_cast<std::ptrdiff_t>(drain._first_to_ask), drain._took_part.end()};
    }
};

namespace qb::http::test {

/**
 * @brief A server with @p n sessions on the calling thread, whose table once held @p grown: each end is made, and
 *        what it read is read, one at a time.
 *
 * `Session::asked` counts the server's questions to any session, `session.questions` those to one, and
 * `session.out` makes a session answer as one that takes no part.
 */
template <typename Server, typename Session>
class DrainQuestionRun {
    struct loop_of_the_thread {
        loop_of_the_thread() {
            qb::io::async::init();
        }
    } _loop; // before the server: its watchers are this loop's

public:
    using session_type = Session;

    Server                                            server;
    std::vector<std::unique_ptr<qb::io::tcp::socket>> clients;
    std::vector<qb::uuid>                             ids; ///< ids[i] is the session of clients[i]
    std::vector<typename Session::transport_io_type>  extracted;
    std::optional<qb::http::drain_outcome>            outcome;
    int                                               reports = 0;
    bool                                              ready   = false; ///< the server listens and every client has its session

    template <typename Pred>
    static bool
    pump(Pred pred, std::chrono::milliseconds const limit = std::chrono::milliseconds(30000)) {
        const auto end = std::chrono::steady_clock::now() + limit;
        // Twenty passes at least, whatever the clock says: a stop of this thread as long as the limit ends no wait, and no
        // "still pending" window, on a loop that never ran.
        for (int pass = 0; !pred() && (pass < 20 || std::chrono::steady_clock::now() < end); ++pass)
            qb::io::async::run(EVRUN_NOWAIT);
        return pred();
    }

    /// @p listen binds the server and starts it; false when it could not.
    template <typename Listen>
    DrainQuestionRun(std::size_t const n, std::size_t const grown, Listen &&listen) {
        // The table as a server that once had @p grown sessions leaves it: grown, and holding none.
        std::vector<qb::uuid> once;
        for (std::size_t i = 0; i < grown; ++i)
            once.push_back(qb::generate_random_uuid());
        for (auto const &id : once)
            server.sessions().emplace(id, nullptr);
        for (auto const &id : once)
            server.sessions().erase(id);
        if (!listen(server)) {
            ADD_FAILURE() << "the server does not listen";
            return;
        }
        const auto port = server.transport().local_endpoint().port();
        for (std::size_t i = 0; i < n; ++i) {
            clients.push_back(std::make_unique<qb::io::tcp::socket>());
            if (clients.back()->connect_v4("127.0.0.1", port) != 0) {
                ADD_FAILURE() << "client " << i << " did not connect";
                return;
            }
            if (!pump([&] { return server.session_count() == i + 1; })) {
                ADD_FAILURE() << i + 1 << " sessions expected, " << server.session_count() << " registered";
                return;
            }
            for (auto const &[id, session] : server.sessions()) {
                if (std::find(ids.begin(), ids.end(), id) == ids.end())
                    ids.push_back(id);
            }
            if (ids.size() != i + 1) {
                ADD_FAILURE() << "client " << i << ": its session was not told from the others";
                return;
            }
        }
        ready = true;
    }
    DrainQuestionRun(DrainQuestionRun const &)            = delete;
    DrainQuestionRun &operator=(DrainQuestionRun const &) = delete;
    ~DrainQuestionRun() { // the sessions and the extracted transports go while the server is alive
        server.sessions().clear();
        extracted.clear();
    }

    /// The sessions' ids in the order a walk of the table reads them.
    [[nodiscard]] std::vector<qb::uuid>
    walk_order() {
        std::vector<qb::uuid> order;
        for (auto const &[id, session] : server.sessions())
            order.push_back(id);
        return order;
    }
    [[nodiscard]] Session &
    session(qb::uuid const &id) {
        return *server.session(id);
    }
    /// The drain begun, with thirty seconds to its deadline, and its first closes under way.
    [[nodiscard]] bool
    drain() {
        const bool begun = server.drain(std::chrono::seconds(30), [this](qb::http::drain_outcome const how) {
            outcome = how;
            ++reports;
        });
        (void) pump([] { return false; }, std::chrono::milliseconds(50));
        return begun;
    }
    /// The session @p id ends: its client closes, or -- @p by_extraction -- the case extracts it.
    [[nodiscard]] bool
    end(qb::uuid const &id, bool const by_extraction = false) {
        const auto at = static_cast<std::size_t>(std::find(ids.begin(), ids.end(), id) - ids.begin());
        if (at >= ids.size())
            return false;
        if (by_extraction) {
            auto [io, found] = server.extractSession(id);
            if (!found)
                return false;
            extracted.push_back(std::move(io));
        } else {
            clients[at]->close();
        }
        return pump([&] { return server.session(id) == nullptr; });
    }
};

/**
 * @brief Every session ends during the drain, in the order the server asks them or in the opposite one: no end reads
 *        a slot of the table -- which grew to @p grown entries --, each asks one session at most, the ids looked up are
 *        twice the sessions at most, and the drain is over once, at the last end.
 */
template <typename Run>
void
no_end_during_a_drain_reads_a_slot_of_the_table(Run &run, std::size_t const grown, bool const reversed, bool const by_extraction) {
    using peer    = qb::http::detail::drain_test_peer;
    using Session = typename Run::session_type;
    ASSERT_TRUE(run.ready);
    const auto n     = run.ids.size();
    const auto slots = run.server.sessions().bucket_count();
    ASSERT_GE(slots, grown) << "the case proves nothing: the table did not grow";
    ASSERT_TRUE(run.drain());
    ASSERT_FALSE(run.outcome.has_value()) << "the drain reported with " << run.server.session_count() << " sessions open";
    auto order = run.walk_order();
    ASSERT_EQ(order.size(), n);
    EXPECT_EQ(peer::to_ask(run.server), order) << "the sessions to ask are those that took part at the drain's walk, in its order";
    const auto begun = peer::reads(run.server);
    EXPECT_EQ(begun.walks, 1u) << "the drain's own walk";
    EXPECT_EQ(begun.slots, slots);
    if (reversed)
        std::reverse(order.begin(), order.end());

    std::uint64_t most_slots = 0;
    std::size_t   most_asked = 0;
    for (std::size_t i = 0; i < n; ++i) {
        Session::asked    = 0;
        const auto before = peer::reads(run.server);
        ASSERT_TRUE(run.end(order[i], by_extraction)) << "end " << i << " did not come";
        const auto read = peer::reads(run.server).slots - before.slots;
        if (read > most_slots)
            most_slots = read;
        if (Session::asked > most_asked)
            most_asked = Session::asked;
        if (i + 1 < n) {
            EXPECT_FALSE(run.outcome.has_value()) << "the drain reported before the last end, at end " << i;
        }
    }
    const auto ended = peer::reads(run.server);
    std::printf("          %zu ends on a table of %zu slots: %llu slot(s) read in all, %llu at one end at most; %llu id(s) looked up\n", n,
                static_cast<std::size_t>(slots), static_cast<unsigned long long>(ended.slots - begun.slots),
                static_cast<unsigned long long>(most_slots), static_cast<unsigned long long>(ended.looked_up - begun.looked_up));
    EXPECT_EQ(ended.slots - begun.slots, 0u) << "the ends read slots of the table";
    EXPECT_EQ(ended.walks, 1u) << "an end walked the table";
    EXPECT_LE(most_asked, 1u) << "one end asked more than one session";
    EXPECT_LE(ended.looked_up - begun.looked_up, 2 * n) << "an id was looked up more than once after its session left";
    ASSERT_TRUE(run.outcome.has_value()) << "no report at the last end";
    EXPECT_TRUE(*run.outcome == qb::http::drain_outcome::drained);
    EXPECT_EQ(run.reports, 1);
}

/**
 * @brief A session the server remembers stops taking part with no function of the server on the stack -- its program
 *        switches it to a protocol of its own --: it is asked, not believed, and dropped; the drain is over at the end
 *        of the last session that takes part, the silent one still registered. @p which is its place in the order
 *        the server asks in.
 */
template <typename Run>
void
a_session_that_stops_taking_part_silently_is_asked_and_dropped(Run &run, std::size_t const which) {
    using peer    = qb::http::detail::drain_test_peer;
    using Session = typename Run::session_type;
    ASSERT_TRUE(run.ready);
    const auto n = run.ids.size();
    ASSERT_TRUE(run.drain());
    ASSERT_FALSE(run.outcome.has_value());
    const auto order = run.walk_order();
    EXPECT_EQ(peer::to_ask(run.server), order);
    ASSERT_LT(which, n);
    const auto silent        = order[which];
    run.session(silent).out  = true;
    const auto asked_already = run.session(silent).questions;
    (void) run.pump([] { return false; }, std::chrono::milliseconds(50));
    EXPECT_FALSE(run.outcome.has_value()) << "no session ended";

    std::size_t left = n - 1;
    for (auto const &id : order) {
        if (id == silent)
            continue;
        Session::asked = 0;
        ASSERT_TRUE(run.end(id));
        --left;
        EXPECT_LE(Session::asked, 2u) << "an end asked more than the silent session and the next";
        if (left != 0) {
            EXPECT_FALSE(run.outcome.has_value()) << "the drain reported with " << left << " session(s) that take part";
        }
    }
    ASSERT_TRUE(run.outcome.has_value()) << "the session that stopped taking part is still waited for";
    EXPECT_TRUE(*run.outcome == qb::http::drain_outcome::drained);
    EXPECT_EQ(run.reports, 1);
    EXPECT_EQ(run.server.session_count(), 1u) << "the silent session is the one left";
    EXPECT_LE(run.session(silent).questions - asked_already, 2u) << "once where it is dropped, once by the walk that finds none";
    const auto read = peer::reads(run.server);
    EXPECT_EQ(read.walks, 2u) << "the drain's walk, and the one that finds none";
    EXPECT_LE(read.looked_up, 2 * n);
}

/**
 * @brief A session that takes no part when the drain begins starts to, with no function of the server on the stack:
 *        when the sessions remembered have left, the table is walked again, the walk finds it, and the drain is not
 *        over until it ends. @p which is its place in the order a walk of the table reads the sessions in.
 */
template <typename Run>
void
a_session_that_begins_to_take_part_after_the_walk_is_found(Run &run, std::size_t const which) {
    using peer = qb::http::detail::drain_test_peer;
    ASSERT_TRUE(run.ready);
    const auto n     = run.ids.size();
    const auto order = run.walk_order();
    ASSERT_LT(which, n);
    const auto late       = order[which];
    run.session(late).out = true;
    ASSERT_TRUE(run.drain());
    ASSERT_FALSE(run.outcome.has_value());
    auto others = order;
    others.erase(others.begin() + static_cast<std::ptrdiff_t>(which));
    EXPECT_EQ(peer::to_ask(run.server), others) << "the sessions that took part when the drain began";
    run.session(late).out = false;
    (void) run.pump([] { return false; }, std::chrono::milliseconds(50));

    for (auto const &id : others) {
        ASSERT_TRUE(run.end(id));
        EXPECT_FALSE(run.outcome.has_value()) << "the drain reported with a session that takes part";
    }
    EXPECT_EQ(peer::to_ask(run.server), (std::vector<qb::uuid>{late})) << "the walk at the last remembered session's end did not find it";
    EXPECT_EQ(peer::reads(run.server).walks, 2u) << "the drain's walk, and the one when none remembered was left";
    EXPECT_EQ(run.reports, 0);
    ASSERT_TRUE(run.end(late));
    ASSERT_TRUE(run.outcome.has_value()) << "no report at the last end";
    EXPECT_TRUE(*run.outcome == qb::http::drain_outcome::drained);
    EXPECT_EQ(run.reports, 1);
    EXPECT_EQ(peer::reads(run.server).walks, 2u) << "the last end walked a table that holds nothing";
}

} // namespace qb::http::test
