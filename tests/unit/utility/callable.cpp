/**
 * @file qbm/http/tests/unit/utility/callable.cpp
 * @brief The places the module keeps the program's callables in, and the order it ends them in (Huly QB-1284).
 *
 * What a callable holds ends with it, and a standard library may copy a small closure as it moves the function that holds
 * it, or end the one it moved from: each is the program's code, which may use the very list, slot or place it stands in.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <qbm/http/detail/callable.h>

namespace callable_test {

using Fn     = std::function<void()>;
using List   = qb::http::detail::callable_list<Fn>;
using Slot   = qb::http::detail::callable_slot<Fn>;
using Place  = qb::http::detail::callable_place<Fn>;
using Copies = qb::http::detail::callable_copies<Fn>;
using qb::http::detail::destruction_answers;
using Trace = std::vector<std::string>;

/// Runs @ref act once, as it ends: held by a closure through a shared pointer, whatever copies it.
struct AtItsEnd {
    std::function<void()> act;
    explicit AtItsEnd(std::function<void()> what)
        : act(std::move(what)) {}
    AtItsEnd(AtItsEnd const &)            = delete;
    AtItsEnd &operator=(AtItsEnd const &) = delete;
    ~AtItsEnd() {
        act();
    }
};

struct Traced {
    Trace trace;

    [[nodiscard]] Fn
    says(std::string const &what) {
        return [this, what = what] {
            trace.push_back(what);
        };
    }
    /// Says @p what called and @p what "ends" as its closure does.
    [[nodiscard]] Fn
    ends_too(std::string const &what) {
        return [this, what = what, held = std::make_shared<AtItsEnd>([this, what = what] { trace.push_back(what + " ends"); })] {
            trace.push_back(what);
        };
    }
};

[[nodiscard]] inline Trace
heard(List const &list, Trace &trace) {
    trace.clear();
    list.each([](Fn const &fn) { fn(); });
    return std::exchange(trace, {});
}

/// What the copies and the ends of a closure held by value do: the program acts at the n-th.
struct Events {
    int                   seen  = 0;
    int                   at    = 0;
    int                   alive = 0;
    std::function<void()> act;

    void
    one() {
        if (++seen == at)
            std::exchange(act, nullptr)();
    }
};
struct Held {
    Events *events;
    explicit Held(Events *of) noexcept
        : events(of) {
        ++events->alive;
    }
    Held(Held const &other) noexcept
        : Held(other.events) {
        events->one();
    }
    Held &operator=(Held const &) = delete;
    ~Held() {
        --events->alive;
        events->one();
    }
};
/// Its copy may throw, its move and its end say nothing.
struct ThrowsAsItIsCopied {
    Events *events;
    explicit ThrowsAsItIsCopied(Events *of) noexcept
        : events(of) {
        ++events->alive;
    }
    ThrowsAsItIsCopied(ThrowsAsItIsCopied const &other)
        : events(other.events) {
        events->one();
        ++events->alive;
    }
    ThrowsAsItIsCopied(ThrowsAsItIsCopied &&other) noexcept
        : events(other.events) {
        ++events->alive;
    }
    ThrowsAsItIsCopied &operator=(ThrowsAsItIsCopied const &) = delete;
    ~ThrowsAsItIsCopied() {
        --events->alive;
    }
};
/// Small enough to stand inside a std::function.
struct Small {
    Held   held;
    Trace *trace;
    void
    operator()() const {
        trace->push_back("outer");
    }
};

} // namespace callable_test

using namespace callable_test;

TEST(CallableList, TakesOneOutWhereverItStandsAndGrowsBehindTheLast) {
    for (const std::size_t which : {0u, 1u, 2u}) {
        SCOPED_TRACE(which);
        Traced                    of;
        List                      list;
        std::vector<List::node *> nodes;
        for (const char *name : {"a", "b", "c"})
            nodes.push_back(list.push_back(of.ends_too(name)));

        auto taken = list.take(nodes[which]);
        ASSERT_EQ(taken.get(), nodes[which]);
        EXPECT_TRUE(of.trace.empty()) << "taking one out ends nothing";
        EXPECT_EQ(list.take(taken.get()), nullptr) << "it is no longer here";
        static_cast<void>(list.push_back(of.says("d")));

        Trace left{"a", "b", "c", "d"};
        left.erase(left.begin() + static_cast<std::ptrdiff_t>(which));
        EXPECT_EQ(heard(list, of.trace), left);
        taken->callable();
        taken.reset();
        EXPECT_EQ(of.trace, (Trace{Trace{"a", "b", "c"}[which], Trace{"a", "b", "c"}[which] + " ends"}));
    }
}

TEST(CallableList, TakesItsOnlyOneOut) {
    Traced      of;
    List        list;
    auto *const only = list.push_back(of.says("a"));
    EXPECT_EQ(list.take(only).get() != nullptr, true);
    EXPECT_TRUE(list.empty());
    static_cast<void>(list.push_back(of.says("b")));
    EXPECT_EQ(heard(list, of.trace), (Trace{"b"}));
}

TEST(CallableList, TakesTheFirstOneOutUntilNoneIsLeft) {
    Traced of;
    List   list;
    EXPECT_EQ(list.take_first(), nullptr);
    static_cast<void>(list.push_back(of.says("a")));
    static_cast<void>(list.push_back(of.says("b")));
    list.take_first()->callable();
    list.take_first()->callable();
    EXPECT_EQ(std::exchange(of.trace, {}), (Trace{"a", "b"}));
    EXPECT_TRUE(list.empty());
    static_cast<void>(list.push_back(of.says("c")));
    EXPECT_EQ(heard(list, of.trace), (Trace{"c"}));
}

TEST(CallableList, SplicesAnotherBehindItAndGrowsBehindBoth) {
    for (const int ours : {0, 1, 2}) {
        for (const int theirs : {0, 1, 2}) {
            SCOPED_TRACE(std::to_string(ours) + " and " + std::to_string(theirs));
            Traced of;
            List   list, other;
            Trace  expected;
            for (int i = 0; i < ours; ++i)
                static_cast<void>(list.push_back(of.ends_too(expected.emplace_back("ours " + std::to_string(i)))));
            for (int i = 0; i < theirs; ++i)
                static_cast<void>(other.push_back(of.ends_too(expected.emplace_back("theirs " + std::to_string(i)))));

            list.splice_back(std::move(other));
            EXPECT_TRUE(of.trace.empty()) << "nothing runs, nothing ends";
            EXPECT_TRUE(other.empty()); // NOLINT(bugprone-use-after-move): it is an empty list, which grows on its own
            static_cast<void>(other.push_back(of.says("other")));
            static_cast<void>(list.push_back(of.says(expected.emplace_back("behind"))));
            EXPECT_EQ(heard(list, of.trace), expected);
            EXPECT_EQ(heard(other, of.trace), (Trace{"other"}));
        }
    }
}

TEST(CallableList, TakenWholeItIsEmptyAndGrows) {
    Traced of;
    List   list;
    static_cast<void>(list.push_back(of.says("a")));
    static_cast<void>(list.push_back(of.says("b")));
    const auto all = list.take_all();
    EXPECT_TRUE(list.empty());
    static_cast<void>(list.push_back(of.says("c")));
    EXPECT_EQ(heard(all, of.trace), (Trace{"a", "b"}));
    EXPECT_EQ(heard(list, of.trace), (Trace{"c"}));
}

TEST(CallableList, ClearedItEndsWhatTheirEndsAdd) {
    Traced of;
    List   list;
    static_cast<void>(list.push_back([held = std::make_shared<AtItsEnd>([&] {
                                          of.trace.emplace_back("a ends");
                                          static_cast<void>(list.push_back(of.ends_too("added")));
                                      })] {}));
    static_cast<void>(list.push_back(of.ends_too("b")));
    list.clear();
    EXPECT_TRUE(list.empty());
    EXPECT_EQ(of.trace, (Trace{"a ends", "b ends", "added ends"}));
}

TEST(CallableList, OneAddedDuringAVisitIsHeardFromTheNext) {
    Traced of;
    List   list;
    static_cast<void>(list.push_back([&] {
        of.trace.emplace_back("a");
        static_cast<void>(list.push_back(of.says("added")));
    }));
    list.each([](Fn const &fn) { fn(); });
    EXPECT_EQ(of.trace, (Trace{"a"}));
}

TEST(CallableCopies, AreTheOnesOfTheListInItsOrderAndEndWithTheirPlace) {
    Events events;
    Trace  trace;
    List   list;
    for (int i = 0; i != 3; ++i)
        static_cast<void>(list.push_back(Small{Held(&events), &trace}));
    static_cast<void>(list.push_back([&] { trace.emplace_back("last"); }));
    ASSERT_EQ(events.alive, 3);
    {
        Copies copies;
        EXPECT_EQ(copies.begin(), copies.end());
        copies.copy(list);
        EXPECT_EQ(events.alive, 6);
        for (auto const &fn : copies)
            fn();
        EXPECT_EQ(trace, (Trace{"outer", "outer", "outer", "last"}));
    }
    EXPECT_EQ(events.alive, 3) << "the list keeps its own";
}

TEST(CallableCopies, OneThatThrowsLeavesThoseBeforeItAndEachEndsOnce) {
    Events events;
    Trace  trace;
    List   list;
    for (int i = 0; i != 3; ++i)
        static_cast<void>(list.push_back([held = ThrowsAsItIsCopied(&events), &trace] { trace.emplace_back("called"); }));
    ASSERT_EQ(events.alive, 3);
    {
        Copies copies;
        events.at  = events.seen + 2;
        events.act = [] {
            throw std::runtime_error("the second copy");
        };
        EXPECT_THROW(copies.copy(list), std::runtime_error);
        EXPECT_EQ(events.alive, 4) << "the first copy";
        for (auto const &fn : copies)
            fn();
        EXPECT_EQ(trace, (Trace{"called"}));
    }
    EXPECT_EQ(events.alive, 3);
}

TEST(CallableSlot, SetFromInsideItsOwnCallTheOneReplacedEndsOnceItHasReturned) {
    Traced of;
    Slot   slot;
    EXPECT_FALSE(slot);
    slot.set([&, held = std::make_shared<AtItsEnd>([&] { of.trace.emplace_back("ends"); })] {
        slot.set(of.says("the next"));
        slot(); // the latest set, already
        slot.set(of.says("the last"));
        of.trace.emplace_back(held ? "returns" : "gone");
    });
    ASSERT_TRUE(slot);
    slot();
    EXPECT_EQ(std::exchange(of.trace, {}), (Trace{"the next", "returns", "ends"}));
    slot();
    EXPECT_EQ(of.trace, (Trace{"the last"}));
}

TEST(CallableSlot, LeftEmptyFromInsideItsOwnCall) {
    Traced of;
    Slot   slot;
    slot.set([&, held = std::make_shared<int>(7)] {
        slot.set(nullptr);
        of.trace.push_back(std::to_string(*held));
    });
    slot();
    EXPECT_FALSE(slot);
    EXPECT_EQ(of.trace, (Trace{"7"}));
}

TEST(CallableSlot, TheOneSetByTheEndOfTheOneReplacedIsKept) {
    Traced of;
    Slot   slot;
    slot.set([held = std::make_shared<AtItsEnd>([&] { slot.set(of.says("set by the end")); })] {});
    slot.set(of.says("replaces"));
    slot();
    EXPECT_EQ(of.trace, (Trace{"set by the end"}));
}

/// Sets a small closure in a holder, another set being made at each event of the first in its turn: @p call calls what the
/// holder has, if any.
template <typename Holder, typename Call>
void
one_set_from_every_event_of_another(bool const replaces, Call const &call) {
    for (int at = 1; at < 100; ++at) {
        SCOPED_TRACE("event " + std::to_string(at));
        Events events; // it outlives what holds the closures
        Trace  trace;
        bool   acted = false;
        {
            Holder holder;
            if (replaces)
                holder.set([&trace] { trace.emplace_back("replaced"); });
            Fn outer   = Small{Held(&events), &trace};
            events.act = [&] {
                acted = true;
                call(holder); // whatever it has then: called whole, or not at all
                trace.clear();
                holder.set([&trace] { trace.emplace_back("inner"); });
                call(holder);
                EXPECT_EQ(std::exchange(trace, {}), (Trace{"inner"})) << "the latest set, already";
            };
            events.seen = 0;
            events.at   = at;
            holder.set(std::move(outer));
            events.at = 0;
            call(holder);
            EXPECT_EQ(trace, (Trace{acted ? "inner" : "outer"}));
        }
        EXPECT_EQ(events.alive, 0) << "each closure ends";
        if (!acted)
            return;
    }
    ADD_FAILURE() << "no end to the events of one set";
}

/// The end of the one replaced lets go of what holds it.
template <typename Holder>
void
the_end_of_the_one_replaced_ends_its_holder() {
    int  ends   = 0;
    auto holder = std::make_unique<Holder>();
    holder->set([held = std::make_shared<AtItsEnd>([&] {
                     ++ends;
                     holder.reset();
                 })] {});
    holder->set([] {});
    EXPECT_EQ(ends, 1);
    EXPECT_EQ(holder, nullptr);
}

TEST(CallableSlot, TheEndOfTheOneReplacedMayEndIt) {
    the_end_of_the_one_replaced_ends_its_holder<Slot>();
}
TEST(CallablePlace, TheEndOfTheOneReplacedMayEndIt) {
    the_end_of_the_one_replaced_ends_its_holder<Place>();
}

TEST(CallableSlot, TheOneSetFromInsideTheMoveOfAnotherIsKept) {
    for (const bool replaces : {false, true})
        one_set_from_every_event_of_another<Slot>(replaces, [](Slot &slot) {
            if (slot)
                slot();
        });
}

TEST(CallablePlace, TheOneSetFromInsideTheMoveOfAnotherIsKept) {
    for (const bool replaces : {false, true})
        one_set_from_every_event_of_another<Place>(replaces, [](Place &place) { place.use([](Fn const &fn) { fn(); }); });
}

TEST(CallablePlace, EmptyItCallsNothing) {
    Place place;
    place.use([](Fn const &) { ADD_FAILURE(); });
    place.set(nullptr);
    place.use([](Fn const &) { ADD_FAILURE(); });
}

TEST(CallablePlace, SetFromInsideItsOwnCallTheOneReplacedEndsOnceItHasReturned) {
    Traced     of;
    Place      place;
    const auto call = [&] {
        place.use([](Fn const &fn) { fn(); });
    };
    place.set([&, held = std::make_shared<AtItsEnd>([&] { of.trace.emplace_back("ends"); })] {
        of.trace.emplace_back("called");
        if (of.trace.size() > 1)
            return;
        call(); // the one running, none being set
        place.set(of.says("the next"));
        call(); // the latest set, already
        place.set(of.says("the last"));
        of.trace.emplace_back(held ? "returns" : "gone");
    });
    call();
    EXPECT_EQ(std::exchange(of.trace, {}), (Trace{"called", "called", "the next", "returns", "ends"}));
    call();
    EXPECT_EQ(of.trace, (Trace{"the last"}));
}

TEST(CallablePlace, TheOneSetByTheEndOfTheOneReplacedIsKept) {
    Traced of;
    Place  place;
    place.set([held = std::make_shared<AtItsEnd>([&] { place.set(of.says("set by the end")); })] {});
    place.set(of.says("replaces"));
    place.use([](Fn const &fn) { fn(); });
    EXPECT_EQ(of.trace, (Trace{"set by the end"}));
}

TEST(DestructionAnswers, AnswersOneAtATimeAndEndsWhatWasRefusedAfterTheAnswer) {
    Traced              of;
    destruction_answers answers;
    EXPECT_FALSE(answers.answering());
    {
        const destruction_answers::answer first{answers};
        EXPECT_TRUE(answers.answering());
        {
            const destruction_answers::answer second{answers};
            Fn                                refused = of.ends_too("a");
            answers.refuse(refused);
        }
        EXPECT_TRUE(answers.answering());
        Fn refused = of.ends_too("b"), none;
        answers.refuse(refused);
        answers.refuse(none);
        EXPECT_TRUE(of.trace.empty()) << "none ends before the outermost answer does";
    }
    EXPECT_FALSE(answers.answering());
    EXPECT_EQ(of.trace, (Trace{"a ends", "b ends"}));
}

TEST(DestructionAnswers, EndsWhatTheEndsRefuseOneAfterTheOther) {
    destruction_answers answers;
    int                 left = 1000, nested = 0, deepest = 0;
    // each end pushes the next one, refused in its turn
    std::function<void()> const refuse_next = [&] {
        if (left-- <= 0)
            return;
        deepest = std::max(deepest, ++nested);
        Fn next = [held = std::make_shared<AtItsEnd>(refuse_next)] {
        };
        EXPECT_TRUE(answers.answering());
        answers.refuse(next);
        --nested;
    };
    Fn first = [held = std::make_shared<AtItsEnd>(refuse_next)] {
    };
    answers.refuse(first);
    first = nullptr; // a copy the move may have left
    EXPECT_EQ(left, 1000) << "put aside, no answer being under way";
    answers.end_refused();
    EXPECT_EQ(left, -1);
    EXPECT_EQ(deepest, 1);
    EXPECT_FALSE(answers.answering());
}

// A small closure that holds by value what pushes at the end of each of its copies: how deep its ends nest is the affair of
// the standard library that moves it and of the push's own argument. The client adds no level.
TEST(DestructionAnswers, NestNoDeeperThanAPushThatKeepsNothing) {
    struct EveryCopyPushes {
        std::function<void()> const *push;
        explicit EveryCopyPushes(std::function<void()> const *how) noexcept
            : push(how) {}
        EveryCopyPushes(EveryCopyPushes const &other) noexcept = default;
        ~EveryCopyPushes() {
            (*push)();
        }
    };
    const auto deepest_with = [](bool const refuses) {
        int                   left = 200, nested = 0, deepest = 0;
        std::function<void()> push;
        destruction_answers   answers;
        const auto            pushed = [&](Fn given) {
            if (refuses)
                answers.refuse(given);
        };
        push = [&] {
            if (left-- <= 0)
                return;
            deepest = std::max(deepest, ++nested);
            pushed(Fn([every = EveryCopyPushes(&push)] {}));
            --nested;
        };
        push();
        answers.end_refused();
        return deepest;
    };
    EXPECT_LE(deepest_with(true), deepest_with(false));
}

TEST(CallableSlot, TheEndOfTheOneReplacedFindsTheNewOneInItsPlace) {
    Traced of;
    Slot   slot;
    slot.set([held = std::make_shared<AtItsEnd>([&] { slot(); })] {});
    slot.set(of.says("the new one"));
    EXPECT_EQ(of.trace, (Trace{"the new one"}));
}
