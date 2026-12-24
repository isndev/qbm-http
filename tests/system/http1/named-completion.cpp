/**
 * @file qbm/http/tests/system/http1/named-completion.cpp
 * @brief Which call operator of its completion a one-shot HTTP/1.1 request calls (Huly QB-1284).
 *
 * A completion given by name is kept as a copy. It is called as the name would be: an lvalue, const when the name is, at
 * the refusal made at once as at the answer that comes later. A temporary is called as one at the refusal made at once,
 * and as the object the request keeps later. Each of these is what 3.3.0 called.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <utility>

#include <qbm/http/1.1/http.h>

namespace named_completion_test {

using Reply = qb::http::async::Reply;

std::string called; ///< The one operator called

/// A completion with one call operator for each way to be called.
struct EveryWay {
    void
    operator()(Reply &&) & {
        called += "&";
    }
    void
    operator()(Reply &&) const & {
        called += "const &";
    }
    void
    operator()(Reply &&) && {
        called += "&&";
    }
    void
    operator()(Reply &&) const && {
        called += "const &&";
    }
};

struct OnlyAsALvalue {
    void
    operator()(Reply &&) & {
        called += "&";
    }
};

struct ExplicitlyCopied {
    ExplicitlyCopied() = default;
    explicit ExplicitlyCopied(ExplicitlyCopied const &) {}
    void
    operator()(Reply &&) {
        called += "&";
    }
};

struct EndsThatMayThrow {
    EndsThatMayThrow()                         = default;
    EndsThatMayThrow(EndsThatMayThrow const &) = default;
    ~EndsThatMayThrow() noexcept(false) {}
    void
    operator()(Reply &&) {
        called += "&";
    }
};

struct Base {
    virtual ~Base() = default;
    virtual void
    operator()(Reply &&) {
        called += "base";
    }
};
struct Final final : Base {
    void
    operator()(Reply &&) override {
        called += "final";
    }
};
struct Derived : Base {
    void
    operator()(Reply &&) override {
        called += "derived";
    }
};

/// Counts its calls in itself: a copy's are not the name's.
struct Counting {
    int calls = 0;
    void
    operator()(Reply &&) {
        called += std::to_string(++calls);
    }
};

void
free_function(Reply &&) {
    called += "function";
}

/// The two ways a completion is reached: at once, the scheme not being HTTP, and from the loop, nobody listening.
[[nodiscard]] inline qb::http::Request
refused_at_once() {
    return qb::http::Request{qb::http::method::GET, qb::io::uri("ftp://127.0.0.1/")};
}
[[nodiscard]] inline qb::http::Request
refused_by_the_loop() {
    return qb::http::Request{qb::http::method::GET, qb::io::uri("http://127.0.0.1:1/")};
}

template <typename Send>
[[nodiscard]] std::string
heard(Send const &send) {
    called.clear();
    send();
    for (const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
         called.empty() && std::chrono::steady_clock::now() < end;)
        qb::io::async::run(EVRUN_NOWAIT);
    return called;
}

/// What @p completion, forwarded as given, was called as: at once, then from the loop.
template <typename Fn>
[[nodiscard]] std::pair<std::string, std::string>
called_as(Fn &&completion) {
    auto at_once = heard([&] { qb::http::REQUEST(refused_at_once(), std::forward<Fn>(completion)); });
    return {std::move(at_once), heard([&] { qb::http::GET(refused_by_the_loop(), std::forward<Fn>(completion)); })};
}

using As = std::pair<std::string, std::string>;

class NamedCompletion : public ::testing::Test {
protected:
    void
    SetUp() override {
        qb::io::async::init();
    }
};

} // namespace named_completion_test

using namespace named_completion_test;

TEST_F(NamedCompletion, IsCalledAsTheNameIs) {
    EveryWay       completion;
    const EveryWay unchanging;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
    EXPECT_EQ(called_as(unchanging), (As{"const &", "const &"}));
}

TEST_F(NamedCompletion, ATemporaryIsCalledAsOneAtOnceAndAsTheOneKeptLater) {
    const EveryWay unchanging;
    EXPECT_EQ(called_as(EveryWay{}), (As{"&&", "&"}));
    EXPECT_EQ(called_as(std::move(unchanging)), (As{"const &&", "const &"}));
}

TEST_F(NamedCompletion, IsCopiedAndLeftAsItWas) {
    Counting completion;
    EXPECT_EQ(called_as(completion), (As{"1", "1"}));
    EXPECT_EQ(completion.calls, 0);
}

TEST_F(NamedCompletion, WithOneOperatorForALvalueOnly) {
    OnlyAsALvalue completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, AFunction) {
    EXPECT_EQ(called_as(free_function), (As{"function", "function"}));
    EXPECT_EQ(called_as(&free_function), (As{"function", "function"}));
}

TEST_F(NamedCompletion, WhoseCopyIsExplicit) {
    ExplicitlyCopied completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, WhoseEndMayThrow) {
    EndsThatMayThrow completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, IsTheObjectTheNameNamesWhereACopyCouldBeItsBaseAlone) {
    Final   last;
    Derived derived;
    EXPECT_EQ(called_as(last), (As{"final", "final"}));
    EXPECT_EQ(called_as(static_cast<Base &>(derived)), (As{"derived", "derived"}));
}
