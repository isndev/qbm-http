/**
 * @file qbm/http/tests/system/http1/named-completion.cpp
 * @brief What a one-shot HTTP/1.1 request owns of its completion, and which call operator it calls (Huly QB-1284, QB-1362).
 *
 * A completion given by name is owned as a copy. It is called as the name would be: an lvalue, const when the name is, at
 * the refusal made at once as at the answer that comes later. A temporary is called as one at the refusal made at once,
 * and as the object the request owns later. A name whose copy may not be the same callable does not compile: the table
 * below says which, `qb::detail::owns_callable` why, and the build contract verb-name-that-changes that the verbs ask.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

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
    operator()(Reply &&) const {
        called += "base";
    }
};
struct Final final : Base {
    void
    operator()(Reply &&) const override {
        called += "final";
    }
};
struct Derived : Base {
    void
    operator()(Reply &&) const override {
        called += "derived";
    }
};

/// Says its word, which a call leaves as it is.
struct Saying {
    std::string word;
    void
    operator()(Reply &&) const {
        called += word;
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

// Whether a verb owns a completion, for each way to give it one, and as what: the rule qb and its modules share.
template <typename Given, typename Owned>
inline constexpr bool owns = qb::detail::ownable_callable<Given, Reply &&> && std::is_same_v<qb::detail::owned_callable_t<Given>, Owned>;
template <typename Given>
inline constexpr bool refuses = !qb::detail::ownable_callable<Given, Reply &&>;

struct NeverCopied : Counting {
    NeverCopied()                    = default;
    NeverCopied(NeverCopied const &) = delete;
};
struct CopyItCannotMake { ///< a copy declared, ill-formed once it is asked for
    std::vector<std::unique_ptr<int>> owned;
    void
    operator()(Reply &&) {}
};
struct CopiedFromAName { ///< and from a const name by nothing
    CopiedFromAName() = default;
    CopiedFromAName(CopiedFromAName &) {}
    void
    operator()(Reply &&) const {
        called += "const &";
    }
};
struct TakesAnyName { ///< its copy is deleted, and a constructor template takes the name
    TakesAnyName()                     = default;
    TakesAnyName(TakesAnyName const &) = delete;
    template <typename T>
    TakesAnyName(T &) {}
    void
    operator()(Reply &&) {}
};
struct Abstract {
    virtual ~Abstract()               = default;
    virtual void operator()(Reply &&) = 0;
};
struct alignas(4096) Wide {
    void
    operator()(Reply &&) {}
};

static_assert(owns<Saying, Saying> && owns<Saying &, Saying>);
static_assert(owns<Saying const &, Saying const> && owns<Saying const, Saying const>);
static_assert(refuses<Saying volatile &> && refuses<Saying const volatile &>);
static_assert(owns<Counting, Counting> && refuses<Counting &>);
static_assert(owns<std::function<void(Reply &&)>, std::function<void(Reply &&)>> && refuses<std::function<void(Reply &&)> &>);
static_assert(owns<void (&)(Reply &&), void (&)(Reply &&)> && owns<void (&)(Reply &&) noexcept, void (&)(Reply &&) noexcept>);
static_assert(owns<void (*&)(Reply &&), void (*)(Reply &&)> && owns<void (*)(Reply &&), void (*)(Reply &&)>);
static_assert(owns<void (*const &)(Reply &&), void (*const)(Reply &&)>);
static_assert(owns<std::reference_wrapper<Counting>, std::reference_wrapper<Counting>>);
static_assert(owns<std::reference_wrapper<Counting> &, std::reference_wrapper<Counting>>);
static_assert(owns<std::reference_wrapper<Counting> const &, std::reference_wrapper<Counting> const>);
static_assert(owns<std::reference_wrapper<Counting> const, std::reference_wrapper<Counting> const>);
static_assert(owns<std::reference_wrapper<Abstract> &, std::reference_wrapper<Abstract>>);
static_assert(refuses<NeverCopied &> && refuses<NeverCopied const &>);
static_assert(owns<ExplicitlyCopied &, ExplicitlyCopied> && owns<ExplicitlyCopied const &, ExplicitlyCopied const>);
static_assert(owns<CopyItCannotMake, CopyItCannotMake> && refuses<CopyItCannotMake &>);
static_assert(owns<CopiedFromAName &, CopiedFromAName> && refuses<CopiedFromAName const &>);
static_assert(refuses<TakesAnyName &> && refuses<TakesAnyName const &>);
static_assert(refuses<Abstract &> && refuses<Abstract const &>);
static_assert(owns<Base, Base> && refuses<Base &> && refuses<Base const &>);
static_assert(owns<Final, Final> && owns<Final &, Final>);
static_assert(owns<Wide, Wide> && owns<Wide &, Wide> && owns<Wide const &, Wide const>);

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

TEST_F(NamedCompletion, IsOwnedByTheRequestAndOutlivesItsName) {
    EXPECT_EQ(heard([] {
                  auto completion = std::make_unique<Saying>(Saying{"a word of this scope, longer than a string keeps in itself"});
                  qb::http::GET(refused_by_the_loop(), *completion);
                  completion->word = "changed after the call";
              }),
              "a word of this scope, longer than a string keeps in itself");
}

TEST_F(NamedCompletion, IsSharedThroughARef) {
    Counting completion;
    EXPECT_EQ(called_as(std::ref(completion)), (As{"1", "2"}));
    EXPECT_EQ(completion.calls, 2);
}

TEST_F(NamedCompletion, IsHandedOverByAMove) {
    Counting at_once, later;
    EXPECT_EQ(heard([&] { qb::http::REQUEST(refused_at_once(), std::move(at_once)); }), "1");
    EXPECT_EQ(heard([&] { qb::http::GET(refused_by_the_loop(), std::move(later)); }), "1");
    EXPECT_EQ(later.calls, 0);
}

TEST_F(NamedCompletion, WithOneOperatorForALvalueOnly) {
    OnlyAsALvalue completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, AFunction) {
    EXPECT_EQ(called_as(free_function), (As{"function", "function"}));
    EXPECT_EQ(called_as(&free_function), (As{"function", "function"}));
}

TEST_F(NamedCompletion, WhichNothingCopiesIsSharedThroughARef) {
    NeverCopied completion;
    EXPECT_EQ(called_as(std::ref(completion)), (As{"1", "2"}));
}

TEST_F(NamedCompletion, WhichANameThatIsNotConstCopies) {
    CopiedFromAName completion;
    EXPECT_EQ(called_as(completion), (As{"const &", "const &"}));
}

TEST_F(NamedCompletion, WhoseCopyIsExplicit) {
    ExplicitlyCopied completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, WhoseEndMayThrow) {
    EndsThatMayThrow completion;
    EXPECT_EQ(called_as(completion), (As{"&", "&"}));
}

TEST_F(NamedCompletion, OfAPolymorphicClassIsCopiedWhenFinalAndSharedThroughARefOtherwise) {
    Final   last;
    Derived derived;
    EXPECT_EQ(called_as(last), (As{"final", "final"}));
    EXPECT_EQ(called_as(std::ref(static_cast<Base &>(derived))), (As{"derived", "derived"}));
}
