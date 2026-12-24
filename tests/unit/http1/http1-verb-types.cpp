/**
 * @file tests/unit/http1/http1-verb-types.cpp
 * @brief The types of the one-shot verbs, and the forms they are called in: what a program compiles against.
 *
 * A verb is a function a program may name -- a table of them, a pointer in a structure of its own --, so a parameter added
 * with a default changes what such a program compiles against (Huly QB-1284). This file is compiled, not run: it holds the
 * type of each verb, callback and coroutine form, the type of the session's `connect()`, and every form of call the tests and
 * the examples of 3.3.0 write, each of them of the type it had. The forms with `RedirectOptions` are the redirect tests'.
 */

#include <chrono>
#include <functional>
#include <string>
#include <type_traits>
#include <utility>

#include <gtest/gtest.h>
#include <qbm/http/1.1/http.h>

namespace http1_verb_types_test {

using namespace std::chrono_literals;
using qb::http::Request;
using Reply   = qb::http::async::Reply;
using Awaited = qb::http::async::awaiter<Reply>;

using Function = void (*)(Reply &&);
struct Functor {
    void
    operator()(Reply &&) const {}
};
struct ByValue {
    int
    operator()(Reply) {
        return 0;
    }
};

/// The two types of a verb: the one that calls back, and the one a coroutine awaits.
template <typename Callback>
using Calls  = void (*)(Request, Callback &&, qb::duration, bool);
using Awaits = Awaited (*)(Request, qb::duration, bool);

// Tables of them, as a program that chooses its verb at run time writes one.
template <typename Callback>
constexpr Calls<Callback> calls[]  = {&qb::http::REQUEST, &qb::http::GET,  &qb::http::POST,    &qb::http::PUT,
                                      &qb::http::DEL,     &qb::http::HEAD, &qb::http::OPTIONS, &qb::http::PATCH};
constexpr Awaits          awaits[] = {&qb::http::REQUEST, &qb::http::GET,  &qb::http::POST,    &qb::http::PUT,
                                      &qb::http::DEL,     &qb::http::HEAD, &qb::http::OPTIONS, &qb::http::PATCH};
static_assert(sizeof(calls<Function>) / sizeof(calls<Function>[0]) == 8 && sizeof(calls<Function &>) / sizeof(calls<Function &>[0]) == 8);
static_assert(sizeof(calls<Functor>) / sizeof(calls<Functor>[0]) == 8
              && sizeof(calls<Functor const &>) / sizeof(calls<Functor const &>[0]) == 8);
static_assert(sizeof(calls<std::function<void(Reply &&)>>) / sizeof(calls<std::function<void(Reply &&)>>[0]) == 8);

// Named with their callback's type alone, no context to choose them.
static_assert(std::is_same_v<decltype(&qb::http::REQUEST<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::GET<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::POST<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::PUT<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::DEL<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::HEAD<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::OPTIONS<Function>), Calls<Function>>);
static_assert(std::is_same_v<decltype(&qb::http::PATCH<Function>), Calls<Function>>);

// The session's own.
template <typename Session>
constexpr bool connects_as_it_did = std::is_same_v<decltype(&Session::connect), void (Session::*)(qb::duration, bool)>;
static_assert(connects_as_it_did<qb::http::async::HTTP<Function>>);
#if QB_HAS_SSL
static_assert(connects_as_it_did<qb::http::async::HTTPS<Function>>);
#endif

// The forms of a call. Never called: an expression of each, and its type.
Request                     request();
Request                    &named();
Function                    function();
Functor                    &functor();
std::function<void(Reply)> &erased();

#define QB_HTTP1_VERB_TYPES_FORMS(VERB)                                                                                          \
    static_assert(std::is_same_v<decltype(qb::http::VERB(named())), Awaited>);                                                   \
    static_assert(std::is_same_v<decltype(qb::http::VERB(request())), Awaited>);                                                 \
    static_assert(std::is_same_v<decltype(qb::http::VERB(Request{{"http://localhost:8080" + std::string("/path")}})), Awaited>); \
    static_assert(std::is_same_v<decltype(qb::http::VERB(named(), 5s)), Awaited>);                                               \
    static_assert(std::is_same_v<decltype(qb::http::VERB(request(), std::chrono::milliseconds(200))), Awaited>);                 \
    static_assert(std::is_same_v<decltype(qb::http::VERB(named(), {})), Awaited>);                                               \
    static_assert(std::is_same_v<decltype(qb::http::VERB(named(), qb::duration::zero(), false)), Awaited>);                      \
    static_assert(std::is_same_v<decltype(qb::http::VERB(request(), 2s, {})), Awaited>);                                         \
    static_assert(std::is_same_v<decltype(qb::http::VERB(request(), {}, {})), Awaited>);                                         \
    static_assert(std::is_void_v<decltype(qb::http::VERB(named(), function()))>);                                                \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), functor()))>);                                               \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), std::ref(functor())))>);                                     \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), ByValue{}))>);                                               \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), erased(), 5s))>);                                            \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), functor(), std::chrono::seconds(1), false))>);               \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), functor(), {}))>);                                           \
    static_assert(std::is_void_v<decltype(qb::http::VERB(request(), functor(), {}, {}))>);                                       \
    static_assert(std::is_void_v<decltype(qb::http::VERB<Functor>(request(), Functor{}, 1s, true))>)

QB_HTTP1_VERB_TYPES_FORMS(REQUEST);
QB_HTTP1_VERB_TYPES_FORMS(GET);
QB_HTTP1_VERB_TYPES_FORMS(POST);
QB_HTTP1_VERB_TYPES_FORMS(PUT);
QB_HTTP1_VERB_TYPES_FORMS(DEL);
QB_HTTP1_VERB_TYPES_FORMS(HEAD);
QB_HTTP1_VERB_TYPES_FORMS(OPTIONS);
QB_HTTP1_VERB_TYPES_FORMS(PATCH);

#undef QB_HTTP1_VERB_TYPES_FORMS

} // namespace http1_verb_types_test

// What the file holds, it holds as it compiles; the tables' pointers are the functions'.
TEST(Http1VerbTypes, ATableOfTheVerbsNamesEachOfThem) {
    using namespace http1_verb_types_test;
    for (auto const call : calls<Function>)
        EXPECT_NE(call, nullptr);
    for (auto const await : awaits)
        EXPECT_NE(await, nullptr);
    EXPECT_EQ(calls<Function>[1], &qb::http::GET<Function>);
}
