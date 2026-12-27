#include <chrono>
#include <gtest/gtest.h>
#include <limits>
#include <optional>
#include <string>
#include <qbm/http/date.h> // qb::http::date::format_http_date (expiry ground-truth asserts)
#include <qbm/http/http.h>

using namespace qb::http;

// Helper function to get a future time point
std::chrono::system_clock::time_point
getFutureTime(int seconds_from_now) {
    return std::chrono::system_clock::now() + std::chrono::seconds(seconds_from_now);
}

//////////////////////////////////////////////////
// Cookie Class Tests
//////////////////////////////////////////////////

class CookieTest : public ::testing::Test {
protected:
    void
    SetUp() override {}
};

TEST_F(CookieTest, BasicConstructionAndGetters) {
    Cookie cookie("name", "value");

    EXPECT_EQ("name", cookie.name());
    EXPECT_EQ("value", cookie.value());
    EXPECT_EQ("/", cookie.path());                // Default path is "/"
    EXPECT_EQ("", cookie.domain());               // Default domain is empty
    EXPECT_FALSE(cookie.secure());                // Default secure is false
    EXPECT_FALSE(cookie.http_only());             // Default http_only is false
    EXPECT_FALSE(cookie.same_site().has_value()); // Default same_site is not set
}

TEST_F(CookieTest, Attributes) {
    Cookie cookie("test", "value");

    // Test fluent interface for setting attributes
    cookie.value("new_value").path("/test").domain("example.com").secure(true).http_only(true).same_site(SameSite::Lax);

    EXPECT_EQ("new_value", cookie.value());
    EXPECT_EQ("/test", cookie.path());
    EXPECT_EQ("example.com", cookie.domain());
    EXPECT_TRUE(cookie.secure());
    EXPECT_TRUE(cookie.http_only());
    EXPECT_TRUE(cookie.same_site().has_value());
    EXPECT_EQ(SameSite::Lax, cookie.same_site().value());
}

TEST_F(CookieTest, Expiration) {
    Cookie cookie("test", "value");

    // Initially, no expiration
    EXPECT_FALSE(cookie.expires().has_value());
    EXPECT_FALSE(cookie.max_age().has_value());

    // Set expiration using time point: expires(tp) stores the exact value, so
    // assert the computed time, not just that an optional became engaged.
    auto future_time = getFutureTime(3600); // 1 hour from now
    cookie.expires(future_time);
    ASSERT_TRUE(cookie.expires().has_value());
    EXPECT_EQ(cookie.expires().value(), future_time);

    // Set max-age
    cookie.max_age(std::chrono::seconds(1800)); // 30 minutes
    EXPECT_TRUE(cookie.max_age().has_value());
    EXPECT_EQ(1800, cookie.max_age().value());

    // expires_in(ttl) computes now()+ttl: assert the result lands in a tight
    // window around the expected instant (allow 5s of test-execution slack).
    const auto before = std::chrono::system_clock::now();
    Cookie     another_cookie("test2", "value2");
    another_cookie.expires_in(std::chrono::seconds(7200)); // 2 hours
    ASSERT_TRUE(another_cookie.expires().has_value());
    const auto expected_lo = before + std::chrono::seconds(7200);
    const auto expected_hi = std::chrono::system_clock::now() + std::chrono::seconds(7200);
    EXPECT_GE(another_cookie.expires().value(), expected_lo);
    EXPECT_LE(another_cookie.expires().value(), expected_hi);
}

TEST_F(CookieTest, ToHeader) {
    Cookie cookie("test", "value");

    // Basic cookie
    EXPECT_EQ("test=value; Path=/", cookie.to_header());

    // Add domain
    cookie.domain("example.com");
    EXPECT_EQ("test=value; Domain=example.com; Path=/", cookie.to_header());

    // Add security flags
    cookie.secure(true).http_only(true);
    EXPECT_EQ("test=value; Domain=example.com; Path=/; Secure; HttpOnly", cookie.to_header());

    // Add SameSite
    cookie.same_site(SameSite::Strict);
    EXPECT_EQ("test=value; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Strict", cookie.to_header());

    // Add Max-Age
    cookie.max_age(std::chrono::seconds(3600));
    EXPECT_EQ("test=value; Max-Age=3600; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Strict", cookie.to_header());

    // Test different SameSite values
    cookie.same_site(SameSite::Lax);
    EXPECT_EQ("test=value; Max-Age=3600; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax", cookie.to_header());

    cookie.same_site(SameSite::None);
    EXPECT_EQ("test=value; Max-Age=3600; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=None", cookie.to_header());
}

// Test spécifique pour SameSite::NOT_SET
TEST_F(CookieTest, SameSiteNotSet) {
    Cookie cookie("test", "value");

    // Par défaut, same_site ne devrait pas être défini
    EXPECT_FALSE(cookie.same_site().has_value());

    // Définir puis réinitialiser
    cookie.same_site(SameSite::Lax);
    EXPECT_TRUE(cookie.same_site().has_value());
    cookie.same_site(SameSite::NOT_SET);
    EXPECT_FALSE(cookie.same_site().has_value());

    // Vérifier que l'attribut n'apparaît pas dans l'en-tête
    EXPECT_EQ("test=value; Path=/", cookie.to_header());
}

// Test pour vérifier le comportement avec des caractères spéciaux
TEST_F(CookieTest, SpecialCharacters) {
    Cookie cookie("test", "value with spaces and !@#$%^&*()");

    std::string header = cookie.to_header();
    auto        result = parse_set_cookie(header);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ("value with spaces and !@#$%^&*()", result->value());
}

// Test pour vérifier la priorité entre Max-Age et Expires
TEST_F(CookieTest, MaxAgeAndExpires) {
    Cookie cookie("test", "value");

    // Définir une expiration dans le passé
    auto past = std::chrono::system_clock::now() - std::chrono::hours(24);
    cookie.expires(past);

    // Mais définir max-age dans le futur
    cookie.max_age(std::chrono::seconds(3600));

    // Both attributes must appear, and the serialization is fully deterministic:
    // assert the exact ordered header (Expires precedes Max-Age precedes Path).
    std::string       header           = cookie.to_header();
    const std::string expected_expires = "Expires=" + qb::http::date::format_http_date(past);
    EXPECT_EQ(header, "test=value; " + expected_expires + "; Max-Age=3600; Path=/");
}

// Test pour vérifier SameSite=None avec Secure (bonne pratique)
TEST_F(CookieTest, SameSiteNoneRequiresSecure) {
    Cookie cookie("test", "value");
    cookie.same_site(SameSite::None);

    // Bonnes pratiques: SameSite=None devrait toujours avoir Secure=true
    cookie.secure(true);

    std::string header = cookie.to_header();
    EXPECT_TRUE(header.find("SameSite=None") != std::string::npos);
    EXPECT_TRUE(header.find("Secure") != std::string::npos);
}

// Test pour les valeurs vides
TEST_F(CookieTest, EmptyValues) {
    Cookie cookie("test", "");
    EXPECT_EQ("", cookie.value());

    std::string header = cookie.to_header();
    EXPECT_EQ("test=; Path=/", header);

    auto result = parse_set_cookie(header);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ("", result->value());
}

// Test pour les domaines avec point initial
TEST_F(CookieTest, DomainWithLeadingDot) {
    Cookie cookie("test", "value");
    cookie.domain(".example.com");

    // Vérifier que le domaine est bien enregistré
    EXPECT_EQ(".example.com", cookie.domain());

    // Vérifier que le domaine est correctement inclus dans l'en-tête
    std::string header = cookie.to_header();
    EXPECT_TRUE(header.find("Domain=.example.com") != std::string::npos);
}

// Test pour la méthode serialize()
TEST_F(CookieTest, Serialize) {
    Cookie cookie("test", "value");

    // serialize() ne doit retourner que name=value, sans les attributs
    EXPECT_EQ("test=value", cookie.serialize());

    // Avec des caractères spéciaux
    Cookie cookie2("test2", "value with spaces");
    EXPECT_EQ("test2=value with spaces", cookie2.serialize());
}

// Test pour les limites de taille
TEST_F(CookieTest, SizeLimits) {
    // Créer un cookie avec un nom à la limite
    std::string long_name(1024, 'a'); // COOKIE_NAME_MAX = 1024
    Cookie      cookie(long_name, "value");
    EXPECT_EQ(long_name, cookie.name());

    // Valeur longue mais dans les limites
    std::string long_value(1024, 'b'); // Moins que COOKIE_VALUE_MAX
    cookie.value(long_value);
    EXPECT_EQ(long_value, cookie.value());

    // Le cookie devrait être correctement formé
    std::string header = cookie.to_header();
    EXPECT_TRUE(header.find(long_name + "=" + long_value) == 0);
}

TEST_F(CookieTest, ParseCookiesValueAtLimitSucceeds) {
    // A value of exactly COOKIE_VALUE_MAX - 1 bytes is accepted by the tokenizer
    // (the limit check rejects only on reaching COOKIE_VALUE_MAX).
    std::string at_limit_value(COOKIE_VALUE_MAX - 1, 'v');
    auto        cookies = parse_cookies(std::string("big=" + at_limit_value), false);
    ASSERT_EQ(cookies.size(), 1u);
    EXPECT_EQ(cookies["big"], at_limit_value);
}

TEST_F(CookieTest, ParseCookiesExactlyLimitValueIsAccepted) {
    // Ground truth (parse_cookies, unquoted value): the guard is `length() >= COOKIE_VALUE_MAX`
    // checked BEFORE pushing, so the longest accepted value is exactly
    // COOKIE_VALUE_MAX bytes (the check passes for lengths 0..MAX-1, then the
    // MAX-th char is pushed). A value of exactly COOKIE_VALUE_MAX is therefore
    // ACCEPTED verbatim, not rejected. COOKIE_VALUE_MAX is the max stored length.
    std::string at_max_value(COOKIE_VALUE_MAX, 'v');
    auto        cookies = parse_cookies(std::string("big=" + at_max_value), false);
    ASSERT_EQ(cookies.size(), 1u);
    EXPECT_EQ(cookies["big"].size(), static_cast<std::size_t>(COOKIE_VALUE_MAX));
    EXPECT_EQ(cookies["big"], at_max_value);
}

TEST_F(CookieTest, ParseCookiesOverLimitValueIsRejected) {
    // A value over COOKIE_VALUE_MAX costs its pair, not the header: a cookie planted with one must not take the
    // others with it. At the cap it is kept.
    std::string over_limit_value(COOKIE_VALUE_MAX + 1, 'v');
    auto        cookies = parse_cookies(std::string("big=" + over_limit_value + "; ok=1"), false);
    EXPECT_TRUE(cookies.find("big") == cookies.end());
    EXPECT_EQ("1", cookies["ok"]);
    EXPECT_EQ(COOKIE_VALUE_MAX, parse_cookies(std::string("cap=" + std::string(COOKIE_VALUE_MAX, 'v')), false)["cap"].size());
}

TEST_F(CookieTest, ParseCookiesExactlyLimitNameIsAccepted) {
    // Like the value guard, parse_cookies checks the name length before pushing:
    // `length() >= COOKIE_NAME_MAX` before pushing, so a name of exactly
    // COOKIE_NAME_MAX bytes is the longest accepted, not a rejection.
    std::string at_max_name(COOKIE_NAME_MAX, 'n');
    auto        cookies = parse_cookies(std::string(at_max_name + "=v"), false);
    ASSERT_EQ(cookies.size(), 1u);
    EXPECT_EQ(cookies[at_max_name], "v");
}

TEST_F(CookieTest, ParseCookiesOverLimitNameIsRejected) {
    // A name over COOKIE_NAME_MAX costs its pair, not the header; whitespace before the '=' is no part of it.
    std::string over_limit_name(COOKIE_NAME_MAX + 1, 'n');
    auto        cookies = parse_cookies(std::string(over_limit_name + "=v; ok=1"), false);
    EXPECT_TRUE(cookies.find(over_limit_name) == cookies.end());
    EXPECT_EQ("1", cookies["ok"]);
    const std::string at_cap(COOKIE_NAME_MAX, 'n');
    EXPECT_EQ("v", parse_cookies(std::string(at_cap + "  =v"), false)[at_cap]);
}

TEST_F(CookieTest, HostPrefixCookieNameIsPreservedAndRoundTrips) {
    // RFC 6265bis __Host-/__Secure- prefixes are part of the cookie name; the
    // parser carries them verbatim (no stripping, no enforcement here).
    auto result = parse_set_cookie("__Host-session=abc123; Path=/; Secure");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->name(), "__Host-session");
    EXPECT_EQ(result->value(), "abc123");
    EXPECT_EQ(result->path(), "/");
    EXPECT_TRUE(result->secure());

    // The prefix survives serialization byte-for-byte.
    EXPECT_EQ(result->to_header().substr(0, 22), "__Host-session=abc123;");
}

TEST_F(CookieTest, SecurePrefixCookieNameIsPreserved) {
    auto result = parse_set_cookie("__Secure-id=42; Secure; HttpOnly");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->name(), "__Secure-id");
    EXPECT_EQ(result->value(), "42");
    EXPECT_TRUE(result->secure());
    EXPECT_TRUE(result->http_only());
}

//////////////////////////////////////////////////
// Cookie Parsing Tests
//////////////////////////////////////////////////

TEST_F(CookieTest, ParseSimpleCookies) {
    // Basic cookie
    {
        auto result = parse_set_cookie("test=value; Path=/; Domain=example.com");
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ("test", result->name());
        EXPECT_EQ("value", result->value());
        EXPECT_EQ("/", result->path());
        EXPECT_EQ("example.com", result->domain());
    }

    // Cookie with SameSite
    {
        auto result = parse_set_cookie("test=value; SameSite=Lax");
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ("test", result->name());
        EXPECT_EQ("value", result->value());
        ASSERT_TRUE(result->same_site().has_value());
        EXPECT_EQ(SameSite::Lax, result->same_site().value());
    }

    // Invalid cookie
    {
        auto result = parse_set_cookie("");
        EXPECT_FALSE(result.has_value());
    }

    // Quoted values
    {
        auto result = parse_set_cookie("test=\"quoted value\"; Path=/");
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ("test", result->name());
        EXPECT_EQ("quoted value", result->value());
    }

    // Empty cookie string
    {
        auto cookies = parse_cookies(std::string(""), false);
        EXPECT_EQ(0, cookies.size());
    }
}

TEST_F(CookieTest, ParseMultipleCookies) {
    // Single cookie
    {
        auto cookies = parse_cookies(std::string("name=value"), false);
        ASSERT_EQ(1, cookies.size());
        EXPECT_EQ("value", cookies["name"]);
    }

    // Multiple cookies
    {
        auto cookies = parse_cookies(std::string("name1=value1; name2=value2; name3=value3"), false);
        ASSERT_EQ(3, cookies.size());
        EXPECT_EQ("value1", cookies["name1"]);
        EXPECT_EQ("value2", cookies["name2"]);
        EXPECT_EQ("value3", cookies["name3"]);
    }

    // Quoted values
    {
        auto cookies = parse_cookies(std::string("name=\"quoted value\"; another=123"), false);
        ASSERT_EQ(2, cookies.size());
        EXPECT_EQ("quoted value", cookies["name"]);
        EXPECT_EQ("123", cookies["another"]);
    }

    // A backslash inside a quoted value is a byte of it: RFC 6265 has no quoted-pair, and nothing is unescaped
    {
        auto cookies = parse_cookies(std::string(R"(name="a\"b\\c"; another=123)"), false);
        ASSERT_EQ(2, cookies.size());
        EXPECT_EQ(R"(a\"b\\c)", cookies["name"]);
        EXPECT_EQ("123", cookies["another"]);
    }
}

TEST_F(CookieTest, ParseCookiesReadsQuotesAsABrowserSendsThem) {
    // A value wrapped in '"' is read without the two quotes, nothing inside unescaped (RFC 6265 has no quoted-pair,
    // and parse_set_cookie() strips the quotes alone). Any other '"' is a byte of the value -- a JSON value written
    // through document.cookie, an unclosed quote -- and a quote never runs past its pair: an earlier drop of
    // such a cookie lost what browsers send. A '\'' is no quote.
    struct Case {
        std::string header;
        std::string value;
    };
    for (Case const &c :
         {Case{R"(name="unterminated; another=123)", R"("unterminated)"}, Case{R"(name="value"junk; another=123)", R"("value"junk)"},
          Case{R"(name="trailing\"; another=123)", R"(trailing\)"}, Case{R"(name=va"lue; another=123)", R"(va"lue)"},
          Case{R"(name={"theme":"dark"}; another=123)", R"({"theme":"dark"})"}, Case{R"(name="C:\dir\f"; another=123)", R"(C:\dir\f)"},
          Case{R"(name='x'; another=123)", R"('x')"}, Case{R"(name="; another=123)", R"(")"}, Case{R"(name=""; another=123)", ""}}) {
        auto cookies = parse_cookies(c.header, false);
        ASSERT_TRUE(cookies.find("name") != cookies.end()) << c.header;
        EXPECT_EQ(c.value, cookies["name"]) << c.header;
        EXPECT_EQ("123", cookies["another"]) << c.header;
    }
    // A control character other than HTAB costs its pair, quoted or not; a tab inside a value stays (RFC 6265bis 5.6).
    auto controls = parse_cookies(std::string("name=\"bad\nvalue\"; bell=a\x07; del=a\x7f; tab=x\ty; another=123"), false);
    EXPECT_TRUE(controls.find("name") == controls.end());
    EXPECT_TRUE(controls.find("bell") == controls.end());
    EXPECT_TRUE(controls.find("del") == controls.end());
    EXPECT_EQ("x\ty", controls["tab"]);
    EXPECT_EQ("123", controls["another"]);
}

TEST_F(CookieTest, ParseCookiesSplitsARequestHeaderOnSemicolonsAlone) {
    // A request Cookie header is pairs joined by "; " (RFC 6265 §5.4). After a quoted value the parser took ',' as a
    // separator and a quoted value ran across ';', so a cookie another host planted -- a value of `"x",__Host-csrf=E`,
    // or one opening a quote that a later cookie's closes -- added a pair of its choice ahead of the real one, or
    // swallowed the real one. Neither ',' nor '"' separates; a quote ends at its part.
    auto injected = parse_cookie_pairs(R"(a="x",__Host-csrf=evil; __Host-csrf=real)", false);
    ASSERT_EQ(injected.size(), 2u);
    EXPECT_EQ(injected[0], (std::pair<std::string, std::string>{"a", R"("x",__Host-csrf=evil)"})) << "the plant is a's value";
    EXPECT_EQ(injected[1], (std::pair<std::string, std::string>{"__Host-csrf", "real"}));
    auto hiding = parse_cookie_pairs(R"(a="zz; __Host-csrf=real; b=")", false);
    ASSERT_EQ(hiding.size(), 3u);
    EXPECT_EQ(hiding[0], (std::pair<std::string, std::string>{"a", R"("zz)"}));
    EXPECT_EQ(hiding[1], (std::pair<std::string, std::string>{"__Host-csrf", "real"})) << "the real pair is not swallowed";
    EXPECT_EQ(hiding[2], (std::pair<std::string, std::string>{"b", R"(")"}));
    auto comma = parse_cookies(std::string("list=a,b,c; x=1"), false);
    EXPECT_EQ("a,b,c", comma["list"]) << "a ',' inside a value stays";
}

//////////////////////////////////////////////////
// CookieJar Tests
//////////////////////////////////////////////////

class CookieJarTest : public ::testing::Test {
protected:
    CookieJar jar;

    void
    SetUp() override {
        // Initialize with some cookies
        jar.add("test1", "value1");
        jar.add("test2", "value2");
    }
};

TEST_F(CookieJarTest, AddAndRetrieve) {
    EXPECT_EQ(2, jar.size());
    EXPECT_TRUE(jar.has("test1"));
    EXPECT_TRUE(jar.has("test2"));

    const Cookie *cookie1 = jar.get("test1");
    ASSERT_NE(nullptr, cookie1);
    EXPECT_EQ("test1", cookie1->name());
    EXPECT_EQ("value1", cookie1->value());

    const Cookie *cookie2 = jar.get("test2");
    ASSERT_NE(nullptr, cookie2);
    EXPECT_EQ("test2", cookie2->name());
    EXPECT_EQ("value2", cookie2->value());

    // Test case insensitivity
    EXPECT_TRUE(jar.has("TEST1"));
    const Cookie *cookie_case = jar.get("TEST1");
    ASSERT_NE(nullptr, cookie_case);
    EXPECT_EQ("test1", cookie_case->name()); // Original name is preserved

    // Non-existent cookie
    EXPECT_FALSE(jar.has("nonexistent"));
    EXPECT_EQ(nullptr, jar.get("nonexistent"));
}

TEST_F(CookieJarTest, AddByNameAndValuePreservesCookieName) {
    Cookie &cookie = jar.add("session_id", "abc123");

    EXPECT_EQ(cookie.name(), "session_id");
    EXPECT_EQ(cookie.value(), "abc123");

    const Cookie *stored_cookie = jar.get("session_id");
    ASSERT_NE(nullptr, stored_cookie);
    EXPECT_EQ(stored_cookie->name(), "session_id");
    EXPECT_EQ(stored_cookie->value(), "abc123");
}

TEST_F(CookieJarTest, AddByNameAndValueReplacesExistingCookie) {
    Cookie &cookie = jar.add("test1", "replacement");

    EXPECT_EQ(jar.size(), 2u);
    EXPECT_EQ(cookie.name(), "test1");
    EXPECT_EQ(cookie.value(), "replacement");
    ASSERT_NE(jar.get("test1"), nullptr);
    EXPECT_EQ(jar.get("test1")->value(), "replacement");
}

TEST_F(CookieJarTest, ModifyCookies) {
    // Add a new cookie
    jar.add("test3", "value3");
    EXPECT_EQ(3, jar.size());
    EXPECT_TRUE(jar.has("test3"));

    // Remove a cookie
    EXPECT_TRUE(jar.remove("test2"));
    EXPECT_EQ(2, jar.size());
    EXPECT_FALSE(jar.has("test2"));

    // Try to remove a non-existent cookie
    EXPECT_FALSE(jar.remove("nonexistent"));

    // Modify a cookie through the returned pointer
    Cookie *cookie1 = jar.get("test1");
    ASSERT_NE(nullptr, cookie1);
    cookie1->value("modified_value");

    // Verify the change persisted
    const Cookie *cookie1_again = jar.get("test1");
    EXPECT_EQ("modified_value", cookie1_again->value());

    // Replace a cookie
    Cookie new_cookie("test1", "replaced_value");
    jar.add(new_cookie);
    EXPECT_EQ(2, jar.size()); // Size shouldn't change
    EXPECT_EQ("replaced_value", jar.get("test1")->value());

    // Clear all cookies
    jar.clear();
    EXPECT_EQ(0, jar.size());
    EXPECT_TRUE(jar.empty());
}

//////////////////////////////////////////////////
// Integration Tests with HTTP Messages
//////////////////////////////////////////////////

TEST(CookieIntegration, RequestParsing) {
    // Create a request with a Cookie header
    Request request;
    request.add_header("Cookie", "name1=value1; name2=value2");

    // Parse the cookies
    request.parse_cookie_header();

    // Verify cookies were parsed
    EXPECT_TRUE(request.has_cookie("name1"));
    EXPECT_TRUE(request.has_cookie("name2"));
    EXPECT_EQ("value1", request.cookie_value("name1"));
    EXPECT_EQ("value2", request.cookie_value("name2"));

    // Test default value for non-existent cookie
    EXPECT_EQ("default", request.cookie_value_or("nonexistent", "default"));

    // Test case insensitivity
    EXPECT_TRUE(request.has_cookie("NAME1"));
    EXPECT_EQ("value1", request.cookie_value("NAME1"));
}

TEST(CookieIntegration, ResponseCookies) {
    Response response;

    // Add a cookie
    response.add_cookie("test1", "value1");
    EXPECT_TRUE(response.has_cookie("test1"));
    EXPECT_TRUE(response.has_header("Set-Cookie"));

    // Add another cookie
    auto &cookie = response.add_cookie("test2", "value2");
    cookie.domain("example.com").secure(true).http_only(true);

    // Verify we have two cookies
    EXPECT_EQ(2, response.cookies().size());

    // Verify cookie objects
    auto cookie1 = response.cookie("test1");
    ASSERT_NE(nullptr, cookie1);
    EXPECT_EQ("value1", cookie1->value());

    auto cookie2 = response.cookie("test2");
    ASSERT_NE(nullptr, cookie2);
    EXPECT_EQ("value2", cookie2->value());
    EXPECT_EQ("example.com", cookie2->domain());
    EXPECT_TRUE(cookie2->secure());
    EXPECT_TRUE(cookie2->http_only());

    // Modify and update
    cookie2->value("modified");
    response.update_cookie_header("test2");

    // Verify the modification
    cookie2 = response.cookie("test2");
    EXPECT_EQ("modified", cookie2->value());

    // Check for header
    bool found_header = false;
    for (const auto &header : response.headers()["Set-Cookie"]) {
        if (header.find("test2=modified") == 0) {
            found_header = true;
            break;
        }
    }
    EXPECT_TRUE(found_header);
}

TEST(CookieIntegration, ResponseReplacingCookieKeepsSetCookieHeadersInSync) {
    Response response;

    response.add_cookie("sid", "old");
    response.add_cookie("sid", "new");

    ASSERT_TRUE(response.has_header("Set-Cookie"));
    const auto &headers = response.headers().at("Set-Cookie");
    ASSERT_EQ(headers.size(), 1u);
    EXPECT_NE(headers.front().find("sid=new"), std::string::npos);
    EXPECT_EQ(headers.front().find("sid=old"), std::string::npos);
    ASSERT_NE(response.cookie("sid"), nullptr);
    EXPECT_EQ(response.cookie("sid")->value(), "new");
}

TEST(CookieIntegration, ResponseRemoveCookie) {
    Response response;

    // Add a cookie
    response.add_cookie("test1", "value1");

    // Remove it
    response.remove_cookie("test1");

    // Get the cookie - it should exist but be expired
    auto cookie = response.cookie("test1");
    ASSERT_NE(nullptr, cookie);
    EXPECT_EQ("", cookie->value());
    EXPECT_TRUE(cookie->max_age().has_value());
    EXPECT_EQ(0, cookie->max_age().value());
}

// Test pour update_cookie_headers()
TEST(CookieIntegration, UpdateAllCookieHeaders) {
    Response response;

    // Ajouter plusieurs cookies
    response.add_cookie("test1", "value1");
    response.add_cookie("test2", "value2");

    // Modifier directement sans mettre à jour les en-têtes
    Cookie *cookie = response.cookie("test1");
    cookie->value("modified");

    // L'en-tête ne devrait pas être mis à jour
    bool found_modified = false;
    for (const auto &header : response.headers()["Set-Cookie"]) {
        if (header.find("test1=modified") == 0) {
            found_modified = true;
            break;
        }
    }
    EXPECT_FALSE(found_modified);

    // Mettre à jour tous les en-têtes
    response.update_cookie_headers();

    // Maintenant l'en-tête devrait être mis à jour
    found_modified = false;
    for (const auto &header : response.headers()["Set-Cookie"]) {
        if (header.find("test1=modified") == 0) {
            found_modified = true;
            break;
        }
    }
    EXPECT_TRUE(found_modified);
}

// Test pour remove_cookie avec domaine et chemin spécifiques
TEST(CookieIntegration, RemoveCookieWithDomainAndPath) {
    Response response;

    // Ajouter un cookie avec domaine et chemin
    auto &cookie = response.add_cookie("test", "value");
    cookie.domain("example.com").path("/admin");

    // Supprimer avec le même domaine et chemin
    response.remove_cookie("test", "example.com", "/admin");

    // Vérifier que le cookie a été correctement supprimé/expiré
    auto removed = response.cookie("test");
    ASSERT_NE(nullptr, removed);
    EXPECT_EQ("", removed->value());
    EXPECT_EQ("example.com", removed->domain());
    EXPECT_EQ("/admin", removed->path());
    EXPECT_TRUE(removed->max_age().has_value());
    EXPECT_EQ(0, removed->max_age().value());
}

//////////////////////////////////////////////////
// Max-Age Parsing Tests (std::from_chars performance fix)
//////////////////////////////////////////////////

TEST_F(CookieTest, MaxAgeParsingValidValues) {
    // Test valid positive Max-Age values
    {
        auto result = parse_set_cookie("test=value; Max-Age=3600");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(3600, result->max_age().value());
    }

    // Test Max-Age = 0 (delete cookie)
    {
        auto result = parse_set_cookie("test=value; Max-Age=0");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(0, result->max_age().value());
    }

    // Test large Max-Age value
    {
        auto result = parse_set_cookie("test=value; Max-Age=31536000"); // 1 year
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(31536000, result->max_age().value());
    }

    // Test negative Max-Age (should be parsed but treated as delete)
    {
        auto result = parse_set_cookie("test=value; Max-Age=-1");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(-1, result->max_age().value());
    }
}

TEST_F(CookieTest, MaxAgeParsingInvalidValues) {
    // Test invalid Max-Age (non-numeric) - should be ignored
    {
        auto result = parse_set_cookie("test=value; Max-Age=invalid");
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->max_age().has_value());
    }

    // Test empty Max-Age - should be ignored
    {
        auto result = parse_set_cookie("test=value; Max-Age=");
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->max_age().has_value());
    }

    // Test Max-Age with trailing garbage - should be ignored
    {
        auto result = parse_set_cookie("test=value; Max-Age=123abc");
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->max_age().has_value());
    }

    // Test Max-Age with leading whitespace in value. parse_set_cookie applies
    // utility::trim_http_whitespace to the attribute value before qb::to_number<int>
    // in parse_set_cookie, so the leading space is stripped and "456" parses fully.
    // Pin the deterministic qb behavior rather than accept-either.
    {
        auto result = parse_set_cookie("test=value; Max-Age= 456");
        ASSERT_TRUE(result.has_value());
        ASSERT_TRUE(result->max_age().has_value());
        EXPECT_EQ(456, result->max_age().value());
    }

    // Internal whitespace, however, leaves trailing bytes that from_chars cannot
    // consume (ptr != end), so the Max-Age is silently dropped.
    {
        auto result = parse_set_cookie("test=value; Max-Age=4 56");
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->max_age().has_value());
    }
}

TEST_F(CookieTest, MaxAgeParsingEdgeCases) {
    // Test Max-Age with very large number (near int limit)
    {
        auto result = parse_set_cookie("test=value; Max-Age=2147483647"); // INT_MAX
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(2147483647, result->max_age().value());
    }

    // Test Max-Age at int min
    {
        auto result = parse_set_cookie("test=value; Max-Age=-2147483648"); // INT_MIN
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(-2147483648, result->max_age().value());
    }

    // Test Max-Age combined with Expires (both should be present)
    {
        auto result = parse_set_cookie("test=value; Max-Age=3600; Expires=Wed, 21 Oct 2025 07:28:00 GMT");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(3600, result->max_age().value());
        EXPECT_TRUE(result->expires().has_value());
    }
}

// More seconds than an int holds is a long life, not a wrong attribute: it is the longest the cookie keeps (Huly QB-1284).
// RFC 6265 5.2.2 reads the digits and asks for no size.
TEST_F(CookieTest, MaxAgePastAnIntIsTheLongestItHolds) {
    for (const char *digits : {"2147483648", "99999999999", "9223372036854775808", "999999999999999999999999999999"}) {
        const auto cookie = parse_set_cookie(std::string("test=value; Max-Age=") + digits);
        ASSERT_TRUE(cookie.has_value());
        EXPECT_EQ(cookie->max_age(), std::optional<int>(2147483647)) << digits;
        const auto deleted = parse_set_cookie(std::string("test=value; Max-Age=-") + digits);
        ASSERT_TRUE(deleted.has_value());
        ASSERT_TRUE(deleted->max_age().has_value());
        EXPECT_LT(*deleted->max_age(), 0) << digits;
    }
    for (const char *wrong : {"-", "+2147483648", "99999999999x", "9999999999 9", "--99999999999", "1e10"})
        EXPECT_FALSE(parse_set_cookie(std::string("test=value; Max-Age=") + wrong)->max_age().has_value()) << wrong;
}

// max_age() takes a qb::duration, which holds 292 years of seconds: past the 68 of an int, it was another lifetime.
TEST_F(CookieTest, MaxAgeOfADurationNeverNarrows) {
    const auto max_age = [](qb::duration ttl) {
        return Cookie("a", "b").max_age(ttl).max_age();
    };
    using std::chrono::seconds;
    EXPECT_EQ(max_age(seconds(2147483647)), 2147483647);
    EXPECT_EQ(max_age(seconds(2147483648)), 2147483647); // was -2147483648: delete at once
    EXPECT_EQ(max_age(seconds(4294967296)), 2147483647); // was 0: the same
    EXPECT_EQ(max_age(qb::duration::max()), 2147483647);
    EXPECT_EQ(max_age(qb::duration::min()), std::numeric_limits<int>::min());
    EXPECT_EQ(max_age(-seconds(1)), -1);
    EXPECT_EQ(max_age(qb::duration::zero()), 0);
    // 0 is the order to delete the cookie, and half a second of life is not that order.
    EXPECT_EQ(max_age(std::chrono::milliseconds(500)), 1);
    EXPECT_EQ(max_age(qb::duration(1)), 1);
    EXPECT_EQ(max_age(std::chrono::milliseconds(1500)), 1);
    EXPECT_EQ(max_age(-std::chrono::milliseconds(500)), 0);
}

// A lifetime that ends past the clock ends with it: the sum overflowed, and a cookie of 292 years was expired.
TEST_F(CookieTest, ExpiresInPastTheClockIsItsLastInstant) {
    const auto now = std::chrono::system_clock::now();
    for (const qb::duration ttl : {qb::duration::max(), qb::duration(std::chrono::hours(24 * 365 * 290))}) {
        const Cookie cookie = Cookie("a", "b").expires_in(ttl);
        ASSERT_TRUE(cookie.expires().has_value());
        EXPECT_GT(*cookie.expires(), now + std::chrono::hours(24 * 365 * 200));
        const auto read = parse_set_cookie(cookie.to_header());
        ASSERT_TRUE(read.has_value() && read->expires().has_value()) << cookie.to_header();
        EXPECT_GT(*read->expires(), now + std::chrono::hours(24 * 365 * 200));
    }
    const Cookie gone = Cookie("a", "b").expires_in(qb::duration::min());
    EXPECT_LT(*gone.expires(), now - std::chrono::hours(24 * 365 * 200));
}

TEST_F(CookieTest, ExpiresPastTheClockLivesAndBeforeItIsExpired) {
    const auto ahead = parse_set_cookie("a=b; Expires=Fri, 31 Dec 9999 23:59:59 GMT");
    ASSERT_TRUE(ahead.has_value() && ahead->expires().has_value());
    EXPECT_GT(*ahead->expires(), std::chrono::system_clock::now());
    const auto old = parse_set_cookie("a=b; Expires=Mon, 01 Jan 0001 00:00:00 GMT");
    ASSERT_TRUE(old.has_value() && old->expires().has_value());
    EXPECT_LT(*old->expires(), std::chrono::system_clock::time_point{});
    // Written again, it is still a date a user agent reads as past: one before 1601 it ignores, and keeps the cookie.
    const auto header = old->to_header();
    const auto year   = std::stoi(header.substr(header.find("Expires=") + 20, 4));
    EXPECT_GE(year, 1601) << header;
    EXPECT_LT(year, 1971) << header;
    EXPECT_NE(Cookie("a", "b").expires(std::chrono::system_clock::time_point::min()).to_header().find("Expires="), std::string::npos);
}

TEST_F(CookieTest, MaxAgeCaseInsensitive) {
    // Test case variations of Max-Age (should all work)
    {
        auto result = parse_set_cookie("test=value; max-age=3600");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(3600, result->max_age().value());
    }

    {
        auto result = parse_set_cookie("test=value; MAX-AGE=3600");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(3600, result->max_age().value());
    }

    {
        auto result = parse_set_cookie("test=value; Max-age=3600");
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->max_age().has_value());
        EXPECT_EQ(3600, result->max_age().value());
    }
}

//////////////////////////////////////////////////
// Cookie::to_header() Optimization Tests
//////////////////////////////////////////////////

TEST_F(CookieTest, ToHeaderOptimizationBasic) {
    Cookie cookie("test", "value");

    std::string header = cookie.to_header();

    // Basic format verification
    EXPECT_EQ("test=value; Path=/", header);
}

TEST_F(CookieTest, ToHeaderOptimizationWithAllAttributes) {
    Cookie cookie("session", "abc123");
    cookie.domain(".example.com").path("/api").max_age(std::chrono::seconds(7200)).secure(true).http_only(true).same_site(SameSite::Strict);

    std::string header = cookie.to_header();

    // Verify all attributes are present
    EXPECT_NE(header.find("session=abc123"), std::string::npos);
    EXPECT_NE(header.find("Domain=.example.com"), std::string::npos);
    EXPECT_NE(header.find("Path=/api"), std::string::npos);
    EXPECT_NE(header.find("Max-Age=7200"), std::string::npos);
    EXPECT_NE(header.find("Secure"), std::string::npos);
    EXPECT_NE(header.find("HttpOnly"), std::string::npos);
    EXPECT_NE(header.find("SameSite=Strict"), std::string::npos);

    // Verify format starts with name=value
    EXPECT_EQ(header.find("session="), 0);                   // Starts with session=
    EXPECT_NE(header.find("; Max-Age="), std::string::npos); // Has semicolon before Max-Age
}

TEST_F(CookieTest, ToHeaderOptimizationLargeCookie) {
    // Test with large name and value (common scenario)
    std::string large_name(256, 'n');
    std::string large_value(4096, 'v');

    Cookie cookie(large_name, large_value);
    cookie.domain(".subdomain.example.com").path("/very/long/path/segment").max_age(std::chrono::seconds(86400));

    std::string header = cookie.to_header();

    // Verify the cookie is correctly formatted even with large content
    EXPECT_NE(header.find(large_name + "=" + large_value), std::string::npos);
    EXPECT_NE(header.find("Domain=.subdomain.example.com"), std::string::npos);
    EXPECT_NE(header.find("Path=/very/long/path/segment"), std::string::npos);
    EXPECT_NE(header.find("Max-Age=86400"), std::string::npos);

    // Verify no buffer overflow or truncation issues
    EXPECT_EQ(header.substr(0, large_name.length()), large_name);
}

TEST_F(CookieTest, ToHeaderOptimizationNoAttributes) {
    // Minimal cookie with only name and value
    Cookie cookie("minimal", "data");

    std::string header = cookie.to_header();

    // Should only have name=value and default Path=/
    EXPECT_EQ("minimal=data; Path=/", header);
}

TEST_F(CookieTest, ToHeaderOptimizationOnlyExpires) {
    Cookie cookie("expiring", "soon");
    auto   future = std::chrono::system_clock::now() + std::chrono::hours(24);
    cookie.expires(future);

    std::string header = cookie.to_header();

    // The Expires attribute must serialize the exact computed time_point via the
    // canonical RFC 1123 formatter, not merely "be present".
    const std::string expected_expires = "Expires=" + qb::http::date::format_http_date(future);
    EXPECT_NE(header.find(expected_expires), std::string::npos);
    EXPECT_NE(header.find("expiring=soon"), std::string::npos);
    // Exact full header for this single-attribute cookie.
    EXPECT_EQ(header, "expiring=soon; " + expected_expires + "; Path=/");
}

TEST_F(CookieTest, ToHeaderOptimizationOnlyMaxAge) {
    Cookie cookie("temp", "data");
    cookie.max_age(std::chrono::seconds(1800)); // 30 minutes

    std::string header = cookie.to_header();

    EXPECT_EQ("temp=data; Max-Age=1800; Path=/", header);
}

TEST_F(CookieTest, ToHeaderOptimizationSameSiteVariations) {
    // Test SameSite=None
    {
        Cookie cookie("s1", "v1");
        cookie.same_site(SameSite::None);
        EXPECT_EQ("s1=v1; Path=/; SameSite=None", cookie.to_header());
    }

    // Test SameSite=Lax
    {
        Cookie cookie("s2", "v2");
        cookie.same_site(SameSite::Lax);
        EXPECT_EQ("s2=v2; Path=/; SameSite=Lax", cookie.to_header());
    }

    // Test SameSite=Strict
    {
        Cookie cookie("s3", "v3");
        cookie.same_site(SameSite::Strict);
        EXPECT_EQ("s3=v3; Path=/; SameSite=Strict", cookie.to_header());
    }
}

TEST_F(CookieTest, ToHeaderOptimizationAttributeOrdering) {
    // Verify consistent attribute ordering
    Cookie cookie("ordered", "test");
    cookie.max_age(std::chrono::seconds(3600)).domain("example.com").path("/secure").secure(true).http_only(true).same_site(SameSite::Lax);

    std::string header = cookie.to_header();

    // Expected order: name=value; Max-Age; Domain; Path; Secure; HttpOnly; SameSite
    size_t pos_max_age   = header.find("Max-Age");
    size_t pos_domain    = header.find("Domain");
    size_t pos_path      = header.find("Path");
    size_t pos_secure    = header.find("Secure");
    size_t pos_http_only = header.find("HttpOnly");
    size_t pos_same_site = header.find("SameSite");

    // Verify ordering
    EXPECT_LT(pos_max_age, pos_domain);
    EXPECT_LT(pos_domain, pos_path);
    EXPECT_LT(pos_path, pos_secure);
    EXPECT_LT(pos_secure, pos_http_only);
    EXPECT_LT(pos_http_only, pos_same_site);
}

TEST_F(CookieTest, ToHeaderOptimizationWithEmptyPath) {
    // Test that empty path is handled correctly
    Cookie cookie("empty_path", "value");
    cookie.path("");

    std::string header = cookie.to_header();

    // Empty path should not be included in header (implementation skips empty)
    // Path defaults to "/" in constructor, so setting it to empty is different
    EXPECT_EQ(header.find("Path="), std::string::npos);
}

TEST_F(CookieTest, ToHeaderOptimizationSpecialCharactersInValue) {
    // Test special characters that might need escaping (implementation dependent)
    Cookie cookie("special", "value with spaces!@#$%");

    std::string header = cookie.to_header();

    // Verify basic structure is maintained
    EXPECT_EQ(header.substr(0, 8), "special=");
    EXPECT_NE(header.find("Path=/"), std::string::npos);
}

TEST_F(CookieTest, ToHeaderRejectsSetCookieAttributeInjection) {
    EXPECT_THROW((void) Cookie("bad;name", "value").to_header(), std::runtime_error);
    EXPECT_THROW((void) Cookie("name", "value; HttpOnly").to_header(), std::runtime_error);

    Cookie bad_domain("name", "value");
    bad_domain.domain("example.com; Secure");
    EXPECT_THROW((void) bad_domain.to_header(), std::runtime_error);

    Cookie bad_path("name", "value");
    bad_path.path("/; Secure");
    EXPECT_THROW((void) bad_path.to_header(), std::runtime_error);
}

//////////////////////////////////////////////////
// Round-trip Tests (parse -> to_header -> parse)
//////////////////////////////////////////////////

TEST_F(CookieTest, MaxAgeRoundTrip) {
    // Set-Cookie -> parse -> to_header -> parse
    std::string original = "session=abc123; Max-Age=3600; Path=/; Secure";

    auto parsed = parse_set_cookie(original);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(3600, parsed->max_age().value());

    // Serialize and re-parse
    std::string serialized = parsed->to_header();
    auto        reparsed   = parse_set_cookie(serialized);

    ASSERT_TRUE(reparsed.has_value());
    EXPECT_EQ("session", reparsed->name());
    EXPECT_EQ("abc123", reparsed->value());
    // Max-Age should survive round-trip
    EXPECT_TRUE(reparsed->max_age().has_value());
    EXPECT_EQ(3600, reparsed->max_age().value());
}

//////////////////////////////////////////////////
// Coverage Wave-2: parse_cookies / parse_set_cookie edge branches
//////////////////////////////////////////////////

// parse_cookies with set_cookie_header=true exercises is_cookie_attribute's
// Set-Cookie attribute filtering. Known attributes (Path,
// Domain, Secure, ...) must be dropped, real name=value pairs kept.
TEST_F(CookieTest, ParseCookiesSetCookieHeaderFiltersKnownAttributes) {
    auto cookies = parse_cookies(std::string("sid=xyz; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax"), true);
    // Only the real cookie pair survives; every attribute name is filtered.
    EXPECT_EQ(1u, cookies.size());
    ASSERT_TRUE(cookies.find("sid") != cookies.end());
    EXPECT_EQ("xyz", cookies["sid"]);
    EXPECT_TRUE(cookies.find("Path") == cookies.end());
    EXPECT_TRUE(cookies.find("Domain") == cookies.end());
    EXPECT_TRUE(cookies.find("Secure") == cookies.end());
    EXPECT_TRUE(cookies.find("SameSite") == cookies.end());
}

// is_cookie_attribute's legacy/empty branch: a name that
// begins with '$' (RFC 2109 legacy) is treated as an attribute and dropped.
TEST_F(CookieTest, ParseCookiesDropsDollarPrefixedLegacyAttributes) {
    // $Version / $Path are legacy attributes; "real" must survive in both modes.
    for (bool set_cookie : {true, false}) {
        auto cookies = parse_cookies(std::string("$Version=1; real=ok; $Path=/"), set_cookie);
        EXPECT_TRUE(cookies.find("$Version") == cookies.end()) << set_cookie;
        EXPECT_TRUE(cookies.find("$Path") == cookies.end()) << set_cookie;
        ASSERT_TRUE(cookies.find("real") != cookies.end()) << set_cookie;
        EXPECT_EQ("ok", cookies["real"]);
    }
}

// parse_cookies enforces the 16KB DoS guard.
TEST_F(CookieTest, ParseCookiesRejectsOver16KBHeader) {
    std::string huge = "a=" + std::string(16 * 1024 + 1, 'x');
    EXPECT_THROW((void) parse_cookies(huge, false), std::runtime_error);
}

// A part of a request header with no '=' is a nameless cookie, which a browser sends as its value alone (RFC 6265bis):
// it has no name to be read by. Read as a name with an empty value, one planted before `__Host-csrf=...` hid the real
// cookie from the exact-name read.
TEST_F(CookieTest, ParseCookiesDropsARequestPairWithoutAnEqualsSign) {
    auto cookies = parse_cookies(std::string("flag; k=v; =; =v"), false);
    EXPECT_TRUE(cookies.find("flag") == cookies.end());
    EXPECT_TRUE(cookies.find("") == cookies.end());
    ASSERT_TRUE(cookies.find("k") != cookies.end());
    EXPECT_EQ("v", cookies["k"]);
    EXPECT_EQ(cookies.size(), 1u);
}

// What a browser may send, kept byte for byte: only a control character other than HTAB costs a pair (these
// are the shapes no case pinned before).
TEST_F(CookieTest, ParseCookiesKeepsEveryByteButAControlCharacter) {
    auto cookies =
        parse_cookies(std::string("a\tb=1; v=\xc3\xa9; a$b=2; q=\" x \"; cap=\"") + std::string(COOKIE_VALUE_MAX, 'c') + "\"", false);
    EXPECT_EQ("1", cookies["a\tb"]) << "a tab inside a name is part of it";
    EXPECT_EQ("\xc3\xa9", cookies["v"]) << "a UTF-8 value";
    EXPECT_EQ("2", cookies["a$b"]) << "only a leading '$' is a legacy attribute";
    EXPECT_EQ(" x ", cookies["q"]) << "the whitespace inside the quotes is the value's";
    EXPECT_EQ(COOKIE_VALUE_MAX, cookies["cap"].size()) << "the cap counts the value, not its quotes";
}

// In set_cookie_header mode, a bare attribute name before a separator is
// recognised and dropped rather than emitted by the is_cookie_attribute filter.
TEST_F(CookieTest, ParseCookiesBareAttributeNameBeforeSeparatorIsDropped) {
    auto cookies = parse_cookies(std::string("Secure; real=v"), true);
    EXPECT_TRUE(cookies.find("Secure") == cookies.end());
    ASSERT_TRUE(cookies.find("real") != cookies.end());
    EXPECT_EQ("v", cookies["real"]);
}

// A quoted value over COOKIE_VALUE_MAX costs its pair (it used to throw for the header).
TEST_F(CookieTest, ParseCookiesQuotedValueOverMaxPlainCharRejected) {
    // A quoted value of COOKIE_VALUE_MAX+1 characters costs its pair.
    std::string header  = "big=\"" + std::string(COOKIE_VALUE_MAX + 1, 'a') + "\"; ok=1";
    auto        cookies = parse_cookies(header, false);
    EXPECT_TRUE(cookies.find("big") == cookies.end());
    EXPECT_EQ("1", cookies["ok"]);
}

// A quoted value whose backslash pair takes it over COOKIE_VALUE_MAX costs its pair: nothing inside is unescaped.
TEST_F(CookieTest, ParseCookiesQuotedValueOverMaxEscapedCharRejected) {
    // COOKIE_VALUE_MAX plain characters and a backslash pair, both bytes of the value: over the cap, the pair dropped.
    std::string header  = "big=\"" + std::string(COOKIE_VALUE_MAX, 'a') + "\\q\"; ok=1";
    auto        cookies = parse_cookies(header, false);
    EXPECT_TRUE(cookies.find("big") == cookies.end());
    EXPECT_EQ("1", cookies["ok"]);
}

// parse_set_cookie with no ';' separator: the whole header is the cookie-pair
// and the attribute string stays empty (parse_set_cookie, first_semi == npos).
TEST_F(CookieTest, ParseSetCookieNoSemicolonWholeHeaderIsPair) {
    auto result = parse_set_cookie("only=pair");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ("only", result->name());
    EXPECT_EQ("pair", result->value());
    EXPECT_FALSE(result->secure());
    EXPECT_FALSE(result->same_site().has_value());
}

// parse_set_cookie returns nullopt when the cookie-pair has no '=' or an empty
// name (parse_set_cookie, eq_pos validity check).
TEST_F(CookieTest, ParseSetCookieInvalidPairReturnsNullopt) {
    EXPECT_FALSE(parse_set_cookie("novalue; Path=/").has_value());    // no '='
    EXPECT_FALSE(parse_set_cookie("=emptyname; Path=/").has_value()); // eq_pos == 0
}

// Quoted attribute value is unquoted (parse_set_cookie, attribute-value unquoting): Path="/x" -> /x.
TEST_F(CookieTest, ParseSetCookieUnquotesAttributeValue) {
    auto result = parse_set_cookie("test=value; Path=\"/quoted/path\"; Domain=\"ex.com\"");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ("/quoted/path", result->path());
    EXPECT_EQ("ex.com", result->domain());
}

// parse_set_cookie SameSite=Strict and SameSite=None branches
// (parse_set_cookie, SameSite branches); the Lax branch is already covered elsewhere.
TEST_F(CookieTest, ParseSetCookieSameSiteStrictAndNone) {
    {
        auto result = parse_set_cookie("test=value; SameSite=Strict");
        ASSERT_TRUE(result.has_value());
        ASSERT_TRUE(result->same_site().has_value());
        EXPECT_EQ(SameSite::Strict, result->same_site().value());
    }
    {
        auto result = parse_set_cookie("test=value; SameSite=None");
        ASSERT_TRUE(result.has_value());
        ASSERT_TRUE(result->same_site().has_value());
        EXPECT_EQ(SameSite::None, result->same_site().value());
    }
}

// The jar is keyed case-insensitively (names fold through qb::icase_unordered_map), but remove()
// takes a `const std::string &` — the one key form the container's erase looked up UNFOLDED. A
// cookie whose name has an upper-case letter could be added and found, never removed (Huly
// QB-279, fixed in qb's icase_basic_map). The fixture's lower-case names never showed it.
TEST_F(CookieJarTest, RemoveFindsANameWrittenWithUpperCaseLetters) {
    CookieJar mixed;
    mixed.add("SessionId", "abc");
    mixed.add("theme", "dark");
    ASSERT_TRUE(mixed.has("SessionId"));

    EXPECT_TRUE(mixed.remove("SessionId")) << "the cookie it was added under";
    EXPECT_FALSE(mixed.has("sessionid"));
    EXPECT_EQ(mixed.size(), 1u);
    EXPECT_TRUE(mixed.remove("THEME")) << "a name spelled differently";
    EXPECT_EQ(mixed.size(), 0u);
    EXPECT_FALSE(mixed.remove("SessionId")) << "a second removal finds nothing";
}

// A request's Cookie header may come as several field lines -- HTTP/2 and HTTP/3 let a client split it into one
// line per cookie-pair (RFC 9113 8.2.3, RFC 9114 4.2.1) -- and parse_cookie_header() read only the first one
// (Huly QB-1174). Every line is read now, as if joined with "; ".
TEST(RequestCookieHeader, EveryCookieLineIsReadAsIfJoined) {
    Request req;
    req.add_header("cookie", "a=1");
    req.add_header("Cookie", "b=2; c=3");
    req.parse_cookie_header();
    EXPECT_EQ(req.cookie_value("a"), "1");
    EXPECT_EQ(req.cookie_value("b"), "2") << "the second line was dropped";
    EXPECT_EQ(req.cookie_value("c"), "3");

    Request dup; // a name's first value wins, across lines as within one
    dup.add_header("cookie", "k=first; k=second");
    dup.add_header("cookie", "k=third");
    dup.add_header("cookie", "K=fourth; Other=1");
    dup.parse_cookie_header();
    EXPECT_EQ(dup.cookie_value("k"), "first");
    EXPECT_EQ(dup.cookies().size(), 2u);
    ASSERT_NE(dup.cookie("OTHER"), nullptr);
    EXPECT_EQ(dup.cookie("OTHER")->name(), "other") << "a request's cookie is told by its name in lower case, however it was sent";
}

TEST(RequestCookieHeader, ARefusedLineLeavesNoCookie) {
    Request req; // only a header over max_cookie_header_size is refused, and then wholly
    req.add_header("cookie", "a=1");
    req.add_header("cookie", "big=" + std::string(max_cookie_header_size, 'v'));
    EXPECT_THROW(req.parse_cookie_header(), std::runtime_error);
    EXPECT_EQ(req.cookie("a"), nullptr) << "a refused header yields no cookie, not the lines before the refused one";

    Request bad_pair; // a malformed pair costs that pair: a cookie another host planted does not empty the jar
    bad_pair.add_header("cookie", "a=1");
    bad_pair.add_header("cookie", std::string(COOKIE_NAME_MAX + 1, 'n') + "=v; bell=x\ay; tab=x\ty; quote=\"open");
    EXPECT_NO_THROW(bad_pair.parse_cookie_header());
    EXPECT_EQ(bad_pair.cookie_value("a"), "1");
    EXPECT_EQ(bad_pair.cookie("bell"), nullptr);
    EXPECT_EQ(bad_pair.cookie_value("tab"), "x\ty") << "a tab is no control character here (RFC 6265bis 5.6)";
    EXPECT_EQ(bad_pair.cookie_value("quote"), "\"open") << "an unclosed quote is a byte of the value";

    Request none; // no header, an empty one: no cookie, no throw
    EXPECT_NO_THROW(none.parse_cookie_header());
    none.add_header("cookie", "");
    EXPECT_NO_THROW(none.parse_cookie_header());
    EXPECT_EQ(none.cookie("a"), nullptr);
}

// The size cap is the header's, whatever its lines (Huly QB-1174): two lines of 10 KiB each pass the
// per-line check and, joined, exceed max_cookie_header_size.
namespace {
/// A Cookie line of exactly @p size bytes: cookie-pairs `<tag><i>=vvv...` of at most 1000-byte values.
std::string
cookie_line(char const tag, std::size_t const size) {
    std::string line;
    for (int i = 0; line.size() < size; ++i) {
        if (!line.empty())
            line += "; ";
        std::string const name = std::string(1, tag) + std::to_string(i) + "=";
        line += name + std::string(std::min<std::size_t>(1000, size > line.size() + name.size() ? size - line.size() - name.size() : 1), 'v');
    }
    line.resize(size); // the last value trimmed to the size
    return line;
}
} // namespace

TEST(RequestCookieHeader, TheSizeCapIsTheJoinedHeaders) {
    ASSERT_EQ(cookie_line('a', 10 * 1024).size(), 10u * 1024u);
    Request one;
    one.add_header("cookie", cookie_line('a', 10 * 1024));
    EXPECT_NO_THROW(one.parse_cookie_header());
    EXPECT_NE(one.cookie("a0"), nullptr);

    Request split;
    split.add_header("cookie", cookie_line('a', 10 * 1024));
    split.add_header("cookie", cookie_line('b', 10 * 1024));
    EXPECT_THROW(split.parse_cookie_header(), std::runtime_error);
    EXPECT_EQ(split.cookie("a0"), nullptr);

    // At the cap exactly, the lines joined with "; ": accepted; one more line of one byte: refused.
    Request at_cap;
    at_cap.add_header("cookie", cookie_line('a', 8000));
    at_cap.add_header("cookie", cookie_line('b', max_cookie_header_size - 8000 - 2));
    EXPECT_NO_THROW(at_cap.parse_cookie_header());
    EXPECT_NE(at_cap.cookie("b0"), nullptr);
    at_cap.add_header("cookie", "c");
    EXPECT_THROW(at_cap.parse_cookie_header(), std::runtime_error);
}

// A received trailer field is also added to the header fields, after the header section's values: a Cookie line
// in a trailer section is never read as a cookie (RFC 9110 §6.5.1) -- an intermediary that filters the header
// section's cookies would otherwise be bypassed (Huly QB-1174). store_received_trailer() is how the three
// protocols merge a trailer field.
TEST(RequestCookieHeader, ACookieLineOfTheTrailerSectionIsNotRead) {
    Request req;
    req.add_header("cookie", "sid=abc");
    qb::http::detail::store_received_trailer(req, "cookie", "admin=1; sid=forged");
    ASSERT_EQ(req.header("cookie", 1), "admin=1; sid=forged"); // merged into the header fields, as in 3.x
    req.parse_cookie_header();
    EXPECT_EQ(req.cookie_value("sid"), "abc");
    EXPECT_EQ(req.cookie("admin"), nullptr);

    Request only_trailer; // no header-section Cookie at all
    qb::http::detail::store_received_trailer(only_trailer, "cookie", "admin=1");
    only_trailer.parse_cookie_header();
    EXPECT_EQ(only_trailer.cookie("admin"), nullptr);

    Request other_trailer; // a trailer of another name leaves every header line read
    other_trailer.add_header("cookie", "a=1");
    other_trailer.add_header("cookie", "b=2");
    qb::http::detail::store_received_trailer(other_trailer, "x-checksum", "deadbeef");
    other_trailer.parse_cookie_header();
    EXPECT_EQ(other_trailer.cookie_value("b"), "2");
}

// A request cookie's name is every byte a browser sends before its '=' but the whitespace around it, a control
// character dropping the pair: a name with whitespace inside is a name of its own, as is one a PHP or a UTF-8 server
// sets (`cart[1]`, `user:id`). `__Host -csrf` was read as `__Host-csrf`, the name a browser protects, so a cookie
// another host planted under it took the real one's place; a later form dropped every name that
// is not a token, browsers' included.
TEST_F(CookieTest, ParseCookiesKeepsTheWhitespaceInsideANameAndTrimsItsEnds) {
    auto cookies = parse_cookies(std::string("__Host -csrf=planted; __Host-csrf=real;  a =1 ; b= two words  ;c=3 ; d/e=4; "
                                             "cart[1]=5; user:id=6; \tt\t=7; \xc3\xa9t\xc3\xa9=8; bad\x01name=9"),
                                 false);
    ASSERT_TRUE(cookies.find("__Host -csrf") != cookies.end());
    EXPECT_EQ("planted", cookies["__Host -csrf"]);
    ASSERT_TRUE(cookies.find("__Host-csrf") != cookies.end());
    EXPECT_EQ("real", cookies["__Host-csrf"]);
    ASSERT_TRUE(cookies.find("a") != cookies.end());
    EXPECT_EQ("1", cookies["a"]);
    EXPECT_EQ("two words", cookies["b"]); // the whitespace inside an unquoted value stays, the trailing goes
    EXPECT_EQ("3", cookies["c"]);
    EXPECT_EQ("4", cookies["d/e"]);
    EXPECT_EQ("5", cookies["cart[1]"]);
    EXPECT_EQ("6", cookies["user:id"]);
    EXPECT_EQ("7", cookies["t"]) << "a tab around a name is trimmed like a space";
    EXPECT_EQ("8", cookies["\xc3\xa9t\xc3\xa9"]);
    EXPECT_TRUE(cookies.find("bad\x01name") == cookies.end()) << "a control character costs the pair";
    EXPECT_EQ(cookies.size(), 10u);
}

TEST_F(CookieTest, ParseCookiePairsKeepsTheOrderTheSpellingAndEveryDuplicate) {
    const auto pairs = parse_cookie_pairs("__host-csrf=a; __Host-csrf=b; __Host-csrf=c; x=1", false);
    ASSERT_EQ(pairs.size(), 4u);
    EXPECT_EQ(pairs[0], (std::pair<std::string, std::string>{"__host-csrf", "a"}));
    EXPECT_EQ(pairs[1], (std::pair<std::string, std::string>{"__Host-csrf", "b"}));
    EXPECT_EQ(pairs[2], (std::pair<std::string, std::string>{"__Host-csrf", "c"}));
    EXPECT_EQ(pairs[3], (std::pair<std::string, std::string>{"x", "1"}));
    EXPECT_TRUE(parse_cookie_pairs("a=\x01", false).empty()) << "the same drops as parse_cookies";
    EXPECT_THROW((void) parse_cookie_pairs("a=" + std::string(max_cookie_header_size, 'v'), false), std::runtime_error);
}

TEST(RequestCookieHeader, CookieValueExactReadsTheFirstPairOfThatExactName) {
    Request req; // the jar keeps the first pair of ANY case: the planted lower-case one
    req.add_header("cookie", "__host-csrf=planted; __Host -csrf=spaced");
    req.add_header("cookie", "__Host-csrf=real; __Host-csrf=later");
    req.parse_cookie_header();
    EXPECT_EQ(req.cookie_value("__Host-csrf"), "planted");
    EXPECT_EQ(req.cookie_value_exact("__Host-csrf"), "real") << "the look-alikes sent first hide the real one";
    EXPECT_EQ(req.cookie_value_exact("__host-csrf"), "planted");
    EXPECT_EQ(req.cookie_value_exact("__Host -csrf"), "spaced") << "a name of its own";
    EXPECT_EQ(req.cookie_value_exact("absent"), "");

    Request trailer; // a trailer's line is no more read by name than by jar
    trailer.add_header("cookie", "__host-csrf=planted");
    qb::http::detail::store_received_trailer(trailer, "cookie", "__Host-csrf=forged");
    trailer.parse_cookie_header();
    EXPECT_EQ(trailer.cookie_value_exact("__Host-csrf"), "");
    trailer.trailers() = {}; // nor once the program wrote over its trailers, or added a line of its own (Huly QB-1436)
    trailer.parse_cookie_header();
    EXPECT_EQ(trailer.cookie_value_exact("__Host-csrf"), "");
    trailer.add_header("cookie", "added=1");
    trailer.parse_cookie_header();
    EXPECT_EQ(trailer.cookie_value_exact("__Host-csrf"), "");
    EXPECT_EQ(trailer.cookies().size(), 2u) << "the header section's and the program's";
    EXPECT_EQ(trailer.cookie_value_exact("added"), "1");

    Request refused; // a header the parse refused (over max_cookie_header_size) yields no cookie, by name or by jar
    refused.add_header("cookie", "__Host-csrf=real");
    refused.add_header("cookie", "big=" + std::string(max_cookie_header_size, 'v'));
    EXPECT_THROW(refused.parse_cookie_header(), std::runtime_error);
    EXPECT_EQ(refused.cookie_value_exact("__Host-csrf"), "");

    Request bare; // a bare `__Host-csrf` sent first is a nameless cookie: it hides nothing
    bare.add_header("cookie", "__Host-csrf; __Host-csrf=real");
    bare.parse_cookie_header();
    EXPECT_EQ(bare.cookie_value_exact("__Host-csrf"), "real");
    EXPECT_EQ(bare.cookie_value("__Host-csrf"), "real");
}
