/**
 * @file qbm/http/tests/unit/http1/llhttp-identifiers.cpp
 * @brief A program that includes qbm-http keeps its own words, those of the vendored parser's functions among them.
 *
 * The parser's functions link under names of their own (`qb_llhttp_execute`), and were renamed by macros in the public
 * header: a program's own member, function or variable of the same spelling was rewritten with them wherever it stood
 * after the include, so a member declared before it was not found any more (Huly QB-1284). Every spelling is declared here
 * before the include and used after it, and the parser is still called by its `http_` names, as in 3.3.0.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>
#include <string>
#include <string_view>

// Every function the vendored parser defines (not-qb/llhttp/src/link_names.h).
// clang-format off
#define QBM_HTTP_TEST_PARSER_NAMES(X) \
    X(http__after_headers_complete) X(http__after_message_complete) X(http__before_headers_complete) X(http__debug)             \
    X(http__internal__c_and_flags) X(http__internal__c_is_equal_content_length) X(http__internal__c_is_equal_method)            \
    X(http__internal__c_is_equal_upgrade) X(http__internal__c_load_header_state) X(http__internal__c_load_http_major)           \
    X(http__internal__c_load_http_minor) X(http__internal__c_load_initial_message_completed) X(http__internal__c_load_method)   \
    X(http__internal__c_load_type) X(http__internal__c_mul_add_content_length) X(http__internal__c_mul_add_content_length_1)    \
    X(http__internal__c_mul_add_status_code) X(http__internal__c_or_flags) X(http__internal__c_or_flags_1)                      \
    X(http__internal__c_or_flags_29) X(http__internal__c_or_flags_30) X(http__internal__c_or_flags_32)                          \
    X(http__internal__c_or_flags_5) X(http__internal__c_or_flags_6) X(http__internal__c_or_flags_7)                             \
    X(http__internal__c_or_flags_8) X(http__internal__c_store_header_state) X(http__internal__c_store_http_major)               \
    X(http__internal__c_store_http_minor) X(http__internal__c_store_method) X(http__internal__c_test_flags)                     \
    X(http__internal__c_test_flags_2) X(http__internal__c_test_flags_3) X(http__internal__c_test_flags_4)                       \
    X(http__internal__c_test_lenient_flags) X(http__internal__c_test_lenient_flags_1)                                           \
    X(http__internal__c_test_lenient_flags_21) X(http__internal__c_test_lenient_flags_22)                                       \
    X(http__internal__c_test_lenient_flags_24) X(http__internal__c_test_lenient_flags_26)                                       \
    X(http__internal__c_test_lenient_flags_3) X(http__internal__c_test_lenient_flags_4)                                         \
    X(http__internal__c_test_lenient_flags_5) X(http__internal__c_test_lenient_flags_8)                                         \
    X(http__internal__c_test_lenient_flags_9) X(http__internal__c_update_content_length) X(http__internal__c_update_finish)     \
    X(http__internal__c_update_finish_1) X(http__internal__c_update_finish_3) X(http__internal__c_update_header_state)          \
    X(http__internal__c_update_header_state_1) X(http__internal__c_update_header_state_11)                                      \
    X(http__internal__c_update_header_state_12) X(http__internal__c_update_header_state_3)                                      \
    X(http__internal__c_update_header_state_8) X(http__internal__c_update_http_major) X(http__internal__c_update_http_minor)    \
    X(http__internal__c_update_initial_message_completed) X(http__internal__c_update_status_code)                               \
    X(http__internal__c_update_type) X(http__internal__c_update_type_1) X(http__internal__c_update_upgrade)                     \
    X(http__internal_execute) X(http__internal_init) X(http__on_body)                                                           \
    X(http__on_chunk_complete) X(http__on_chunk_extension_name) X(http__on_chunk_extension_name_complete)                       \
    X(http__on_chunk_extension_value) X(http__on_chunk_extension_value_complete) X(http__on_chunk_header)                       \
    X(http__on_header_field) X(http__on_header_field_complete) X(http__on_header_value) X(http__on_header_value_complete)       \
    X(http__on_headers_complete) X(http__on_message_begin) X(http__on_message_complete) X(http__on_method)                      \
    X(http__on_method_complete) X(http__on_protocol) X(http__on_protocol_complete) X(http__on_reset) X(http__on_status)         \
    X(http__on_status_complete) X(http__on_url) X(http__on_url_complete) X(http__on_version) X(http__on_version_complete)       \
    X(http_alloc) X(http_errno_name) X(http_execute) X(http_finish) X(http_free) X(http_get_errno) X(http_get_error_pos)        \
    X(http_get_error_reason) X(http_get_http_major) X(http_get_http_minor) X(http_get_method) X(http_get_status_code)           \
    X(http_get_type) X(http_get_upgrade) X(http_init) X(http_message_needs_eof) X(http_method_name) X(http_pause) X(http_reset) \
    X(http_resume) X(http_resume_after_upgrade) X(http_set_error_reason) X(http_set_lenient_chunked_length)                     \
    X(http_set_lenient_data_after_close) X(http_set_lenient_header_value_relaxed) X(http_set_lenient_headers)                   \
    X(http_set_lenient_keep_alive) X(http_set_lenient_optional_cr_before_lf) X(http_set_lenient_optional_crlf_after_chunk)      \
    X(http_set_lenient_optional_lf_after_cr) X(http_set_lenient_spaces_after_chunk_size) X(http_set_lenient_transfer_encoding)  \
    X(http_set_lenient_version) X(http_settings_init) X(http_should_keep_alive) X(http_status_name)
// clang-format on

#define QBM_HTTP_TEST_MEMBER(name) int name = 0;

namespace program {
struct before {
    QBM_HTTP_TEST_PARSER_NAMES(QBM_HTTP_TEST_MEMBER)
};
} // namespace program

#include <qbm/http/http.h>
#include <qbm/http/vendor/llhttp.h>

namespace program {
struct after {
    QBM_HTTP_TEST_PARSER_NAMES(QBM_HTTP_TEST_MEMBER)
};
} // namespace program

#define QBM_HTTP_TEST_SPELT(name) #name
#define QBM_HTTP_TEST_AS_READ(name) QBM_HTTP_TEST_SPELT(name)

namespace llhttp_identifiers_test {

TEST(LlhttpIdentifiers, AProgramsOwnWordsAreLeftAsItWritesThem) {
    program::before before;
    program::after  after;
    int             count = 0;
#define QBM_HTTP_TEST_USE(name)                           \
    {                                                     \
        int const name = ++count;                         \
        before.name    = name;                            \
        after.name     = before.name;                     \
        EXPECT_EQ(after.name, count);                     \
        EXPECT_STREQ(#name, QBM_HTTP_TEST_AS_READ(name)); \
    }
    QBM_HTTP_TEST_PARSER_NAMES(QBM_HTTP_TEST_USE)
#undef QBM_HTTP_TEST_USE
    EXPECT_EQ(count, 125);
}

// What a 3.3.0 program could do with the header qbm-http includes: drive the parser itself, by its `http_` names.
struct heard {
    std::string url;
    bool        keep_alive = false;
    bool        to_the_end = true;
};

TEST(LlhttpIdentifiers, TheParserIsCalledByItsOwnNames) {
    http_settings_t settings;
    http_settings_init(&settings);
    settings.on_url = [](http_t *parser, const char *at, size_t length) {
        static_cast<heard *>(parser->data)->url.append(at, length);
        return 0;
    };
    settings.on_message_complete = [](http_t *parser) {
        auto &message      = *static_cast<heard *>(parser->data);
        message.keep_alive = http_should_keep_alive(parser);
        message.to_the_end = http_message_needs_eof(parser);
        return 0;
    };
    heard  message;
    http_t parser;
    http_init(&parser, HTTP_REQUEST, &settings);
    parser.data                        = &message;
    constexpr std::string_view request = "GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
    EXPECT_EQ(http_execute(&parser, request.data(), request.size()), HPE_OK);
    EXPECT_EQ(message.url, "/a");
    EXPECT_TRUE(message.keep_alive);
    EXPECT_FALSE(message.to_the_end);
    EXPECT_EQ(http_get_http_major(&parser), 1);
    EXPECT_EQ(http_get_http_minor(&parser), 0);
    EXPECT_STREQ(http_method_name(static_cast<http_method_t>(http_get_method(&parser))), "GET");
    EXPECT_EQ(::http_finish(&parser), HPE_OK);

    http_errno_t (*const run)(http_t *, const char *, size_t) = &http_execute; // its address, too
    http_reset(&parser);
    EXPECT_NE(run(&parser, "\x01", 1), HPE_OK);
    EXPECT_STREQ(http_errno_name(http_get_errno(&parser)), "HPE_INVALID_METHOD");
    EXPECT_NE(http_get_error_reason(&parser), nullptr);
}

} // namespace llhttp_identifiers_test
