/**
 * @file qbm/http/tests/unit/validation/validation-schema.cpp
 * @brief Unit tests for qb::http::validation::SchemaValidator (JSON-Schema subset).
 *
 * Pure-logic coverage of the schema engine: object/array/tuple shapes, required,
 * additionalProperties / additionalItems, the logical combinators (allOf/anyOf/
 * oneOf/not), min/maxProperties, propertyNames, malformed-keyword diagnostics,
 * and error-value-policy propagation through nested schemas. No socket, no loop.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdint>
#include <limits>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

#include <qb/json.h>

#include <qbm/http/validation.h>

using namespace qb::http::validation;

class ValidationSchemaTest : public ::testing::Test {
protected:
    Result result;

    void
    SetUp() override {
        result.clear();
    }
};

// Renders a validation error list to JSON for readable assertion failure messages.
// Kept local to this TU for schema assertions.
static qb::json
validation_errors_to_json(const std::vector<qb::http::validation::Error> &errors) {
    qb::json errors_array = qb::json::array();
    for (const auto &err : errors) {
        qb::json err_obj;
        err_obj["field_path"]    = err.field_path;
        err_obj["rule_violated"] = err.rule_violated;
        err_obj["message"]       = err.message;
        if (err.offending_value.has_value()) {
            err_obj["offending_value"] = err.offending_value.value();
        }
        errors_array.push_back(err_obj);
    }
    return errors_array;
}

// --- JSON Schema pattern (unanchored unless the author supplies anchors) -----

TEST_F(ValidationSchemaTest, PatternSearchesWithinTheString) {
    SchemaValidator validator({{"pattern", "es"}});
    for (const auto &value : {"expression", "es", "before es after", "\nes\n"}) {
        SCOPED_TRACE(value);
        result.clear();
        EXPECT_TRUE(validator.validate(qb::json(value), result));
        EXPECT_TRUE(result.success());
    }
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("absent"), result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].rule_violated, "pattern");
    EXPECT_EQ(result.errors()[0].field_path, "");
}

TEST_F(ValidationSchemaTest, PatternHonoursExplicitAnchorsAndEmptyMatches) {
    SchemaValidator anchored({{"pattern", "^es$"}});
    EXPECT_TRUE(anchored.validate(qb::json("es"), result));
    result.clear();
    EXPECT_FALSE(anchored.validate(qb::json("expression"), result));
    result.clear();
    EXPECT_TRUE(SchemaValidator({{"pattern", ""}}).validate(qb::json("anything"), result));
    result.clear();
    EXPECT_TRUE(SchemaValidator({{"pattern", "a*"}}).validate(qb::json("bbb"), result));
    result.clear();
    EXPECT_TRUE(anchored.validate(qb::json(42), result));
    EXPECT_TRUE(result.success());

    // A start-constrained search is not a whole-value match. Alternation can
    // escape a leading anchor; escaped and bracketed carets are not anchors.
    struct Case {
        const char *pattern;
        const char *value;
        bool        expected;
    };
    for (const auto &test : std::vector<Case>{
             {"^es", "estonia", true},
             {"^es", "before es", false},
             {"^es", "\nes", false},
             {"^es|x", "before x", true},
             {"^es|x", "absent", false},
             {"^es(?:x|y)", "esy suffix", true},
             {"^es\\|x", "es|x suffix", true},
             {"^es[|x]", "es| suffix", true},
             {"\\^es", "before ^es", true},
             {"[^a]+", "aaB", true},
             {"(^es)?x", "before x", true},
             {"^", "anything", true},
             {"^$", "", true},
             {"^$", "\n", false},
             {"[a-z]+$", "a\n", false},
             {"^[a-z]+$", "a\n", false},
             {"^[a-z]+$", "A\na", false},
             {"$", "anything", true},
             {"^[a-z]+$", "AAAa", false},
             {"[a-z]+", "AAAa", true}
         }) {
        SCOPED_TRACE(test.pattern);
        SCOPED_TRACE(test.value);
        result.clear();
        EXPECT_EQ(SchemaValidator({{"pattern", test.pattern}}).validate(qb::json(test.value), result), test.expected);
        EXPECT_EQ(result.success(), test.expected);
    }
}

TEST_F(ValidationSchemaTest, PatternByteClassesAgreeWithRegexSearch) {
    for (const std::string &pattern : std::vector<std::string>{"[a-z]",       "[a-z]+",       "[A-z]+",
                                                               "[0-9A-Fa-f]", "[ab]+",        "[_.]",
                                                               "[|+*?()]",    "[a-cb-d]+",    "[0-9]+",
                                                               "[^a]+",       "[a\\-z]",      "[[:alpha:]]",
                                                               "[a-z]+$",     "[a-z]{2}",     "[a-z]+?",
                                                               "[a-z]|x",     "([a-z])\\1",   "[a-z][0-9]",
                                                               "[a-z]*",      "[a-z]?",       "^[a-z]+$",
                                                               "[a-]",        "[-a]",         std::string("[\0-a]+", 6),
                                                               "[a-\x7f]+",   "[+]+",         std::string("[") + static_cast<char>(0x80) + "]",
                                                               "[A-z]",       "[0-9A-Fa-f_]+"}) {
        SCOPED_TRACE(pattern);
        const std::regex oracle(pattern, std::regex_constants::ECMAScript | std::regex_constants::optimize);
        SchemaValidator  validator({{"pattern", pattern}});
        // The library of Visual Studio 2022 takes `^` and `$` at each line of a value, which ECMAScript does only when asked:
        // it is no reference for these, held by PatternHonoursExplicitAnchorsAndEmptyMatches above.
        const bool by_line = std::regex_search("\na", std::regex("^a")) && (pattern.front() == '^' || pattern.back() == '$');
        const auto check   = [&](const std::string &value) {
            if (by_line && value.find('\n') != std::string::npos)
                return;
            result.clear();
            const bool expected = std::regex_search(value, oracle);
            EXPECT_EQ(validator.validate(qb::json(value), result), expected);
            EXPECT_EQ(result.success(), expected);
            if (!expected) {
                ASSERT_EQ(result.errors().size(), 1u);
                EXPECT_EQ(result.errors()[0].rule_violated, "pattern");
            }
        };
        check("");
        for (unsigned c = 0; c < 256; ++c) {
            SCOPED_TRACE(c);
            check(std::string(1, static_cast<char>(c)));
            check(std::string("X") + static_cast<char>(c) + "X");
            check(std::string(16, static_cast<char>(c)));
        }
        for (const auto &value : {"Aa", "aA", "A0z", "aa", "xx", "ab1", "A\na", "a\n", "AAA_", "12AF"})
            check(value);
    }
}

TEST_F(ValidationSchemaTest, PatternByteClassSearchCoversEveryBlockAndTail) {
    // Each pattern is one class, with or without +, that holds 'a' and not 0xff: a search finds the 'a' wherever it
    // stands. The classes' agreement with std::regex is PatternByteClassesAgreeWithRegexSearch's to hold; asking
    // std::regex here cost p + 1 starts at position p, and took this binary past its ctest timeout under TSan on a
    // loaded host (Huly QB-1205).
    for (const std::string pattern : {"[a-z]+", "[a-z]", "[A-z]", "[0-9A-Fa-f_]+"}) {
        SCOPED_TRACE(pattern);
        SchemaValidator validator({{"pattern", pattern}});
        for (std::size_t size : {1u, 7u, 15u, 16u, 17u, 31u, 32u, 33u, 63u, 64u, 65u, 255u, 256u, 2048u}) {
            SCOPED_TRACE(size);
            std::string value(size, static_cast<char>(0xff));
            result.clear();
            EXPECT_FALSE(validator.validate(qb::json(value), result));
            for (std::size_t pos = 0; pos < size; ++pos) {
                SCOPED_TRACE(pos);
                value[pos] = 'a';
                result.clear();
                EXPECT_TRUE(validator.validate(qb::json(value), result));
                EXPECT_TRUE(result.success());
                value[pos] = static_cast<char>(0xff);
            }
        }
        result.clear();
        EXPECT_TRUE(validator.validate(qb::json(42), result));
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json(std::string(2049, 'a')), result));
        ASSERT_EQ(result.errors().size(), 1u);
        EXPECT_NE(result.errors()[0].message.find("maximum length"), std::string::npos);
    }
}

TEST_F(ValidationSchemaTest, PatternSearchAppliesToNestedValuesAndPropertyNames) {
    SchemaValidator validator(
        {{"type", "object"},
         {"propertyNames", {{"pattern", "key"}}},
         {"additionalProperties", {{"type", "array"}, {"items", {{"pattern", "value"}}}}}});
    EXPECT_TRUE(validator.validate(qb::json{{"a_key_b", {"a_value_b"}}}, result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"a_key_b", {"absent"}}}, result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].field_path, "a_key_b[0]");
    EXPECT_EQ(result.errors()[0].rule_violated, "pattern");
}

TEST_F(ValidationSchemaTest, PatternSearchRetainsLimitsAndCompilationErrors) {
    SchemaValidator validator({{"pattern", "x"}});
    EXPECT_TRUE(validator.validate(qb::json(std::string(2047, 'a') + "x"), result));
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(std::string(2048, 'a') + "x"), result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].rule_violated, "pattern");
    EXPECT_NE(result.errors()[0].message.find("maximum length"), std::string::npos);
    result.clear();
    EXPECT_THROW(SchemaValidator({{"pattern", "["}}).validate(qb::json("x"), result), std::invalid_argument);
    EXPECT_THROW(SchemaValidator({{"pattern", std::string(1025, 'a')}}).validate(qb::json("x"), result), std::invalid_argument);
}

// --- Object schemas ----------------------------------------------------------

TEST_F(ValidationSchemaTest, BasicObject) {
    qb::json schema = {
        {"type", "object"},
        {"properties", {{"name", {{"type", "string"}, {"minLength", 3}}}, {"age", {{"type", "integer"}, {"minimum", 18}}}}},
        {"required", {"name"}}
    };
    SchemaValidator validator(schema);

    result.clear();
    qb::json valid_data = {{"name", "Alice"}, {"age", 30}};
    EXPECT_TRUE(validator.validate(valid_data, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json invalid_name_short = {{"name", "Al"}, {"age", 30}};
    EXPECT_FALSE(validator.validate(invalid_name_short, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "name");
    EXPECT_EQ(result.errors()[0].rule_violated, "minLength");

    result.clear();
    qb::json invalid_age = {{"name", "Bob"}, {"age", 17}};
    EXPECT_FALSE(validator.validate(invalid_age, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "age");
    EXPECT_EQ(result.errors()[0].rule_violated, "minimum");

    result.clear();
    qb::json missing_required = {{"age", 25}};
    EXPECT_FALSE(validator.validate(missing_required, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "name");
    EXPECT_EQ(result.errors()[0].rule_violated, "required");

    result.clear();
    qb::json wrong_type = {{"name", 123}, {"age", 30}};
    EXPECT_FALSE(validator.validate(wrong_type, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "name");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
}

TEST_F(ValidationSchemaTest, NestedObject) {
    qb::json schema = {
        {"type", "object"},
        {"properties",
         {{"user",
           {{"type", "object"},
            {"properties", {{"id", {{"type", "integer"}}}, {"username", {{"type", "string"}}}}},
            {"required", {"id", "username"}}}}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    qb::json valid_data = {{"user", {{"id", 1}, {"username", "testuser"}}}};
    EXPECT_TRUE(validator.validate(valid_data, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json invalid_nested = {{"user", {{"id", "not-an-int"}}}};
    EXPECT_FALSE(validator.validate(invalid_nested, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 2);

    bool id_type_error_found           = false;
    bool username_required_error_found = false;
    for (const auto &err : result.errors()) {
        if (err.field_path == "user.id" && err.rule_violated == "type")
            id_type_error_found = true;
        if (err.field_path == "user.username" && err.rule_violated == "required")
            username_required_error_found = true;
    }
    EXPECT_TRUE(id_type_error_found);
    EXPECT_TRUE(username_required_error_found);
}

// --- Array schemas -----------------------------------------------------------

TEST_F(ValidationSchemaTest, ArrayItems) {
    qb::json        schema = {{"type", "array"}, {"items", {{"type", "integer"}, {"minimum", 0}}}, {"minItems", 1}};
    SchemaValidator validator(schema);

    result.clear();
    qb::json valid_data = {1, 2, 3};
    EXPECT_TRUE(validator.validate(valid_data, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json invalid_item_type = {1, "not-an-int", 3};
    EXPECT_FALSE(validator.validate(invalid_item_type, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[1]");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");

    result.clear();
    qb::json invalid_item_value = {1, -5, 3};
    EXPECT_FALSE(validator.validate(invalid_item_value, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[1]");
    EXPECT_EQ(result.errors()[0].rule_violated, "minimum");

    result.clear();
    qb::json too_few_items = qb::json::array();
    EXPECT_FALSE(validator.validate(too_few_items, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "");
    EXPECT_EQ(result.errors()[0].rule_violated, "minItems");
}

TEST_F(ValidationSchemaTest, TupleItemsAndAdditionalItems) {
    qb::json        schema = {{"type", "array"}, {"items", {{{"type", "string"}}, {{"type", "integer"}}}}, {"additionalItems", false}};
    SchemaValidator validator(schema);

    result.clear();
    qb::json valid_tuple = {"hello", 123};
    EXPECT_TRUE(validator.validate(valid_tuple, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json too_many_items = {"hello", 123, "extra"};
    EXPECT_FALSE(validator.validate(too_many_items, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[2]");
    EXPECT_EQ(result.errors()[0].rule_violated, "additionalItems");

    result.clear();
    qb::json wrong_type_in_tuple = {"hello", "not-an-int"};
    EXPECT_FALSE(validator.validate(wrong_type_in_tuple, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[1]");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");

    qb::json schema_additional_schema = {{"type", "array"}, {"items", {{{"type", "string"}}}}, {"additionalItems", {{"type", "boolean"}}}};
    SchemaValidator validator2(schema_additional_schema);

    result.clear();
    qb::json valid_additional = {"first", true, false};
    EXPECT_TRUE(validator2.validate(valid_additional, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json invalid_additional = {"first", true, "not-a-bool"};
    EXPECT_FALSE(validator2.validate(invalid_additional, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[2]");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
}

TEST_F(ValidationSchemaTest, AdditionalItemsAsSchema) {
    qb::json schema = {{"type", "array"}, {"items", qb::json::array({{{"type", "string"}}})}, {"additionalItems", {{"type", "integer"}}}};
    SchemaValidator validator(schema);

    // Overflow item [1] is a string, but additionalItems requires integer -> error at [1].
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({"head", "not-an-int"}), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "[1]");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json::array({"head", 1, 2}), result));
    EXPECT_TRUE(result.success());
}

TEST_F(ValidationSchemaTest, AdditionalProperties) {
    qb::json schema_no_additional = {{"type", "object"}, {"properties", {{"name", {{"type", "string"}}}}}, {"additionalProperties", false}};
    SchemaValidator validator_no_add(schema_no_additional);
    result.clear();
    EXPECT_TRUE(validator_no_add.validate({{"name", "test"}}, result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_FALSE(validator_no_add.validate({{"name", "test"}, {"extra", 1}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "extra");
    EXPECT_EQ(result.errors()[0].rule_violated, "additionalProperties");

    qb::json schema_with_additional_schema = {
        {"type", "object"}, {"properties", {{"id", {{"type", "integer"}}}}}, {"additionalProperties", {{"type", "string"}}}
    };
    SchemaValidator validator_add_schema(schema_with_additional_schema);
    result.clear();
    EXPECT_TRUE(validator_add_schema.validate({{"id", 1}, {"description", "text"}}, result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_FALSE(validator_add_schema.validate({{"id", 1}, {"count", 5}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "count");
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
}

// --- Logical combinators -----------------------------------------------------

TEST_F(ValidationSchemaTest, AllOf) {
    qb::json schema = {
        {"allOf",
         {{{"type", "object"}, {"properties", {{"a", {{"type", "string"}}}}}},
          {{"type", "object"}, {"properties", {{"b", {{"type", "integer"}}}}}}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    qb::json valid_data = {{"a", "text"}, {"b", 123}};
    EXPECT_TRUE(validator.validate(valid_data, result));
    EXPECT_TRUE(result.success());

    qb::json schema_refined = {
        {"allOf",
         {{{"properties", {{"a", {{"type", "string"}}}}}, {"required", {"a"}}},
          {{"properties", {{"b", {{"type", "integer"}}}}}, {"required", {"b"}}}}}
    };
    SchemaValidator validator_refined(schema_refined);
    result.clear();
    EXPECT_TRUE(validator_refined.validate(valid_data, result));
    EXPECT_TRUE(result.success());

    result.clear();
    qb::json invalid_missing_b = {{"a", "text"}};
    EXPECT_FALSE(validator_refined.validate(invalid_missing_b, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 2);
    bool all_of_error_found     = false;
    bool required_b_error_found = false;
    for (const auto &err : result.errors()) {
        if (err.rule_violated == "allOf")
            all_of_error_found = true;
        if (err.field_path == "b" && err.rule_violated == "required")
            required_b_error_found = true;
    }
    EXPECT_TRUE(all_of_error_found);
    EXPECT_TRUE(required_b_error_found);
}

TEST_F(ValidationSchemaTest, AnyOf) {
    qb::json        schema = {{"anyOf", {{{"type", "string"}, {"minLength", 5}}, {{"type", "integer"}, {"minimum", 10}}}}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json("longstring"), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(15), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(10), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("shrt"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "anyOf");

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(5), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "anyOf");
}

TEST_F(ValidationSchemaTest, AnyOfRejectsNonObjectSchemaItems) {
    qb::json        schema = {{"anyOf", qb::json::array({qb::json::object({{"type", "string"}}), 42})}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("value"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.anyOf.item");
}

TEST_F(ValidationSchemaTest, OneOf) {
    qb::json        schema = {{"oneOf", {{{"type", "string"}, {"pattern", "^abc$"}}, {{"type", "string"}, {"pattern", "^def$"}}}}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json("abc"), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_TRUE(validator.validate(qb::json("def"), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("ghi"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "oneOf");

    // Exactly one branch matches -> success, no errors.
    qb::json        schema_ambiguous = {{"oneOf", {{{"type", "string"}, {"minLength", 2}}, {{"type", "string"}, {"maxLength", 5}}}}};
    SchemaValidator validator_amb(schema_ambiguous);
    result.clear();
    qb::json longstring_json = "longstring"; // length 10: matches minLength:2, fails maxLength:5
    EXPECT_TRUE(validator_amb.validate(longstring_json, result))
        << "'longstring' should match exactly one oneOf branch. Errors: " << validation_errors_to_json(result.errors()).dump(2);
    EXPECT_TRUE(result.success());
    EXPECT_EQ(result.errors().size(), 0u);
}

TEST_F(ValidationSchemaTest, OneOfNonObjectItemAndAmbiguous) {
    // Non-object item is skipped with a schemaError.oneOf.item error; the remaining
    // single string schema still matches.
    {
        qb::json        schema = {{"oneOf", qb::json::array({42, {{"type", "string"}}})}};
        SchemaValidator validator(schema);
        result.clear();
        validator.validate(qb::json("hello"), result);
        bool item_error = false;
        for (const auto &err : result.errors()) {
            if (err.rule_violated == "schemaError.oneOf.item")
                item_error = true;
        }
        EXPECT_TRUE(item_error);
    }

    // Ambiguous oneOf: value validates against two schemas -> "matched 2".
    {
        qb::json schema = {{"oneOf", qb::json::array({{{"type", "string"}, {"minLength", 1}}, {{"type", "string"}, {"maxLength", 100}}})}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json("hello"), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "oneOf");
        EXPECT_NE(result.errors()[0].message.find("matched 2"), std::string::npos);
    }
}

TEST_F(ValidationSchemaTest, Not) {
    qb::json        schema = {{"not", {{"type", "integer"}}}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json("string"), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(true), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(10.5), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(10), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "not");
}

// additionalProperties bound to an OBJECT sub-schema: a dynamic key whose NESTED
// property fails carries a non-empty inner field_path, which must be re-prefixed
// under the dynamic key ("key.inner"). The existing AdditionalProperties test
// only uses a scalar sub-schema (empty inner path), so this hits the join branch.
TEST_F(ValidationSchemaTest, AdditionalPropertiesObjectSchemaRepathsNestedError) {
    qb::json schema = {
        {"type", "object"},
        {"properties", {{"id", {{"type", "integer"}}}}},
        {"additionalProperties", {{"type", "object"}, {"properties", {{"port", {{"type", "integer"}}}}}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"id", 1}, {"svc", {{"port", "nope"}}}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].field_path, "svc.port"); // dynamic key joined with inner field
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
}

// A malformed "anyOf"/"oneOf" definition (not a non-empty array) is a schema
// error, distinct from the per-item non-object check the existing tests cover.
TEST_F(ValidationSchemaTest, AnyOfMalformedNonArrayOrEmpty) {
    for (const qb::json &bad : {qb::json::object(), qb::json(qb::json::array())}) {
        SchemaValidator validator(qb::json{{"anyOf", bad}});
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json("x"), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1u);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.anyOf");
    }
}

TEST_F(ValidationSchemaTest, OneOfMalformedNonArrayOrEmpty) {
    for (const qb::json &bad : {qb::json::object(), qb::json(qb::json::array())}) {
        SchemaValidator validator(qb::json{{"oneOf", bad}});
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json("x"), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1u);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.oneOf");
    }
}

// --- type-array / min-max / propertyNames ------------------------------------

TEST_F(ValidationSchemaTest, TypeArrayRejectsUnknownTypeEntries) {
    qb::json        schema = {{"type", qb::json::array({"string", "mystery"})}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("hello"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.type");
}

TEST_F(ValidationSchemaTest, MinMaxProperties) {
    qb::json schema = {
        {"type", "object"},
        {"minProperties", 2},
        {"maxProperties", 3},
        {"properties", {{"a", {{"type", "string"}}}, {"b", {{"type", "integer"}}}, {"c", {{"type", "boolean"}}}, {"d", {{"type", "string"}}}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json{{"a", "val"}, {"b", 1}}, result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json{{"a", "val"}, {"b", 1}, {"c", true}}, result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"a", "val"}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "minProperties");

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"a", "v"}, {"b", 1}, {"c", false}, {"d", "extra"}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "maxProperties");
}

TEST_F(ValidationSchemaTest, PropertyNames) {
    qb::json schema = {
        {"type", "object"},
        {"propertyNames", {{"type", "string"}, {"pattern", "^[a-z_]+$"}}},
        {"properties", {{"valid_name", {{"type", "integer"}}}, {"another_ok", {{"type", "boolean"}}}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json{{"valid_name", 123}, {"another_ok", true}}, result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"ValidName", 456}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "<propertyName:ValidName>");
    EXPECT_EQ(result.errors()[0].rule_violated, "pattern");

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json{{"name_with_!", 789}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].field_path, "<propertyName:name_with_!>");
    EXPECT_EQ(result.errors()[0].rule_violated, "pattern");

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array(), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
    EXPECT_EQ(result.errors()[0].field_path, "");
}

// --- Constructor / malformed-keyword diagnostics -----------------------------

TEST_F(ValidationSchemaTest, CtorRejectsNonObjectSchemas) {
    EXPECT_THROW({ SchemaValidator v(qb::json::array({1, 2, 3})); }, std::invalid_argument);
    EXPECT_THROW({ SchemaValidator v(qb::json(42)); }, std::invalid_argument);
}

TEST_F(ValidationSchemaTest, UnknownSingleTypeString) {
    qb::json        schema = {{"type", "mystery"}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("anything"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
    EXPECT_NE(result.errors()[0].message.find("Unknown type"), std::string::npos);
}

TEST_F(ValidationSchemaTest, TypeKeywordWrongJsonType) {
    qb::json        schema = {{"type", 123}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("anything"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
    EXPECT_NE(result.errors()[0].message.find("must be a string or an array"), std::string::npos);
}

TEST_F(ValidationSchemaTest, SingleTypeNumberAcceptsFloatAndInteger) {
    qb::json        schema = {{"type", "number"}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(2.5), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(7), result)); // integers are numbers
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("not-a-number"), result));
    ASSERT_FALSE(result.success());
}

TEST_F(ValidationSchemaTest, SingleTypeNullAcceptsOnlyNull) {
    qb::json        schema = {{"type", "null"}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json(nullptr), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(0), result));
    ASSERT_FALSE(result.success());
}

TEST_F(ValidationSchemaTest, MalformedSchemaKeywords) {
    // required must be an array of strings.
    {
        qb::json        schema = {{"type", "object"}, {"required", "name"}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json::object({{"name", "x"}}), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.required");
    }

    // properties must be an object.
    {
        qb::json        schema = {{"type", "object"}, {"properties", qb::json::array({1, 2})}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json::object({{"k", "v"}}), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.properties");
    }

    // items must be an object (schema) or an array of schemas.
    {
        qb::json        schema = {{"type", "array"}, {"items", 42}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json::array({1, 2}), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.items");
    }

    // additionalProperties must be a boolean or a schema object.
    {
        qb::json        schema = {{"type", "object"}, {"properties", {{"id", {{"type", "integer"}}}}}, {"additionalProperties", 42}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json::object({{"id", 1}, {"extra", "x"}}), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.additionalProperties");
    }
}

TEST_F(ValidationSchemaTest, RequiredNonStringElement) {
    qb::json        schema = {{"type", "object"}, {"required", qb::json::array({"name", 123})}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::object({{"name", "x"}}), result));
    ASSERT_FALSE(result.success());
    bool found = false;
    for (const auto &err : result.errors()) {
        if (err.rule_violated == "schemaError.required")
            found = true;
    }
    EXPECT_TRUE(found);
}

TEST_F(ValidationSchemaTest, AllOfMalformed) {
    // Empty allOf array.
    {
        qb::json        schema = {{"allOf", qb::json::array()}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json("x"), result));
        ASSERT_FALSE(result.success());
        ASSERT_EQ(result.errors().size(), 1);
        EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.allOf");
    }

    // Non-object item inside allOf.
    {
        qb::json        schema = {{"allOf", qb::json::array({{{"type", "string"}}, 42})}};
        SchemaValidator validator(schema);
        result.clear();
        EXPECT_FALSE(validator.validate(qb::json("x"), result));
        ASSERT_FALSE(result.success());
        bool item_error = false;
        for (const auto &err : result.errors()) {
            if (err.rule_violated == "schemaError.allOf.item")
                item_error = true;
        }
        EXPECT_TRUE(item_error);
    }
}

TEST_F(ValidationSchemaTest, NotKeywordNonObject) {
    qb::json        schema = {{"not", 42}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("anything"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.not");
}

TEST_F(ValidationSchemaTest, NestedSchemaNodeNotObject) {
    qb::json        schema = {{"type", "object"}, {"properties", {{"x", 42}}}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::object({{"x", "value"}}), result));
    ASSERT_FALSE(result.success());
    bool found = false;
    for (const auto &err : result.errors()) {
        if (err.rule_violated == "invalidSchemaType")
            found = true;
    }
    EXPECT_TRUE(found);
}

// --- Error-value-policy propagation ------------------------------------------

TEST_F(ValidationSchemaTest, PropagatesErrorValuePolicy) {
    qb::json        schema = {{"type", "object"}, {"properties", {{"name", {{"type", "string"}, {"minLength", 3}}}}}, {"required", {"name"}}};
    SchemaValidator v(schema);
    v.set_error_value_policy(SchemaValidator::ErrorValuePolicy::None);

    Result   out;
    qb::json data = {{"name", "ab"}};
    EXPECT_FALSE(v.validate(data, out));
    ASSERT_FALSE(out.success());
    ASSERT_FALSE(out.errors().empty());
    for (const auto &err : out.errors()) {
        EXPECT_FALSE(err.offending_value.has_value());
    }
}

TEST_F(ValidationSchemaTest, AdditionalPropertiesInheritsErrorValuePolicy) {
    qb::json        schema = {{"type", "object"}, {"additionalProperties", {{"type", "integer"}}}};
    SchemaValidator validator(schema);
    validator.set_error_value_policy(SchemaValidator::ErrorValuePolicy::None);

    Result   out;
    qb::json data = {{"dynamicField", "not-integer"}};
    EXPECT_FALSE(validator.validate(data, out));
    ASSERT_FALSE(out.success());
    ASSERT_EQ(out.errors().size(), 1);
    EXPECT_EQ(out.errors().front().field_path, "dynamicField");
    EXPECT_FALSE(out.errors().front().offending_value.has_value());
}

TEST_F(ValidationSchemaTest, PreviewPolicyTruncatesOffendingValue) {
    qb::json        schema = {{"type", "integer"}};
    SchemaValidator validator(schema);
    validator.set_error_value_policy(SchemaValidator::ErrorValuePolicy::Preview, 32);

    result.clear();
    qb::json huge_string = std::string(1024, 'a'); // not an integer -> type error
    EXPECT_FALSE(validator.validate(huge_string, result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
    ASSERT_TRUE(result.errors()[0].offending_value.has_value());
    ASSERT_TRUE(result.errors()[0].offending_value->is_string());
    EXPECT_EQ(result.errors()[0].offending_value->get<std::string>().size(), 32u);
}

// ===========================================================================
// Multi-type `type` arrays: success path for every keyword + non-string entry
// ===========================================================================

TEST_F(ValidationSchemaTest, TypeArrayAcceptsAnyListedType) {
    // Drives the full string→DataType mapping inside the `type`-array branch
    // (integer/number/boolean/object/array/null) and the success short-circuit
    // once a candidate type matches.
    qb::json        schema = {{"type", qb::json::array({"integer", "number", "boolean", "object", "array", "null", "string"})}};
    SchemaValidator validator(schema);

    for (const qb::json &v :
         {qb::json(7), qb::json(3.5), qb::json(true), qb::json(qb::json::object()), qb::json(qb::json::array()), qb::json(nullptr),
          qb::json("text")}) {
        result.clear();
        EXPECT_TRUE(validator.validate(v, result)) << "value: " << v.dump();
        EXPECT_TRUE(result.success());
    }
}

TEST_F(ValidationSchemaTest, TypeArrayRejectsValueMatchingNoneOfTheTypes) {
    qb::json        schema = {{"type", qb::json::array({"integer", "boolean"})}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("a string"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");
    EXPECT_NE(result.errors()[0].message.find("does not match any"), std::string::npos);
}

TEST_F(ValidationSchemaTest, TypeArrayRejectsNonStringEntry) {
    // A non-string element in the `type` array is a schema error.
    qb::json        schema = {{"type", qb::json::array({"string", 123})}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json("hello"), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "schemaError.type");
    EXPECT_NE(result.errors()[0].message.find("must be strings"), std::string::npos);
}

// ===========================================================================
// Array constraints: maxItems + uniqueItems
// ===========================================================================

TEST_F(ValidationSchemaTest, MaxItemsRejectsTooManyElements) {
    qb::json        schema = {{"type", "array"}, {"maxItems", 2}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json::array({1, 2}), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({1, 2, 3}), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "maxItems");
}

TEST_F(ValidationSchemaTest, MinItemsRejectsTooFewElements) {
    qb::json        schema = {{"type", "array"}, {"minItems", 2}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({1}), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "minItems");
}

TEST_F(ValidationSchemaTest, UniqueItemsRejectsDuplicates) {
    qb::json        schema = {{"type", "array"}, {"uniqueItems", true}};
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json::array({1, 2, 3}), result));
    EXPECT_TRUE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({1, 2, 2}), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    EXPECT_EQ(result.errors()[0].rule_violated, "uniqueItems");
}

// ===========================================================================
// preview_bytes clamping in set_error_value_policy (min 16, max 64K)
// ===========================================================================

TEST_F(ValidationSchemaTest, PreviewBytesClampedToMinimum) {
    qb::json        schema = {{"type", "integer"}};
    SchemaValidator validator(schema);
    // A requested preview below the 16-byte floor is clamped UP to 16.
    validator.set_error_value_policy(SchemaValidator::ErrorValuePolicy::Preview, 1);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(std::string(1024, 'z')), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    ASSERT_TRUE(result.errors()[0].offending_value.has_value());
    ASSERT_TRUE(result.errors()[0].offending_value->is_string());
    EXPECT_EQ(result.errors()[0].offending_value->get<std::string>().size(), 16u);
}

TEST_F(ValidationSchemaTest, PreviewBytesClampedToMaximum) {
    qb::json        schema = {{"type", "integer"}};
    SchemaValidator validator(schema);
    // A requested preview beyond the 64K ceiling is clamped DOWN; a short value
    // is unaffected (we assert the policy still applies and the value survives).
    validator.set_error_value_policy(SchemaValidator::ErrorValuePolicy::Preview, 1024u * 1024u);

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(std::string(100, 'q')), result));
    ASSERT_FALSE(result.success());
    ASSERT_EQ(result.errors().size(), 1);
    ASSERT_TRUE(result.errors()[0].offending_value.has_value());
    EXPECT_EQ(result.errors()[0].offending_value->get<std::string>().size(), 100u);
}

// ===========================================================================
// additionalProperties as a SUB-SCHEMA (nested validator + path-merge)
// ===========================================================================

TEST_F(ValidationSchemaTest, AdditionalPropertiesSchemaValidatesDynamicValues) {
    // additionalProperties bound to a schema: each non-declared property is run
    // through a nested SchemaValidator and its errors are re-pathed under the key.
    qb::json schema = {
        {"type", "object"}, {"properties", {{"id", {{"type", "integer"}}}}}, {"additionalProperties", {{"type", "string"}, {"minLength", 3}}}
    };
    SchemaValidator validator(schema);

    result.clear();
    EXPECT_TRUE(validator.validate(qb::json{{"id", 1}, {"name", "abcd"}}, result));
    EXPECT_TRUE(result.success());

    result.clear();
    // "tag" is too short → nested validator fails → error re-pathed under "tag".
    EXPECT_FALSE(validator.validate(qb::json{{"id", 1}, {"tag", "ab"}}, result));
    ASSERT_FALSE(result.success());
    ASSERT_GE(result.errors().size(), 1u);
    EXPECT_NE(result.errors()[0].field_path.find("tag"), std::string::npos);
}

// The nesting bound is ONE budget for one validation (Huly QB-552). additionalProperties and
// propertyNames used to validate through a fresh SchemaValidator whose own validate() restarts
// the depth count at zero, so a chain of them never reached the bound that properties, items and
// the combinators enforce. The same nesting now gets the same verdict whatever keyword carries it,
// at the boundary (63 levels pass, 64 is too deep) and far beyond it.
TEST_F(ValidationSchemaTest, NestingDepthIsOneBudgetAcrossEveryKeyword) {
    const auto via_properties = [](int levels) {
        qb::json schema = {{"type", "string"}};
        for (int i = 0; i < levels; ++i)
            schema = qb::json{{"type", "object"}, {"properties", {{"a", schema}}}};
        return schema;
    };
    const auto via_additional = [](int levels) {
        qb::json schema = {{"type", "string"}};
        for (int i = 0; i < levels; ++i)
            schema = qb::json{{"type", "object"}, {"additionalProperties", schema}};
        return schema;
    };
    const auto nested_value = [](int levels) {
        qb::json value = "leaf";
        for (int i = 0; i < levels; ++i)
            value = qb::json{{"a", value}};
        return value;
    };
    const auto too_deep = [](Result const &r) {
        return std::any_of(r.errors().begin(), r.errors().end(), [](Error const &e) { return e.rule_violated == "schemaTooDeep"; });
    };

    for (const int levels : {62, 63, 64, 65, 200}) {
        Result     by_properties;
        Result     by_additional;
        const bool properties_ok = SchemaValidator(via_properties(levels)).validate(nested_value(levels), by_properties);
        const bool additional_ok = SchemaValidator(via_additional(levels)).validate(nested_value(levels), by_additional);
        EXPECT_EQ(additional_ok, properties_ok) << levels << " levels: " << validation_errors_to_json(by_additional.errors()).dump();
        EXPECT_EQ(too_deep(by_additional), too_deep(by_properties)) << levels << " levels";
        EXPECT_EQ(properties_ok, levels < 64) << levels << " levels: the bound itself moved";
    }

    // propertyNames: a name schema nested 40 levels deep, under an object nested 40 levels deep, is
    // 80 levels of one validation and must hit the same bound.
    qb::json name_schema = {{"type", "string"}};
    for (int i = 0; i < 40; ++i)
        name_schema = qb::json{{"allOf", qb::json::array({name_schema})}};
    qb::json schema = {{"type", "object"}, {"propertyNames", name_schema}};
    for (int i = 0; i < 40; ++i)
        schema = qb::json{{"type", "object"}, {"properties", {{"a", schema}}}};
    Result     by_names;
    const bool names_ok = SchemaValidator(schema).validate(nested_value(41), by_names);
    EXPECT_FALSE(names_ok);
    EXPECT_TRUE(too_deep(by_names)) << validation_errors_to_json(by_names.errors()).dump();
}

TEST_F(ValidationSchemaTest, UnicodeStringLengthUsesCodePoints) {
    SchemaValidator max_one({{"type", "string"}, {"maxLength", 1}});
    result.clear();
    EXPECT_TRUE(max_one.validate(qb::json(std::string("\xC3\xA9")), result));
    EXPECT_TRUE(result.success());

    SchemaValidator min_two({{"type", "string"}, {"minLength", 2}});
    result.clear();
    EXPECT_FALSE(min_two.validate(qb::json(std::string("\xC3\xA9")), result));
    EXPECT_FALSE(result.success());

    SchemaValidator exactly_one({{"type", "string"}, {"minLength", 1}, {"maxLength", 1}});
    for (const char *text : {"a", "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x98\x80"}) {
        result.clear();
        EXPECT_TRUE(exactly_one.validate(qb::json(text), result));
        EXPECT_TRUE(result.success());
    }
}

TEST_F(ValidationSchemaTest, PairedLengthBoundsMatchOrderedStandaloneRules) {
    struct Bounds {
        std::size_t minimum;
        std::size_t maximum;
    };
    const Bounds                bounds[] = {{0, 0}, {1, 1}, {2, 4}, {40, 8}};
    const std::vector<qb::json> values   = {
        "",
        "a",
        "abc",
        std::string(32, 'x'),
        std::string("\xC3\xA9"),
        std::string("\xE2\x82\xAC"),
        std::string("\xF0\x9F\x98\x80"),
        std::string("a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"),
        std::string("a\0b", 3),
        std::string("\xC0\x80"),
        std::string(64, 'x') + "\xF0\x9F",
        qb::json::array(),
        qb::json::array({1, 2}),
        qb::json(std::vector<int>(32, 7)),
        nullptr,
        true,
        42,
        2.5,
        qb::json::object({{"key", "value"}})
    };

    for (const auto &bound : bounds) {
        SchemaValidator paired({{"type", "object"}, {"properties", {{"value", {{"minLength", bound.minimum}, {"maxLength", bound.maximum}}}}}});
        qb::json        data = {{"value", nullptr}};
        for (const auto policy :
             {SchemaValidator::ErrorValuePolicy::Full, SchemaValidator::ErrorValuePolicy::Preview, SchemaValidator::ErrorValuePolicy::None}) {
            paired.set_error_value_policy(policy, 16);
            for (std::size_t i = 0; i < values.size(); ++i) {
                SCOPED_TRACE(::testing::Message() << "min=" << bound.minimum << " max=" << bound.maximum
                                                  << " policy=" << static_cast<int>(policy) << " value=" << i);
                // Mutate the same value between calls to exercise the warmed schema cache.
                data["value"] = values[i];
                result.clear();
                const bool paired_passed = paired.validate(data, result);

                Result standalone;
                standalone.set_error_value_policy(result.error_value_policy(), result.offending_value_preview_bytes());
                const bool minimum_passed = MinLengthRule(bound.minimum).validate(data["value"], "value", standalone);
                const bool maximum_passed = MaxLengthRule(bound.maximum).validate(data["value"], "value", standalone);
                EXPECT_EQ(paired_passed, minimum_passed && maximum_passed);
                EXPECT_EQ(result.success(), standalone.success());
                EXPECT_EQ(validation_errors_to_json(result.errors()), validation_errors_to_json(standalone.errors()));
            }
        }
    }
}

TEST_F(ValidationSchemaTest, PairedLengthBoundsRetainBothMalformedUtf8Errors) {
    SchemaValidator validator({{"type", "string"}, {"minLength", 40}, {"maxLength", 8}});
    const qb::json  malformed = std::string(64, 'x') + "\xF0\x9F";
    for (const auto policy :
         {SchemaValidator::ErrorValuePolicy::Full, SchemaValidator::ErrorValuePolicy::Preview, SchemaValidator::ErrorValuePolicy::None}) {
        validator.set_error_value_policy(policy, 16);
        result.clear();
        EXPECT_FALSE(validator.validate(malformed, result));
        ASSERT_EQ(result.errors().size(), 2u);
        EXPECT_EQ(result.errors()[0].rule_violated, "minLength");
        EXPECT_EQ(result.errors()[1].rule_violated, "maxLength");
        for (const auto &error : result.errors()) {
            EXPECT_EQ(error.field_path, "");
            EXPECT_EQ(error.message, "String is not valid UTF-8.");
            EXPECT_FALSE(error.offending_value.has_value());
        }
    }
}

TEST_F(ValidationSchemaTest, LengthBoundsKeepSingleAndIgnoredKeywordBehavior) {
    struct SchemaCase {
        qb::json    schema;
        const char *error_rule;
    };
    const auto       too_large = (std::numeric_limits<qb::json::number_unsigned_t>::max)();
    const SchemaCase cases[]   = {
        {{{"minLength", 2}}, "minLength"},
        {{{"maxLength", 0}}, "maxLength"},
        {{{"minLength", -1}, {"maxLength", 0}}, "maxLength"},
        {{{"minLength", 2}, {"maxLength", -1}}, "minLength"},
        {{{"minLength", 2.0}, {"maxLength", 0}}, "maxLength"},
        {{{"minLength", 2}, {"maxLength", "0"}}, "minLength"},
        {{{"minLength", too_large}, {"maxLength", 0}}, "maxLength"},
        {{{"minLength", 2}, {"maxLength", too_large}}, "minLength"},
        {{{"minLength", nullptr}, {"maxLength", -1}}, nullptr},
        {qb::json::object(), nullptr}
    };
    for (const auto &item : cases) {
        SchemaValidator validator(item.schema);
        result.clear();
        EXPECT_EQ(validator.validate(qb::json(std::string("\xC3\xA9")), result), item.error_rule == nullptr);
        if (item.error_rule) {
            ASSERT_EQ(result.errors().size(), 1u);
            EXPECT_EQ(result.errors()[0].rule_violated, item.error_rule);
        } else {
            EXPECT_TRUE(result.success());
        }
    }
}

TEST_F(ValidationSchemaTest, PairedLengthBoundsRespectTypeAndLaterSchemaChecks) {
    SchemaValidator string_only({{"type", "string"}, {"minLength", 3}, {"maxLength", 1}});
    result.clear();
    EXPECT_FALSE(string_only.validate(qb::json::array({"x", 1}), result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].rule_violated, "type");

    SchemaValidator array_checks(
        {{"type", "array"},
         {"minLength", 3},
         {"maxLength", 1},
         {"items", {{"type", "integer"}}},
         {"allOf", qb::json::array({{{"minItems", 3}}})}});
    result.clear();
    EXPECT_FALSE(array_checks.validate(qb::json::array({"x", 1}), result));
    ASSERT_EQ(result.errors().size(), 5u);
    EXPECT_EQ(result.errors()[0].rule_violated, "minLength");
    EXPECT_EQ(result.errors()[0].message, "Array too short. Minimum items is 3.");
    EXPECT_EQ(result.errors()[1].rule_violated, "maxLength");
    EXPECT_EQ(result.errors()[1].message, "Array too long. Maximum items is 1.");
    EXPECT_EQ(result.errors()[2].rule_violated, "type");
    EXPECT_EQ(result.errors()[2].field_path, "[0]");
    EXPECT_EQ(result.errors()[3].rule_violated, "minItems");
    EXPECT_EQ(result.errors()[4].rule_violated, "allOf");
}

TEST_F(ValidationSchemaTest, IntegerBoundsRetainPrecisionBeyondTwoTo53) {
    constexpr std::uint64_t kTwoTo53 = std::uint64_t{1} << 53;
    SchemaValidator         minimum({{"type", "integer"}, {"minimum", kTwoTo53 + 1}});
    result.clear();
    EXPECT_FALSE(minimum.validate(qb::json(kTwoTo53), result));
    EXPECT_FALSE(result.success());
    result.clear();
    EXPECT_TRUE(minimum.validate(qb::json(kTwoTo53 + 1), result));
    EXPECT_TRUE(result.success());

    SchemaValidator exclusive_minimum({{"type", "integer"}, {"exclusiveMinimum", kTwoTo53}});
    result.clear();
    EXPECT_FALSE(exclusive_minimum.validate(qb::json(kTwoTo53), result));
    EXPECT_FALSE(result.success());
    result.clear();
    EXPECT_TRUE(exclusive_minimum.validate(qb::json(kTwoTo53 + 1), result));
    EXPECT_TRUE(result.success());

    SchemaValidator contradictory({{"minimum", kTwoTo53 + 1}, {"maximum", kTwoTo53 - 1}});
    for (auto policy :
         {SchemaValidator::ErrorValuePolicy::Full, SchemaValidator::ErrorValuePolicy::Preview, SchemaValidator::ErrorValuePolicy::None}) {
        contradictory.set_error_value_policy(policy, 16);
        result.clear();
        EXPECT_FALSE(contradictory.validate(qb::json(kTwoTo53), result));
        ASSERT_EQ(result.errors().size(), 2u);
        EXPECT_EQ(result.errors()[0].rule_violated, "minimum");
        EXPECT_EQ(result.errors()[0].message, "Value must be greater than or equal to 9007199254740993.");
        EXPECT_EQ(result.errors()[1].rule_violated, "maximum");
        EXPECT_EQ(result.errors()[1].message, "Value must be less than or equal to 9007199254740991.");
        for (const auto &error : result.errors()) {
            ASSERT_EQ(error.offending_value.has_value(), policy != SchemaValidator::ErrorValuePolicy::None);
            if (error.offending_value) {
                EXPECT_EQ(error.offending_value->get<std::uint64_t>(), kTwoTo53);
            }
        }
    }
}

TEST_F(ValidationSchemaTest, NumericExclusiveBoundsAndLegacyBooleanForm) {
    constexpr std::uint64_t kTwoTo53 = std::uint64_t{1} << 53;

    SchemaValidator exclusive_maximum({{"exclusiveMaximum", kTwoTo53 + 1}});
    result.clear();
    EXPECT_TRUE(exclusive_maximum.validate(qb::json(kTwoTo53), result));
    EXPECT_TRUE(result.success());
    result.clear();
    EXPECT_FALSE(exclusive_maximum.validate(qb::json(kTwoTo53 + 1), result));
    EXPECT_FALSE(result.success());

    SchemaValidator legacy_exclusive({{"minimum", 5}, {"exclusiveMinimum", true}});
    result.clear();
    EXPECT_FALSE(legacy_exclusive.validate(qb::json(5), result));
    EXPECT_FALSE(result.success());
    result.clear();
    EXPECT_TRUE(legacy_exclusive.validate(qb::json(6), result));
    EXPECT_TRUE(result.success());

    SchemaValidator legacy_inclusive({{"minimum", 5}, {"exclusiveMinimum", false}});
    result.clear();
    EXPECT_TRUE(legacy_inclusive.validate(qb::json(5), result));
    EXPECT_TRUE(result.success());

    // Private cached specializations must match the standalone public rules,
    // including mixed JSON kinds, arbitrary programmatic data and every policy.
    const auto                  infinity = (std::numeric_limits<double>::infinity)();
    const auto                  nan      = (std::numeric_limits<double>::quiet_NaN)();
    const std::vector<qb::json> bounds   = {qb::json(kTwoTo53 + 1), qb::json((std::numeric_limits<std::int64_t>::min)()),
                                            qb::json(0.5),          qb::json(-0.0),
                                            qb::json(nan),          qb::json(infinity),
                                            qb::json(-infinity)};
    const std::vector<qb::json> values   = {
        qb::json(kTwoTo53),
        qb::json(kTwoTo53 + 1),
        qb::json((std::numeric_limits<std::uint64_t>::max)()),
        qb::json(-1),
        qb::json((std::numeric_limits<std::int64_t>::min)()),
        qb::json(0.0),
        qb::json(0.5),
        qb::json(-0x1p63),
        qb::json(0x1p64),
        qb::json(nan),
        qb::json(infinity),
        qb::json(-infinity),
        qb::json(std::string("\xFF", 1)),
        qb::json::array({1, "x"}),
        qb::json::object({{"n", 1}})
    };
    for (const auto &bound : bounds) {
        SCOPED_TRACE(bound.dump());
        for (bool minimum : {false, true}) {
            for (bool exclusive : {false, true}) {
                const char *keyword = minimum ? (exclusive ? "exclusiveMinimum" : "minimum") : (exclusive ? "exclusiveMaximum" : "maximum");
                SCOPED_TRACE(keyword);
                SchemaValidator cached({{keyword, bound}});
                MinimumRule     standalone_minimum(bound, exclusive);
                MaximumRule     standalone_maximum(bound, exclusive);
                const IRule    &standalone =
                    minimum ? static_cast<const IRule &>(standalone_minimum) : static_cast<const IRule &>(standalone_maximum);
                for (auto policy :
                     {SchemaValidator::ErrorValuePolicy::Full, SchemaValidator::ErrorValuePolicy::Preview,
                      SchemaValidator::ErrorValuePolicy::None}) {
                    cached.set_error_value_policy(policy, 16);
                    Result leaf;
                    leaf.set_error_value_policy(policy == SchemaValidator::ErrorValuePolicy::None      ? Result::ErrorValuePolicy::None
                                                : policy == SchemaValidator::ErrorValuePolicy::Preview ? Result::ErrorValuePolicy::Preview
                                                                                                       : Result::ErrorValuePolicy::Full,
                                                16);
                    for (const auto &value : values) {
                        result.clear();
                        leaf.clear();
                        EXPECT_EQ(cached.validate(value, result), standalone.validate(value, "", leaf));
                        ASSERT_EQ(result.errors().size(), leaf.errors().size());
                        for (std::size_t i = 0; i < leaf.errors().size(); ++i) {
                            const auto &actual   = result.errors()[i];
                            const auto &expected = leaf.errors()[i];
                            EXPECT_EQ(actual.field_path, expected.field_path);
                            EXPECT_EQ(actual.rule_violated, expected.rule_violated);
                            EXPECT_EQ(actual.message, expected.message);
                            ASSERT_EQ(actual.offending_value.has_value(), expected.offending_value.has_value());
                            if (actual.offending_value) {
                                EXPECT_EQ(actual.offending_value->type(), expected.offending_value->type());
                                EXPECT_EQ(actual.offending_value->dump(), expected.offending_value->dump());
                            }
                        }
                    }
                }
            }
        }
    }
}

TEST_F(ValidationSchemaTest, NonFiniteProgrammaticBoundReturnsValidationError) {
    SchemaValidator validator({{"minimum", (std::numeric_limits<double>::infinity)()}});
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json(5), result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].rule_violated, "minimum");
    EXPECT_FALSE(result.errors()[0].offending_value.has_value());

    SchemaValidator invalid_maximum({{"maximum", -(std::numeric_limits<double>::infinity)()}});
    result.clear();
    EXPECT_FALSE(invalid_maximum.validate(qb::json("not a number"), result));
    ASSERT_EQ(result.errors().size(), 1u);
    EXPECT_EQ(result.errors()[0].rule_violated, "maximum");
    EXPECT_FALSE(result.errors()[0].offending_value.has_value());
}

TEST_F(ValidationSchemaTest, UniqueItemsRejectsEqualNumbersAcrossJsonKinds) {
    SchemaValidator validator({{"type", "array"}, {"uniqueItems", true}});
    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({1, 1.0}), result));
    EXPECT_FALSE(result.success());

    result.clear();
    EXPECT_FALSE(validator.validate(qb::json::array({qb::json::object({{"n", 1}}), qb::json::object({{"n", 1.0}})}), result));
    EXPECT_FALSE(result.success());
}
