/**
 * @file qbm/http/middleware/jwt.h
 * @brief Defines the JwtMiddleware class for JWT-based authentication.
 *
 * This file contains the definition of the JwtMiddleware class,
 * which is used to authenticate requests using JWT tokens.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cmath> // For std::isfinite (reject inf/nan numeric claims)
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <qb/io/crypto_jwt.h>
#include <qb/json.h>
#include <qb/system/parse.h>

#include "../cookie.h"
#include "../request.h"
#include "../response.h"
#include "../routing/middleware.h"
#include "../types.h"
#include "../utility.h"

namespace qb::http {
/** @brief Specifies where to look for the JWT in an incoming request. */
enum class JwtTokenLocation {
    HEADER, ///< Token is expected in an HTTP header (e.g., Authorization).
    COOKIE, ///< Token is expected in an HTTP cookie.
    QUERY   ///< Token is expected in a URL query parameter.
};

/**
 * @brief Configuration options for the JWTMiddleware.
 */
struct JwtOptions {
    std::string          secret;                                    ///< The secret key (for HMAC) or public key (for RSA/ES).
    std::string          algorithm  = "HS256";                      ///< Expected JWT signature algorithm.
    bool                 verify_exp = true;                         ///< If true, verifies 'exp' (expiration time) claim.
    bool                 verify_nbf = true;                         ///< If true, verifies 'nbf' (not before) claim.
    bool                 verify_iat = true;                         ///< If true, verifies 'iat' (issued at) claim.
    bool                 verify_iss = false;                        ///< If true, verifies 'iss' (issuer) claim against `issuer`.
    bool                 verify_aud = false;                        ///< If true, verifies 'aud' (audience) claim against `audience`.
    bool                 verify_sub = false;                        ///< If true, verifies 'sub' (subject) claim against `subject`.
    std::string          issuer{};                                  ///< Expected 'iss' claim value if `verify_iss` is true.
    std::string          audience{};                                ///< Expected 'aud' claim value if `verify_aud` is true.
    std::string          subject{};                                 ///< Expected 'sub' claim value if `verify_sub` is true.
    std::chrono::seconds leeway{0};                                 ///< Clock skew tolerance for time-based claims (exp, nbf).
    JwtTokenLocation     token_location = JwtTokenLocation::HEADER; ///< Where to find the token.
    std::string          token_name     = "Authorization";          ///< Name of the header, cookie, or query parameter.
    std::string          auth_scheme    = "Bearer";                 ///< Authentication scheme prefix (e.g., "Bearer") for header tokens.
};

/** @brief Enumerates specific JWT processing errors. */
enum class JwtError {
    NONE,              ///< No error; the token was processed successfully.
    MISSING_TOKEN,     ///< No token was found in the configured location.
    INVALID_TOKEN,     ///< The token is malformed or otherwise unparseable.
    TOKEN_EXPIRED,     ///< The 'exp' claim is in the past (accounting for leeway).
    TOKEN_NOT_ACTIVE,  ///< The 'nbf'/'iat' claim is in the future (not yet active).
    INVALID_SIGNATURE, ///< The token signature failed verification.
    INVALID_CLAIM,     ///< A required, custom, or standard claim check failed.
    ALGORITHM_MISMATCH ///< The configured algorithm is unsupported or unrecognized.
};

/** @brief Structure to hold a JWT error code and a descriptive message. */
struct JwtErrorInfo {
    JwtError    code = JwtError::NONE; ///< The specific JWT processing error code.
    std::string message;               ///< Human-readable description of the error.
};

/**
 * @brief Middleware for JWT-based authentication.
 * Extracts and verifies JWTs from requests.
 * @tparam SessionType The type of the session object.
 */
template <typename SessionType>
class JwtMiddleware final : public IMiddleware<SessionType> {
public:
    using ContextPtr = std::shared_ptr<Context<SessionType>>;
    /**
     * @brief Custom payload validation function.
     * @param payload Decoded JSON payload.
     * @param error_info Reference to populate on failure.
     * @return True if valid, false otherwise.
     */
    using Validator = std::function<bool(const qb::json &payload, JwtErrorInfo &error_info)>;
    /**
     * @brief Custom error handler function.
     * Called on JWT validation failure. Responsible for setting the HTTP response.
     * @param ctx Request context.
     * @param error_info Details of the JWT error.
     */
    using ErrorHandler = std::function<void(ContextPtr ctx, const JwtErrorInfo &error_info)>;
    /**
     * @brief Custom success handler function.
     * Called after successful JWT validation.
     * @param ctx Request context.
     * @param payload Decoded JWT payload.
     */
    using SuccessHandler = std::function<void(ContextPtr ctx, const qb::json &payload)>;

    /**
     * @brief Constructor with secret and algorithm.
     * @param secret Secret or public key.
     * @param algorithm JWT signing algorithm (default "HS256").
     */
    explicit JwtMiddleware(const std::string &secret, const std::string &algorithm = "HS256")
        : _options({secret, algorithm}) {}

    /**
     * @brief Constructor with detailed options.
     * @param options JwtOptions struct.
     */
    explicit JwtMiddleware(JwtOptions options)
        : _options(std::move(options)) {}

    /** @brief Configure token extraction from an HTTP header. */
    JwtMiddleware &
    from_header(const std::string &header_name, const std::string &scheme = "Bearer") {
        _options.token_location = JwtTokenLocation::HEADER;
        _options.token_name     = header_name;
        _options.auth_scheme    = scheme;
        return *this;
    }

    /** @brief Configure token extraction from an HTTP cookie. */
    JwtMiddleware &
    from_cookie(const std::string &cookie_name) {
        _options.token_location = JwtTokenLocation::COOKIE;
        _options.token_name     = cookie_name;
        return *this;
    }

    /** @brief Configure token extraction from a URL query parameter. */
    JwtMiddleware &
    from_query(const std::string &param_name) {
        _options.token_location = JwtTokenLocation::QUERY;
        _options.token_name     = param_name;
        return *this;
    }

    /** @brief Specify claims that must be present in the JWT payload. */
    JwtMiddleware &
    require_claims(const std::vector<std::string> &claims) {
        _required_claims = claims;
        return *this;
    }

    /** @brief Set a custom validation function for the JWT payload. */
    JwtMiddleware &
    with_validator(Validator validator_fn) {
        _validator = std::move(validator_fn);
        return *this;
    }

    /** @brief Set a custom error handling function. */
    JwtMiddleware &
    with_error_handler(ErrorHandler handler_fn) {
        _error_handler = std::move(handler_fn);
        return *this;
    }

    /** @brief Set a custom success handling function. */
    JwtMiddleware &
    with_success_handler(SuccessHandler handler_fn) {
        _success_handler = std::move(handler_fn);
        return *this;
    }

    /** @brief Override current JWT options. */
    JwtMiddleware &
    with_options(const JwtOptions &opts) {
        _options = opts;
        return *this;
    }

    /**
     * @brief Handles incoming request: extracts, verifies, and validates JWT.
     * @param ctx The request context.
     */
    void
    process(ContextPtr ctx) override {
        std::optional<std::string> token_opt = extract_token(ctx->request());
        if (!token_opt) {
            handle_error(ctx, {JwtError::MISSING_TOKEN, "JWT token is missing."});
            return;
        }

        JwtErrorInfo            error_info{JwtError::NONE, ""};
        std::optional<qb::json> payload_opt = verify_token(*token_opt, error_info);
        if (!payload_opt) {
            handle_error(ctx, error_info);
            return;
        }

        for (const auto &claim_name : _required_claims) {
            if (!payload_opt->contains(claim_name)) {
                handle_error(ctx, {JwtError::INVALID_CLAIM, "Required claim '" + claim_name + "' is missing."});
                return;
            }
        }

        if (_validator) {
            JwtErrorInfo validator_error{JwtError::NONE, ""};
            try {
                if (!_validator(*payload_opt, validator_error)) {
                    handle_error(ctx, validator_error.code != JwtError::NONE
                                          ? validator_error
                                          : JwtErrorInfo{JwtError::INVALID_CLAIM, "Custom JWT validation failed."});
                    return;
                }
            } catch (const std::bad_alloc &) {
                throw; // no memory to judge the token is no verdict on it
            } catch (const std::exception &e) {
                handle_error(ctx, {JwtError::INVALID_CLAIM, "Custom JWT validator threw exception: " + std::string(e.what())});
                return;
            } catch (...) {
                handle_error(ctx, {JwtError::INVALID_CLAIM, "Custom JWT validator threw unknown exception."});
                return;
            }
        }

        ctx->template set<qb::json>("jwt_payload", *payload_opt);

        if (_success_handler) {
            try {
                _success_handler(ctx, *payload_opt);
            } catch (...) {
                if (ctx->stream())
                    return; // an open stream owns the answer (QB-86)
                qb::http::detail::answer_afresh(ctx->response(), qb::http::status::INTERNAL_SERVER_ERROR, "Error in JWT success handler.");
                ctx->complete(AsyncTaskResult::ERROR);
                return;
            }
        }

        ctx->complete(AsyncTaskResult::CONTINUE);
    }

    /**
     * @brief Returns the human-readable name of this middleware.
     * @return The middleware name ("JwtMiddleware").
     */
    std::string
    name() const override {
        return _name;
    }

    /** @brief Cancels processing. No-op for this synchronous middleware. */
    void
    cancel() override {
        // No-op for this synchronous middleware.
    }

    /**
     * @brief Factory creating a shared JwtMiddleware from a secret and algorithm.
     * @param secret Secret or public key.
     * @param algorithm JWT signing algorithm (default "HS256").
     * @return A shared pointer to the newly created middleware.
     */
    static std::shared_ptr<JwtMiddleware<SessionType>>
    create(const std::string &secret, const std::string &algorithm = "HS256") {
        return std::make_shared<JwtMiddleware<SessionType>>(JwtOptions{secret, algorithm});
    }

    /**
     * @brief Factory creating a shared JwtMiddleware from detailed options.
     * @param options JwtOptions struct.
     * @return A shared pointer to the newly created middleware.
     */
    static std::shared_ptr<JwtMiddleware<SessionType>>
    create_with_options(const JwtOptions &options) {
        return std::make_shared<JwtMiddleware<SessionType>>(options);
    }

private:
    JwtOptions               _options;
    std::string              _name = "JwtMiddleware";
    std::vector<std::string> _required_claims;
    Validator                _validator;
    ErrorHandler             _error_handler;
    SuccessHandler           _success_handler;

    std::optional<std::string>
    extract_token(const Request &req) const {
        if (_options.token_location == JwtTokenLocation::HEADER) {
            std::string header_value = req.header(_options.token_name);
            if (header_value.empty()) {
                return std::nullopt;
            }

            const auto first_non_ws = header_value.find_first_not_of(" \t\n\r\f ");
            if (first_non_ws == std::string::npos) {
                return std::nullopt;
            }
            const auto last_non_ws = header_value.find_last_not_of(" \t\n\r\f ");
            header_value           = header_value.substr(first_non_ws, last_non_ws - first_non_ws + 1);

            if (_options.auth_scheme.empty()) {
                return header_value.empty() ? std::nullopt : std::make_optional(header_value);
            }

            if (header_value.length() > _options.auth_scheme.length()
                && std::equal(_options.auth_scheme.begin(), _options.auth_scheme.end(), header_value.begin(),
                              [](char a, char b) { return qb::http::utility::ascii_to_lower(a) == qb::http::utility::ascii_to_lower(b); })) {
                if (header_value[_options.auth_scheme.length()] != ' ') {
                    return std::nullopt;
                }

                std::string_view token_sv = std::string_view(header_value).substr(_options.auth_scheme.length());

                size_t first_char = token_sv.find_first_not_of(" \t\n\r\f ");
                if (first_char == std::string_view::npos) {
                    return std::nullopt;
                }
                token_sv.remove_prefix(first_char);

                if (token_sv.empty()) {
                    return std::nullopt;
                }
                return std::string(token_sv);
            }
            return std::nullopt;
        } else if (_options.token_location == JwtTokenLocation::COOKIE) {
            std::string cookie_val = req.cookie_value(_options.token_name);
            return cookie_val.empty() ? std::nullopt : std::optional<std::string>(cookie_val);
        } else if (_options.token_location == JwtTokenLocation::QUERY) {
            std::string query_val = req.query(_options.token_name);
            return query_val.empty() ? std::nullopt : std::optional<std::string>(query_val);
        }
        return std::nullopt;
    }

    /// Claims whose value is text whatever it looks like, never coerced to a JSON number, boolean
    /// or null: the StringOrURI claims of RFC 7519 section 4.1 (`iss`, `sub`, `aud`, `jti`) and
    /// `username`, the textual identifier auth::User is rebuilt from (Huly QB-553).
    [[nodiscard]] static bool
    is_textual_claim(std::string_view name) noexcept {
        return name == "iss" || name == "sub" || name == "aud" || name == "jti" || name == "username";
    }

    std::optional<qb::json>
    verify_token(const std::string &token, JwtErrorInfo &error_info) const {
        const auto parse_int64_claim = [](const qb::json &claim) -> std::optional<int64_t> {
            if (claim.is_number_integer()) {
                return claim.get<int64_t>();
            }
            if (claim.is_number_unsigned()) {
                const auto v = claim.get<uint64_t>();
                if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                    return std::nullopt;
                }
                return static_cast<int64_t>(v);
            }
            if (claim.is_number_float()) {
                // RFC 7519 NumericDate allows non-integer values; truncate toward zero
                // (sub-second precision is irrelevant for exp/nbf/iat checks).
                const double d = claim.get<double>();
                if (!std::isfinite(d) || d < -9223372036854775808.0 || d >= 9223372036854775808.0) {
                    return std::nullopt;
                }
                return static_cast<int64_t>(d);
            }
            if (claim.is_string()) {
                // Untrusted string-form NumericDate: the WHOLE string must be one
                // canonical integer (no whitespace, sign, or trailing junk), else
                // the claim is rejected as INVALID_CLAIM upstream. Never crashes.
                const auto &s = claim.get_ref<const std::string &>();
                return qb::to_number<int64_t>(s);
            }
            return std::nullopt;
        };

        qb::jwt::VerifyOptions jwt_verify_options;

        auto alg_opt = qb::jwt::algorithm_from_string(_options.algorithm);
        if (!alg_opt) {
            error_info = {
                JwtError::ALGORITHM_MISMATCH, "JWT algorithm '" + _options.algorithm + "' is not supported or recognized by the library."
            };
            return std::nullopt;
        }
        jwt_verify_options.algorithm         = *alg_opt;
        jwt_verify_options.key               = _options.secret;
        jwt_verify_options.verify_expiration = _options.verify_exp;
        jwt_verify_options.verify_not_before = _options.verify_nbf;
        jwt_verify_options.clock_skew        = _options.leeway;

        if (_options.verify_iss) {
            jwt_verify_options.verify_issuer = true;
            jwt_verify_options.issuer        = _options.issuer;
        }
        if (_options.verify_aud) {
            jwt_verify_options.verify_audience = true;
            jwt_verify_options.audience        = _options.audience;
        }
        if (_options.verify_sub) {
            jwt_verify_options.verify_subject = true;
            jwt_verify_options.subject        = _options.subject;
        }

        qb::jwt::ValidationResult result = qb::jwt::verify(token, jwt_verify_options);

        if (result.is_valid()) {
            qb::json payload_json = qb::json::object();
            for (const auto &pair : result.payload) {
                if (is_textual_claim(pair.first)) {
                    // Text whatever it looks like: "123" stays the subject "123" (Huly QB-553).
                    payload_json[pair.first] = pair.second;
                } else if (pair.second == "true") {
                    payload_json[pair.first] = true;
                } else if (pair.second == "false") {
                    payload_json[pair.first] = false;
                } else {
                    // Exception-free parsing via qb::to_number (built on std::from_chars):
                    // ~50x faster than exception-based std::stold on invalid input and
                    // allocation-free. First try to parse the WHOLE string as an integer
                    // (most common case for JWT claims like timestamps).
                    if (const auto int_val = qb::to_number<long long>(pair.second)) {
                        // Successfully parsed entire string as integer
                        payload_json[pair.first] = *int_val;
                    } else {
                        // Try to parse as a finite, JSON-number-shaped decimal. qb::to_number
                        // also parses "inf"/"infinity"/"nan"; those must remain strings rather
                        // than silently become float claims, so gate on a JSON-number shape
                        // (digits, sign, '.', exponent only) and reject non-finite results.
                        const std::string &num_str     = pair.second;
                        bool               json_number = !num_str.empty() && (num_str[0] == '-' || (num_str[0] >= '0' && num_str[0] <= '9'));
                        for (char c : num_str) {
                            if (!((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E')) {
                                json_number = false;
                                break;
                            }
                        }
                        std::optional<double> double_val;
                        if (json_number)
                            double_val = qb::to_number<double>(num_str);
                        if (json_number && double_val && std::isfinite(*double_val)) {
                            // Successfully parsed entire string as double
                            payload_json[pair.first] = *double_val;
                        } else {
                            // Not a valid number, store as string
                            payload_json[pair.first] = pair.second;
                        }
                    }
                }
            }

            if (_options.verify_iat && payload_json.contains("iat")) {
                const auto iat_opt = parse_int64_claim(payload_json["iat"]);
                if (!iat_opt) {
                    error_info = {JwtError::INVALID_CLAIM, "Invalid 'iat' claim format."};
                    return std::nullopt;
                }
                const int64_t now = static_cast<int64_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
                const int64_t leeway = _options.leeway.count();
                if (*iat_opt > now + leeway) {
                    error_info = {JwtError::TOKEN_NOT_ACTIVE, "Token issued in the future (invalid 'iat')."};
                    return std::nullopt;
                }
            }

            return payload_json;
        } else {
            switch (result.error) {
                case qb::jwt::ValidationError::INVALID_FORMAT:
                    error_info = {JwtError::INVALID_TOKEN, "Invalid token format."};
                    break;
                case qb::jwt::ValidationError::INVALID_SIGNATURE:
                    error_info = {JwtError::INVALID_SIGNATURE, "Invalid token signature."};
                    break;
                case qb::jwt::ValidationError::TOKEN_EXPIRED:
                    error_info = {JwtError::TOKEN_EXPIRED, "Token has expired."};
                    break;
                case qb::jwt::ValidationError::TOKEN_NOT_ACTIVE:
                    error_info = {JwtError::TOKEN_NOT_ACTIVE, "Token is not yet active."};
                    break;
                case qb::jwt::ValidationError::INVALID_ISSUER:
                    error_info = {JwtError::INVALID_CLAIM, "Invalid issuer."};
                    break;
                case qb::jwt::ValidationError::INVALID_AUDIENCE:
                    error_info = {JwtError::INVALID_CLAIM, "Invalid audience."};
                    break;
                case qb::jwt::ValidationError::INVALID_SUBJECT:
                    error_info = {JwtError::INVALID_CLAIM, "Invalid subject."};
                    break;
                case qb::jwt::ValidationError::CLAIM_MISMATCH:
                    error_info = {JwtError::INVALID_CLAIM, "A specific claim value mismatch occurred."};
                    break;
                default:
                    error_info = {JwtError::INVALID_TOKEN, "Unknown JWT validation error."};
                    break;
            }
            return std::nullopt;
        }
    }

    void
    handle_error(ContextPtr ctx, const JwtErrorInfo &error) const {
        if (_error_handler) {
            try {
                _error_handler(ctx, error);
                if (ctx && !ctx->is_completed() && !ctx->is_cancelled()) {
                    ctx->complete(AsyncTaskResult::COMPLETE);
                }
                return;
            } catch (...) {
                // Fall through to default error response.
            }
        }

        qb::json response_body = {{"error", error.message}};

        ctx->response().status() = qb::http::status::UNAUTHORIZED;
        ctx->response().set_header("Content-Type", "application/json");
        ctx->response().body() = response_body.dump();
        ctx->complete(AsyncTaskResult::COMPLETE);
    }
};

/**
 * @brief Convenience factory creating a JwtMiddleware from a secret and algorithm.
 * @tparam SessionType The type of the session object.
 * @param secret Secret or public key.
 * @param algorithm JWT signing algorithm (default "HS256").
 * @return A shared pointer to the newly created middleware.
 */
template <typename SessionType>
std::shared_ptr<JwtMiddleware<SessionType>>
jwt_middleware(const std::string &secret, const std::string &algorithm = "HS256") {
    return JwtMiddleware<SessionType>::create(secret, algorithm);
}

/**
 * @brief Convenience factory creating a JwtMiddleware from detailed options.
 * @tparam SessionType The type of the session object.
 * @param options JwtOptions struct.
 * @return A shared pointer to the newly created middleware.
 */
template <typename SessionType>
std::shared_ptr<JwtMiddleware<SessionType>>
jwt_middleware_with_options(const JwtOptions &options) {
    return JwtMiddleware<SessionType>::create_with_options(options);
}
} // namespace qb::http
