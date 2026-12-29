#
# qb - C++ Actor Framework
# Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
#         limitations under the License.
#

# -----------------------------------------------------------------------------
# qbm-http test suite — tiered (unit / system / benchmark).
#
# Targets: qbm-http-test-<tier>-<name> via qb_register_module_test(TIER LABELS REQUIRES).
# REQUIRES gating decomposes the legacy single if(QB_HAS_SSL) bucket into its three real reasons:
#   - pure-logic http2 units: NO ssl (were accidentally gated) — they need only the
#     2/protocol/ wire codec, which qbm/http/CMakeLists.txt compiles unconditionally.
#     ONE exception: http2-client-validation REQUIRES ssl (its types ARE stcp/saccept).
#   - ws units/system: REQUIRES ssl — CRYPTO-LINK only (ws/ws.h #errors without qb::io::crypto for
#     Sec-WebSocket-Accept); they run plaintext ws://, not TLS.
#   - crypto/TLS: REQUIRES ssl for real (auth/jwt link; http2/https/ws TLS handshake at runtime).
#   - all system/* loopback tests: REQUIRES live (bind a loopback port).
# http3 stays behind QBM_HTTP_HAS_HTTP3.
#
# Every test registered here carries a tier, unit or system: the qhttp_test() calls below, and the
# entries registered by hand beside them (qb_add_test, add_test, a build contract, the symbol census).
# -----------------------------------------------------------------------------

# qhttp_test(<tier> <name> <relpath> [REQUIRES...] [DEFINES...] [LABELS extra...]) helper.
# INCLUDES ${CMAKE_CURRENT_SOURCE_DIR} (the tests/ dir) so the test files' `"../<hdr>.h"` module
# includes — authored relative to tests/ — keep resolving to qbm/http/<hdr>.h after the move into
# the unit/system/ subtrees. (Canonicalising those to <http/...> angle includes is a later cleanup.)
function(qhttp_test TIER NAME RELPATH)
    cmake_parse_arguments(T "" "TIMEOUT" "REQUIRES;DEFINES;EXTRA_LABELS" ${ARGN})
    qb_register_module_test(
        MODULE_NAME http TIER ${TIER} TEST_NAME ${NAME} TIMEOUT "${T_TIMEOUT}"
        SOURCES ${RELPATH}
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}
        DEFINES ${T_DEFINES}
        LABELS module:qbm-http tier:${TIER} ${T_EXTRA_LABELS}
        REQUIRES ${T_REQUIRES})
endfunction()

# =============================================================================
# UNIT — pure logic (no loop, no socket). Local FS + link-time crypto still unit.
# =============================================================================
# --- utility / uri / message / cookie ---
qhttp_test(unit utility-codec  unit/utility/utility-codec.cpp  EXTRA_LABELS utility)
qhttp_test(unit utility-split  unit/utility/utility-split.cpp  EXTRA_LABELS utility)
qhttp_test(unit utility-chars  unit/utility/utility-chars.cpp  EXTRA_LABELS utility)
qhttp_test(unit callable       unit/utility/callable.cpp       EXTRA_LABELS utility) # Huly QB-1284
qhttp_test(unit uri-parse      unit/uri/uri-parse.cpp          EXTRA_LABELS uri)
qhttp_test(unit http1-serialize-limits unit/http1/http1-serialize-limits.cpp EXTRA_LABELS http1)
# The >100MB body-rejection path is the ONLY place `protocol_limits::MAX_BODY_SIZE` is enforced
# rather than compared against a literal, and it shipped opt-in behind `QBM_HTTP_RUN_HUGE_BODY` with
# no lane and no CI job setting it — a security limit nothing exercised is a limit nobody knows is
# broken. Register the opt-in as its own ctest entry so a plain `ctest` runs it.
#
# Separate entry, not a default-on env var on the parent test, for two reasons: the two cases
# allocate ~100 MiB each, so `ctest -LE huge-body` drops them on a memory-constrained runner without
# touching the other 20 cases in the same binary; and the PASS/FAIL regexes below make it
# non-vacuous. Without them an env var that failed to propagate, or a `--gtest_filter` that matched
# nothing, would exit 0 and read as coverage — which is exactly how this path came to have none.
if (TARGET qbm-http-test-unit-http1-serialize-limits)
    # WORKING_DIRECTORY, like every qb_add_test() entry: this test runs
    # a test executable from a hand-written add_test(), and the omission was invisible until a Windows
    # multi-config build, where it hung in the DLL loader for its full 300 s TIMEOUT while its
    # 350 siblings ran. Kept even though the deployer now puts the DLLs beside the executable --
    # the point is that this entry should not differ from the others in the first place.
    add_test(NAME qbm-http-test-unit-http1-serialize-limits-huge-body
             COMMAND qbm-http-test-unit-http1-serialize-limits --gtest_filter=*SerializeLimitsTest.BodyExceedingLimitIsRejected
             WORKING_DIRECTORY "$<TARGET_FILE_DIR:qbm-http-test-unit-http1-serialize-limits>")
    set_tests_properties(qbm-http-test-unit-http1-serialize-limits-huge-body PROPERTIES
            ENVIRONMENT "QBM_HTTP_RUN_HUGE_BODY=1"
            LABELS "module:qbm-http;tier:unit;http1;huge-body"
            PASS_REGULAR_EXPRESSION "\\[  PASSED  \\] 2 tests"
            FAIL_REGULAR_EXPRESSION "\\[  FAILED  \\]|SKIPPED"
            TIMEOUT 300)
endif ()
# Build contracts (Huly QB-1248; qb_add_build_contract(), qb's cmake/qbBuildContract.cmake): an HTTP/1.1 or HTTP/2
# server session type that declares an `inactivity_timer_t` of its own does not compile -- its constructor's
# static_assert: the name is the one qb-io's extractSession() reads for the timer it stops. Each unit beside its control,
# the same unit without the declaration, the target of the entry's name. Registered by hand, as the entry above is: such
# an entry runs a build, not a test executable.
function(qhttp_build_contract NAME SOURCE MESSAGE)
    qb_add_build_contract(MODULE qbm-http NAME ${NAME} SOURCE ${SOURCE} LINK qbm-http
                          CONTROL_DEFINITION QBM_HTTP_CONTRACT_CONTROL
                          MESSAGE "${MESSAGE}")
endfunction()
qhttp_build_contract(inactivity-timer-name-h1 unit/build-contracts/inactivity-timer-name/reserved-h1.cpp
                     "a session type cannot declare one of its own")
if (QB_HAS_SSL) # the HTTP/2 server session runs over TLS
    qhttp_build_contract(inactivity-timer-name-h2 unit/build-contracts/inactivity-timer-name/reserved-h2.cpp
                         "a session type cannot declare one of its own")
endif ()
# A one-shot verb owns its callback, or refuses it: a name its call changes does not compile, nor one that does not copy, and
# the refusal is the only error (Huly QB-1362).
qhttp_build_contract(verb-name-that-changes unit/build-contracts/owned-callable/name-that-changes.cpp
                     "a call may change this one")
qhttp_build_contract(verb-name-that-does-not-copy unit/build-contracts/owned-callable/name-that-does-not-copy.cpp
                     "this one does not copy")
qhttp_test(unit http1-parse-limits     unit/http1/http1-parse-limits.cpp     EXTRA_LABELS http1)
qhttp_test(unit http1-request-smuggling unit/http1/http1-request-smuggling.cpp EXTRA_LABELS http1)
qhttp_test(unit http1-serialization unit/http1/http1-serialization.cpp EXTRA_LABELS http1)
qhttp_test(unit http1-protocol-framing unit/http1/http1-protocol-framing.cpp EXTRA_LABELS http1)
# The octets that delimit an HTTP/1.1 message, tried one by one on the parser (Huly QB-1463).
qhttp_test(unit http1-message-delimiting unit/http1/http1-message-delimiting.cpp EXTRA_LABELS http1)
# What ends a close-delimited response cleanly, judged from the disconnection event alone (Huly QB-1284).
qhttp_test(unit http1-clean-end unit/http1/http1-clean-end.cpp EXTRA_LABELS http1)
# debug-macro (Huly QB-1284): the module's public headers and its LOG_HTTP_* macros compile in a unit that defines DEBUG,
# to 1, to nothing and to 0 -- three units, whose build is the test.
qb_register_module_test(MODULE_NAME http TIER unit TEST_NAME debug-macro
    SOURCES unit/build-contracts/debug-macro/one.cpp unit/build-contracts/debug-macro/nothing.cpp
            unit/build-contracts/debug-macro/zero.cpp
    LABELS module:qbm-http tier:unit)
# stdout-log-fallback (Huly QB-1284): what the QB_STDOUT_LOGGING fallback of the LOG_HTTP_* macros keeps of a field's
# exceptions, and what it lets go -- the unit sees qbm/http/logger.h as such a program does (the fallback's one build).
qhttp_test(unit stdout-log-fallback unit/utility/stdout-log-fallback.cpp EXTRA_LABELS utility)
# The one-shot verbs have the types of 3.3.0, the overloads that take a tls_truncation beside them (Huly QB-1284): a
# program that names one by its type compiles. The checks are the compiler's.
qhttp_test(unit http1-verb-types unit/http1/http1-verb-types.cpp EXTRA_LABELS http1)
# llhttp-link-names (Huly QB-1139): qbm-http's llhttp fork and Node's http_parser linked in one program each run their
# own code. The fork links as qb_ + its upstream name; the stand-in defines the two C names the two parsers share
# (http_should_keep_alive, http_errno_name) and is linked BEFORE qbm-http. Without the renaming the link holds two of
# each: refused by GNU ld and MSVC, and on ld64 a Connection: close request comes out keep-alive. Registered with
# qb_add_test directly so the stand-in comes first on the link line; a static archive with qb's flags, so its runtime
# matches the test's, and a name that does not start with qbm- (DEPENDS reads such a name as a module).
add_library(llhttp-link-names-foreign-http-parser STATIC unit/http1/llhttp-link-names/foreign-http-parser.cpp)
_qb_apply_target_properties(llhttp-link-names-foreign-http-parser)
qb_add_test(MODULE qbm-http TIER unit NAME llhttp-link-names
            SOURCES unit/http1/llhttp-link-names/witness.cpp unit/http1/llhttp-link-names/caller.cpp
            DEPENDS llhttp-link-names-foreign-http-parser qbm-http
            LABELS http1)
# llhttp-identifiers (Huly QB-1284): the program's side of the renaming -- no macro of qbm-http's headers rewrites a word
# the program writes.
qhttp_test(unit llhttp-identifiers unit/http1/llhttp-identifiers.cpp EXTRA_LABELS http1)
# llhttp-symbols (Huly QB-1139): the census behind that witness -- no symbol libqbm-http DEFINES and exports keeps the
# fork's or upstream's C name (http_*, llhttp_*), and the fork's carry qb_llhttp_ (qb's cmake/qbSymbolPrefix.cmake).
# Guarded on the command: this module's own CI pairs a pull request with qb's BASE branch (tests.yml), which gains
# the helper only when qb's half of the change is integrated. Said at configure time, never silently; the
# superproject's qbm-tests lane builds the paired qb and always registers it.
if(COMMAND qb_add_symbol_prefix_test)
    qb_add_symbol_prefix_test(NAME qbm-http-test-unit-llhttp-symbols TARGET qbm-http
                              BANNED http_ llhttp_ REQUIRED qb_llhttp_ LABELS tier:unit module:qbm-http http1)
else()
    qb_status_message("qbm-http-test-unit-llhttp-symbols not registered: this qb has no qb_add_symbol_prefix_test()")
endif()
qhttp_test(unit validation-rules     unit/validation/validation-rules.cpp     EXTRA_LABELS validation)
qhttp_test(unit pattern              unit/validation/pattern.cpp              EXTRA_LABELS validation middleware)
qhttp_test(unit validation-schema    unit/validation/validation-schema.cpp    EXTRA_LABELS validation)
qhttp_test(unit validation-parameter unit/validation/validation-parameter.cpp EXTRA_LABELS validation)
qhttp_test(unit validation-sanitizer unit/validation/validation-sanitizer.cpp EXTRA_LABELS validation)
qhttp_test(unit validation-result    unit/validation/validation-result.cpp    EXTRA_LABELS validation)
qhttp_test(unit validation-request   unit/validation/validation-request.cpp   EXTRA_LABELS validation)
qhttp_test(unit validation-parameter-types unit/validation/validation-parameter-types.cpp EXTRA_LABELS validation)
qhttp_test(unit validation-request-params  unit/validation/validation-request-params.cpp  EXTRA_LABELS validation)
qhttp_test(unit validation-schema-policy unit/validation/validation-schema-policy.cpp EXTRA_LABELS validation)
qhttp_test(unit validation-error-type    unit/validation/validation-error-type.cpp    EXTRA_LABELS validation)
qhttp_test(unit body-codec       unit/message/body-codec.cpp)
qhttp_test(unit headers-utility  unit/message/headers-utility.cpp)
qhttp_test(unit message-types    unit/message/message-types.cpp)
qhttp_test(unit namespace-names  unit/message/namespace-names.cpp)
qhttp_test(unit response-accessors unit/message/response-accessors.cpp)
qhttp_test(unit body-uncompress-malformed unit/message/body-uncompress-malformed.cpp REQUIRES compression)
qhttp_test(unit cookie           unit/cookie/cookie.cpp)
qhttp_test(unit multipart-security unit/security/multipart-security.cpp EXTRA_LABELS security)
qhttp_test(unit content-length-preallocation unit/security/content-length-preallocation.cpp EXTRA_LABELS security)
qhttp_test(unit range-parser    unit/http1/range-parser.cpp    EXTRA_LABELS http1)
qhttp_test(unit date-parsing     unit/http-date/date-parsing.cpp)
qhttp_test(unit date-convenience unit/http-date/date-convenience.cpp)

# --- routing (router-* focused primitives + context) ---
qhttp_test(unit context-slots               unit/routing/context-slots.cpp            EXTRA_LABELS routing)
qhttp_test(unit router-methods-api          unit/routing/router-methods-api.cpp       EXTRA_LABELS routing)
qhttp_test(unit router-match                unit/routing/router-match.cpp             EXTRA_LABELS routing)
qhttp_test(unit router-async-dispatch       unit/routing/router-async-dispatch.cpp    EXTRA_LABELS routing)
qhttp_test(unit router-error-handling       unit/routing/router-error-handling.cpp    EXTRA_LABELS routing)
qhttp_test(unit router-middleware-chain     unit/routing/router-middleware-chain.cpp  EXTRA_LABELS routing)
qhttp_test(unit router-controller           unit/routing/router-controller.cpp        EXTRA_LABELS routing)
qhttp_test(unit router-group                unit/routing/router-group.cpp             EXTRA_LABELS routing)
qhttp_test(unit router-pipeline-integration unit/routing/router-pipeline-integration.cpp EXTRA_LABELS routing)
# routing-* : four concern-split files dissolved from the legacy test-router.cpp monolith
qhttp_test(unit routing-match      unit/routing/routing-match.cpp      EXTRA_LABELS routing)
qhttp_test(unit routing-methods    unit/routing/routing-methods.cpp    EXTRA_LABELS routing)
qhttp_test(unit routing-middleware unit/routing/routing-middleware.cpp EXTRA_LABELS routing)
qhttp_test(unit routing-compile    unit/routing/routing-compile.cpp    EXTRA_LABELS routing)
qhttp_test(unit routing-lifetime   unit/routing/routing-lifetime.cpp   EXTRA_LABELS routing)
qhttp_test(unit path-parameters    unit/routing/path-parameters.cpp    EXTRA_LABELS routing)
qhttp_test(unit response-stream-taken unit/routing/response-stream-taken.cpp EXTRA_LABELS routing) # Huly QB-1284: written() after a write that threw
qhttp_test(unit handler-node       unit/routing/handler-node.cpp       EXTRA_LABELS routing)
qhttp_test(unit handler-node-extra unit/routing/handler-node-extra.cpp EXTRA_LABELS routing)

# --- middleware (pure) ---
qhttp_test(unit middleware-conditional      unit/middleware/middleware-conditional.cpp      EXTRA_LABELS middleware)
qhttp_test(unit middleware-transform        unit/middleware/middleware-transform.cpp        EXTRA_LABELS middleware)
qhttp_test(unit middleware-timing           unit/middleware/middleware-timing.cpp           EXTRA_LABELS middleware)
qhttp_test(unit middleware-logging          unit/middleware/middleware-logging.cpp          EXTRA_LABELS middleware)
qhttp_test(unit middleware-security-headers unit/middleware/middleware-security-headers.cpp EXTRA_LABELS middleware)
qhttp_test(unit middleware-compression      unit/middleware/middleware-compression.cpp      EXTRA_LABELS middleware)
qhttp_test(unit middleware-cors             unit/middleware/middleware-cors.cpp             EXTRA_LABELS middleware)
qhttp_test(unit middleware-csrf             unit/middleware/middleware-csrf.cpp             EXTRA_LABELS middleware)
qhttp_test(unit middleware-recaptcha        unit/middleware/middleware-recaptcha.cpp        EXTRA_LABELS middleware)
qhttp_test(unit middleware-error-handling   unit/middleware/middleware-error-handling.cpp   EXTRA_LABELS middleware)
qhttp_test(unit middleware-validator        unit/middleware/middleware-validator.cpp        EXTRA_LABELS middleware)
qhttp_test(unit middleware-static-files     unit/middleware/middleware-static-files.cpp     EXTRA_LABELS middleware)
qhttp_test(unit middleware-rate-limit        unit/middleware/middleware-rate-limit.cpp        EXTRA_LABELS middleware)
qhttp_test(unit middleware-rate-limit-window unit/middleware/middleware-rate-limit-window.cpp EXTRA_LABELS middleware slow)
# crypto-link (OpenSSL HMAC/SHA at link)
qhttp_test(unit middleware-auth unit/middleware/middleware-auth.cpp REQUIRES ssl EXTRA_LABELS middleware ssl)
qhttp_test(unit middleware-jwt  unit/middleware/middleware-jwt.cpp  REQUIRES ssl EXTRA_LABELS middleware ssl)
qhttp_test(unit auth-manager    unit/auth/auth-manager.cpp          REQUIRES ssl EXTRA_LABELS auth ssl)
qhttp_test(unit options-algorithm unit/auth/options-algorithm.cpp    REQUIRES ssl EXTRA_LABELS auth ssl)

# --- http2 pure-logic (UN-GATED from the legacy SSL bucket) ---
qhttp_test(unit http2-frame-layer      unit/http2/http2-frame-layer.cpp      EXTRA_LABELS http2)
qhttp_test(unit http2-server-protocol  unit/http2/http2-server-protocol.cpp  EXTRA_LABELS http2 TIMEOUT 180) # 55 s alone: g++ 14, Debug, ASan + UBSan
qhttp_test(unit http2-client-protocol  unit/http2/http2-client-protocol.cpp  EXTRA_LABELS http2)
# What crosses the client's reset of a response body past MAX_BODY_SIZE (Huly QB-1270): 100 MiB through the harness,
# so a binary of its own, labelled `huge-body` like the others (`ctest -LE huge-body` drops it).
qhttp_test(unit http2-client-huge-body unit/http2/http2-client-huge-body.cpp EXTRA_LABELS http2 huge-body)
qhttp_test(unit hpack-codec            unit/http2/hpack-codec.cpp            EXTRA_LABELS http2)
qhttp_test(unit hpack-encoder-strategy unit/http2/hpack-encoder-strategy.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-header-validation unit/http2/http2-header-validation.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-protocol-state    unit/http2/http2-protocol-state.cpp    EXTRA_LABELS http2)
# ...except this one: it drives qb::http2::Client / qb::http2::DefaultSession, whose CLASS
# DEFINITIONS derive from qb::io::async::tcp::client<..., qb::io::transport::stcp> and
# ::acceptor<..., transport::saccept>. No handshake runs at test time, but the types do not
# exist at all without OpenSSL, so this TU cannot compile on QB_HAS_SSL=OFF.
qhttp_test(unit http2-client-validation unit/http2/http2-client-validation.cpp REQUIRES ssl EXTRA_LABELS http2 ssl)
qhttp_test(unit http2-stream-state      unit/http2/http2-stream-state.cpp      EXTRA_LABELS http2)
qhttp_test(unit http2-protocol-coverage unit/http2/http2-protocol-coverage.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-protocol-roundtrip unit/http2/http2-protocol-roundtrip.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-server-coverage-deep unit/http2/http2-server-coverage-deep.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-client-coverage-deep unit/http2/http2-client-coverage-deep.cpp EXTRA_LABELS http2)
qhttp_test(unit http2-server-stream unit/http2/http2-server-stream.cpp EXTRA_LABELS http2 routing) # Huly QB-86: the streamed response, frame by frame
qhttp_test(unit sse-format unit/sse/sse-format.cpp EXTRA_LABELS routing) # Huly QB-86: the wire form of a Server-Sent Event
# The reconnection backoff policy the h2 client follows (Huly QB-103) is qb-io's
# qb::io::reconnect_policy since Huly QB-126; its arithmetic is pinned by qb-io-test-unit-reconnect-contract.
# ws units (crypto-link ssl: ws.h #errors without qb::io::crypto; pure-logic, no socket)
qhttp_test(unit ws-close-frame-negative   unit/ws/ws-close-frame-negative.cpp   REQUIRES ssl EXTRA_LABELS ws)
qhttp_test(unit ws-frame-allocation       unit/ws/ws-frame-allocation.cpp       REQUIRES ssl EXTRA_LABELS ws)
qhttp_test(unit ws-frame-encode-validation unit/ws/ws-frame-encode-validation.cpp REQUIRES ssl EXTRA_LABELS ws)
qhttp_test(unit ws-key-crypto             unit/ws/ws-key-crypto.cpp             REQUIRES ssl EXTRA_LABELS ws)

# =============================================================================
# SYSTEM — in-process loopback client+server (REQUIRES live). Local TLS = +ssl.
# =============================================================================
qhttp_test(system http1-client         system/http1/http1-client.cpp         REQUIRES live EXTRA_LABELS http1)
# Huly QB-1246: a client with static storage -- destroyed after the main thread's event loop -- ends cleanly at process
# exit, one child per case (qb's static_exit_support.h). No `ws` / `http3` label: CI counts the http3-labelled tests.
qhttp_test(system client-static-exit system/client/client-static-exit.cpp REQUIRES live EXTRA_LABELS http1)
qhttp_test(unit client-deadlines unit/client-deadlines.cpp REQUIRES ssl EXTRA_LABELS http1 http2 ssl)
qhttp_test(system callable-moves system/client/callable-moves.cpp REQUIRES ssl EXTRA_LABELS http1 http2 routing ssl) # Huly QB-1284
if (TARGET qbm-http-test-system-client-static-exit)
    target_include_directories(qbm-http-test-system-client-static-exit PRIVATE "${QB_ROOT_DIR}/tests/io/shared")
endif ()
qhttp_test(system http1-loopback-basic system/http1/http1-loopback-basic.cpp REQUIRES live EXTRA_LABELS http1)
qhttp_test(system http1-loopback system/http1/http1-loopback.cpp REQUIRES ssl live EXTRA_LABELS http1)
qhttp_test(system http1-extraction system/http1/http1-extraction.cpp REQUIRES live EXTRA_LABELS http1) # Huly QB-1182
# An HTTPS/1.1 response the server abandons ends its TLS stream without a close_notify, one it completes with it, as a raw
# OpenSSL client reads them (Huly QB-1270).
qhttp_test(system http1-tls-cut-response system/http1/http1-tls-cut-response.cpp REQUIRES ssl live EXTRA_LABELS http1 ssl)
# A reset, the loop's kill, a TLS close with no close_notify is no clean end: a response its connection's close delimits is
# cut, a last response the reset cut is not transmitted (Huly QB-1284). TLS cases where SSL builds; kill cases Release, POSIX.
qhttp_test(system http1-unclean-end system/http1/http1-unclean-end.cpp REQUIRES live EXTRA_LABELS http1)
qhttp_test(system http1-client-failure system/http1/http1-client-failure.cpp REQUIRES live EXTRA_LABELS http1) # Huly QB-1284: the failure each client-made response carries
# Where a message ends, form by form, as the server and the client read it on a connection (Huly QB-1463).
qhttp_test(system http1-message-delimiting system/http1/http1-message-delimiting.cpp REQUIRES live EXTRA_LABELS http1)
# The octets a server sends when no request waits for a response, as the persistent client reads them (Huly QB-1471).
qhttp_test(system http1-client-unasked-octets system/http1/http1-client-unasked-octets.cpp REQUIRES live EXTRA_LABELS http1)
qhttp_test(system named-completion system/http1/named-completion.cpp REQUIRES live EXTRA_LABELS http1) # Huly QB-1284: which call operator a one-shot verb calls
qhttp_test(system router-e2e-advanced  system/routing/router-e2e-advanced.cpp REQUIRES live EXTRA_LABELS http1 routing)
qhttp_test(system response-stream      system/routing/response-stream.cpp      REQUIRES live EXTRA_LABELS http1 routing) # Huly QB-86
# The buffered body's bound (protocol_limits::MAX_BODY_SIZE, Huly QB-86) allocates ~200 MiB: the same source, built with
# QBM_TEST_RESPONSE_STREAM_HUGE_BODY, is a binary of its own that runs that case alone, labelled `huge-body` like the
# serializer limits' and the server factory's (`ctest -LE huge-body` drops it) -- a binary, not a hand-written re-run:
# its ctest name stays a target name.
qhttp_test(system response-stream-huge-body system/routing/response-stream.cpp REQUIRES live
           DEFINES QBM_TEST_RESPONSE_STREAM_HUGE_BODY EXTRA_LABELS http1 routing huge-body)
# ONE source, FOUR binaries (Huly QB-1283): its cases wait on purpose, and one binary ran them in 104 to 116 s on
# Windows, past the system tier's 120 s in Debug. QB_HTTP2_CLIENT_CASES names the part each registers (the file's head
# says which, suite by suite), each part at most half the tier's timeout; http2-client-parts holds that every case of
# the file is registered by exactly one of them -- a case in no part, or in two, fails it, and a part that lost its
# cases fails it alone (the file's #error fires only outside 1..4). No --gtest_fail_if_no_test_selected: GoogleTest
# 1.15.2 has no such flag, and a --gtest_ flag it does not know makes a binary print its help and run no case, exit 0.
qhttp_test(system http2-client           system/http2/http2-client.cpp REQUIRES ssl live DEFINES QB_HTTP2_CLIENT_CASES=1
           EXTRA_LABELS http2 ssl)
qhttp_test(system http2-client-server    system/http2/http2-client.cpp REQUIRES ssl live DEFINES QB_HTTP2_CLIENT_CASES=2
           EXTRA_LABELS http2 ssl)
qhttp_test(system http2-client-callbacks system/http2/http2-client.cpp REQUIRES ssl live DEFINES QB_HTTP2_CLIENT_CASES=3
           EXTRA_LABELS http2 ssl)
qhttp_test(system http2-client-throws    system/http2/http2-client.cpp REQUIRES ssl live DEFINES QB_HTTP2_CLIENT_CASES=4
           EXTRA_LABELS http2 ssl)
if (TARGET qbm-http-test-system-http2-client)
    set(_qhttp_h2_parts "")
    foreach (_qhttp_h2_part http2-client http2-client-server http2-client-callbacks http2-client-throws)
        list(APPEND _qhttp_h2_parts "$<TARGET_FILE:qbm-http-test-system-${_qhttp_h2_part}>")
    endforeach ()
    list(JOIN _qhttp_h2_parts "|" _qhttp_h2_parts)
    # Registered by hand, as the huge-body entry above is: it runs a script over the four binaries, not one of them.
    add_test(NAME qbm-http-test-system-http2-client-parts
             COMMAND ${CMAKE_COMMAND} "-DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/system/http2/http2-client.cpp"
                     "-DBINARIES=${_qhttp_h2_parts}" "-DLOGGING=${QB_WITH_LOGGING}"
                     -P "${CMAKE_CURRENT_SOURCE_DIR}/system/http2/http2-client-parts.cmake"
             WORKING_DIRECTORY "$<TARGET_FILE_DIR:qbm-http-test-system-http2-client>")
    set_tests_properties(qbm-http-test-system-http2-client-parts PROPERTIES
            LABELS "module:qbm-http;tier:system;http2;ssl;live"
            PASS_REGULAR_EXPRESSION "http2-client-parts: [0-9]+ cases, each registered by exactly one binary"
            TIMEOUT 120)
    unset(_qhttp_h2_parts)
    unset(_qhttp_h2_part)
endif ()
# The same over real TLS sockets: a server streams 100 MiB past the limit (Huly QB-1270), a binary labelled `huge-body`.
qhttp_test(system http2-client-huge-body system/http2/http2-client-huge-body.cpp REQUIRES ssl live
           EXTRA_LABELS http2 ssl huge-body)
qhttp_test(system http2-client-coro system/http2/http2-client-coro.cpp REQUIRES ssl live EXTRA_LABELS http2 coro ssl)
qhttp_test(system http2-response-stream system/http2/http2-response-stream.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl routing) # Huly QB-86
qhttp_test(system http2-control-replies system/http2/http2-control-replies.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl) # Huly QB-1270: the PING/SETTINGS guard over real sockets
qhttp_test(system http2-server-goaway system/http2/http2-server-goaway.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl) # Huly QB-1270: the GOAWAY a connection error owes
# The HTTP/2 client and server session name the error their connection ended with (Huly QB-1284).
qhttp_test(system http2-unclean-end system/http2/http2-unclean-end.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl)
qhttp_test(system http2-client-failure system/http2/http2-client-failure.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl) # Huly QB-1284: the failure each client-made response carries
qhttp_test(system http2-close-after-peer system/http2/http2-close-after-peer.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl) # Huly QB-1270: a connection this side ends closes after its peer, a flood at once
qhttp_test(system sse-stream system/routing/sse-stream.cpp REQUIRES live EXTRA_LABELS routing) # Huly QB-86: SSE on h1 (h2 under ssl, h3 under http3 inside)
qhttp_test(system make-server-factory-http1 system/server/make-server-factory.cpp REQUIRES live
           DEFINES QBM_TEST_FACTORY_PLAINTEXT_ONLY EXTRA_LABELS http1)
qhttp_test(system make-server-factory-tls system/server/make-server-factory.cpp REQUIRES ssl live
           DEFINES QBM_TEST_FACTORY_TLS_ONLY EXTRA_LABELS http1 http2 ssl)
if(TARGET qbm-http-test-system-make-server-factory-tls)
    target_sources(qbm-http-test-system-make-server-factory-tls PRIVATE system/server/tls-operations.cpp)
endif()
# A request body exactly at the default cap (MAX_BODY_SIZE, 100 MiB) must be served: its message was past the
# transport's generic message cap and was cut with no answer (Huly QB-168). ~200 MiB of server memory, so the case
# is its own binary, labelled `huge-body` like the serialization one above (`ctest -LE huge-body` drops it) -- a
# binary, not another hand-written re-run: its ctest name stays a target name.
qhttp_test(system make-server-factory-huge-body system/server/make-server-factory-huge-body.cpp REQUIRES live
           EXTRA_LABELS http1 huge-body)
qhttp_test(system listen-start-parity system/server/listen-start-parity.cpp REQUIRES live EXTRA_LABELS http1 http2)
qhttp_test(system acceptor-disconnect system/server/acceptor-disconnect.cpp REQUIRES live EXTRA_LABELS http1 http2)
qhttp_test(system server-drain system/server/server-drain.cpp REQUIRES live EXTRA_LABELS http1)
qhttp_test(system server-drain-h2 system/server/server-drain-h2.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl)
# std::exit() from a server's own callbacks exits, the server static or owned by a static unique_ptr (Huly QB-1284):
# death tests, one child each; the HTTP/3 cases where the module builds HTTP/3 (not labelled http3: the binary is not one).
qhttp_test(system server-static-exit system/server/server-static-exit.cpp REQUIRES ssl live EXTRA_LABELS http1 http2 ssl)
qhttp_test(system context-let-go system/server/context-let-go.cpp REQUIRES ssl live EXTRA_LABELS http1 http2 ssl) # Huly QB-1284
qhttp_test(system middleware-pipeline-system system/middleware/middleware-pipeline-system.cpp REQUIRES live EXTRA_LABELS middleware)
qhttp_test(system static-files-stream system/middleware/static-files-stream.cpp REQUIRES live EXTRA_LABELS http1 middleware) # Huly QB-101
qhttp_test(system middleware-auth-jwt-system system/middleware/middleware-auth-jwt-system.cpp REQUIRES ssl live EXTRA_LABELS middleware ssl)
qhttp_test(system coro-client-http1    system/coro/coro-client-http1.cpp     REQUIRES live EXTRA_LABELS http1 coro)
qhttp_test(system coro-server-http1    system/coro/coro-server-http1.cpp     REQUIRES live EXTRA_LABELS http1 coro)
qhttp_test(system coro-gateway-e2e     system/coro/coro-gateway-e2e.cpp      REQUIRES live EXTRA_LABELS http1 coro)
# SYSTEM -- a coroutine of the program's own type destroyed at any step of a request or of a drain(), its wake queued included
# (Huly QB-1292). The steps are driven by qb's qb_test_queued_wake.h. No daemon.
qhttp_test(system queued-wake-teardown system/coro/queued-wake-teardown.cpp EXTRA_LABELS coro)
if (TARGET qbm-http-test-system-queued-wake-teardown)
    target_include_directories(qbm-http-test-system-queued-wake-teardown PRIVATE "${QB_ROOT_DIR}/tests/shared")
endif ()
# ws system — crypto-link ssl + live (plaintext ws:// but ws.h needs crypto to link)
qhttp_test(system ws-client-echo   system/ws/ws-client-echo.cpp   REQUIRES ssl live EXTRA_LABELS ws)
qhttp_test(system ws-robustness    system/ws/ws-robustness.cpp    REQUIRES ssl live EXTRA_LABELS ws)
qhttp_test(system ws-coro-client   system/ws/ws-coro-client.cpp   REQUIRES ssl live EXTRA_LABELS ws coro)
qhttp_test(system ws-coro-server   system/ws/ws-coro-server.cpp   REQUIRES ssl live EXTRA_LABELS ws coro)
qhttp_test(system ws-coro-handoff  system/ws/ws-coro-handoff.cpp  REQUIRES ssl live EXTRA_LABELS ws coro)
qhttp_test(system ws-framing-edge  system/ws/ws-framing-edge.cpp  REQUIRES ssl live EXTRA_LABELS ws)
qhttp_test(system ws-lifecycle             system/ws/ws-lifecycle.cpp             REQUIRES ssl live EXTRA_LABELS ws)
qhttp_test(system ws-handshake-security    system/ws/ws-handshake-security.cpp    REQUIRES ssl live EXTRA_LABELS ws)
qhttp_test(system ws-coro-handshake-negative system/ws/ws-coro-handshake-negative.cpp REQUIRES ssl live EXTRA_LABELS ws coro)
qhttp_test(system ws-client-hardening      system/ws/ws-client-hardening.cpp      REQUIRES ssl live EXTRA_LABELS ws)

# =============================================================================
# GATED BY THE BUILD — the HTTP/3 entries, registered only with QBM_HTTP_HAS_HTTP3, then the binaries that
# replace the global allocation functions, registered only where no sanitizer runtime defines them strong.
# =============================================================================

# =============================================================================
# HTTP/3 — gated on QBM_HTTP_HAS_HTTP3 (ngtcp2): one unit entry, then the system entries.
# =============================================================================
if(QBM_HTTP_HAS_HTTP3)
    qhttp_test(unit   http3-validation unit/http3/http3-validation.cpp EXTRA_LABELS http3)
    # Direct connection<Owner> round-trip: drives the real nghttp3 engine in-process (no QUIC/TLS/socket,
    # no daemon) — so it needs neither `live` nor the quic/ssl transport gates, only QBM_HTTP_HAS_HTTP3.
    qhttp_test(system http3-connection-direct system/http3/http3-connection-direct.cpp EXTRA_LABELS http3)
    qhttp_test(system http3-loopback   system/http3/http3-loopback.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl)
    # Huly QB-86; and what a connection's output may hold in its QUIC transport (Huly QB-1284), a source of the same binary
    qhttp_test(system http3-response-stream "system/http3/http3-response-stream.cpp;system/http3/http3-output-bounds.cpp;system/http3/http3-answers.cpp" REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl routing)
    # Huly QB-1304: what the server keeps for a client that stops doing its part has an end. One case waits for a timer, 5 s.
    qhttp_test(system http3-peer-bounds system/http3/http3-peer-bounds.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl)
    qhttp_test(system http3-client-failure system/http3/http3-client-failure.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl) # Huly QB-1284: the failure each client-made response carries
    qhttp_test(system http3-generation system/http3/http3-generation.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl) # Huly QB-1284: the end of a QUIC endpoint's generation of connections
    qhttp_test(system http3-interop    system/http3/http3-interop.cpp  REQUIRES quic ssl live EXTRA_LABELS http3 interop)
    qhttp_test(system http3-own-streams system/http3/http3-own-streams.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl) # Huly QB-1287: a peer that does not allow an endpoint's own control and QPACK streams; Huly QB-1288: a client's cancellations
endif()

# Neither under clang's Thread-, Memory- or DataFlowSanitizer off Apple, nor its LeakSanitizer alone (Huly QB-1283,
# found on three runtimes in turn): each runtime there is a static archive that defines every new/delete
# form strong, each one a binary replaces a duplicate at its link -- the gate of qb's own three (qb/tests/io:
# close-after-peer-alloc, uri-alloc, quic-native-alloc-failure). g++'s sanitizers and Apple's (shared runtimes), ASan
# and every other build run both.
if (NOT (CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT APPLE
         AND (QB_SANITIZE MATCHES "thread|memory|dataflow" OR (QB_SANITIZE MATCHES "leak" AND NOT QB_SANITIZE MATCHES "address"))))
    # HTTP/1.1 allocation failures (Huly QB-1186): the binary replaces the global operator new to fail one allocation
    # of a parse at a time, so it shares its binary with no other test.
    qhttp_test(unit http1-parse-alloc-failure unit/http1/http1-parse-alloc-failure.cpp EXTRA_LABELS http1)
    # A body assigned what there is no memory to copy (Huly QB-1284): the same, for each allocation of each assignment.
    qhttp_test(unit body-alloc-failure unit/message/body-alloc-failure.cpp EXTRA_LABELS message)
    # A cancellation whose reason cannot be allocated (Huly QB-1284): the same, for each allocation of Context::cancel().
    qhttp_test(unit context-cancel-alloc-failure unit/routing/context-cancel-alloc-failure.cpp EXTRA_LABELS routing)
    # A request through each middleware of the module, each of its allocations refused in turn (Huly QB-1284): the same.
    qhttp_test(unit middleware-alloc-failure unit/middleware/middleware-alloc-failure.cpp EXTRA_LABELS middleware)
    # A request cancelled with no memory for its reason, on the three servers (Huly QB-1284): the same.
    qhttp_test(system cancel-alloc-failure system/server/cancel-alloc-failure.cpp REQUIRES ssl live EXTRA_LABELS http1 http2 ssl)
    # What an HTTP/1.1 session's queue of pipelined requests holds, and when it reads no more (Huly QB-1280): the binary
    # counts the heap, and refuses the queue one allocation.
    qhttp_test(system server-pipelined-queue system/server/server-pipelined-queue.cpp REQUIRES live EXTRA_LABELS http1)
    # What throws while a request is routed, on the servers of the three protocols (Huly QB-1284): the same.
    qhttp_test(system routing-throws system/server/routing-throws.cpp REQUIRES ssl live EXTRA_LABELS http1 http2 ssl routing)
    # An exchange, each of its allocations refused in turn, on the servers of the three protocols (Huly QB-1284): the same.
    # ONE source, a binary for the clients of each version, QB_REFUSED_EXCHANGE_OVER: 35 s in the longest, five times that under ASan.
    qhttp_test(system refused-exchange system/server/refused-exchange.cpp REQUIRES ssl live DEFINES QB_REFUSED_EXCHANGE_OVER=1
               EXTRA_LABELS http1 http2 ssl)
    qhttp_test(system refused-exchange-http2 system/server/refused-exchange.cpp REQUIRES ssl live TIMEOUT 300 DEFINES QB_REFUSED_EXCHANGE_OVER=2
               EXTRA_LABELS http2 ssl)
    # A WebSocket connection, each of its allocations refused in turn, the clients and the servers of the module (Huly QB-1284): the same.
    qhttp_test(system ws-refused-exchange system/ws/ws-refused-exchange.cpp REQUIRES ssl live EXTRA_LABELS ws coro)
    # A callable of the program kept, replaced or refused with no memory to be had (Huly QB-1284): the same.
    qhttp_test(unit callable-alloc-failure unit/utility/callable-alloc-failure.cpp EXTRA_LABELS utility)
    # An answer a client keeps for its turn while an allocation fails (Huly QB-1284): the same, for the three clients.
    qhttp_test(system client-alloc-failure system/client/client-alloc-failure.cpp REQUIRES live EXTRA_LABELS http1)
    # A push_requests() that throws, each of its allocations refused in turn (Huly QB-1284): the same, for the three clients.
    qhttp_test(system batch-alloc-failure system/client/batch-alloc-failure.cpp REQUIRES ssl live EXTRA_LABELS http1 http2 ssl)

    # A streamed response's head whose own work fails to allocate (QB-1283): the binary replaces the
    # global operator new to fail one server-thread allocation at a time, so it shares its binary with no other test.
    qhttp_test(system http2-head-alloc-failure system/http2/http2-head-alloc-failure.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl routing)

    # A protocol installed where the HTTP/2 session's own was cleared (Huly QB-1248): the binary replaces the global
    # allocation functions to construct the replacement in the cleared protocol's storage, so it shares its binary with
    # no other test.
    qhttp_test(system http2-protocol-identity system/http2/http2-protocol-identity.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl)

    # An HTTP/3 client whose backend is replaced while the end of its connection cannot be scheduled (Huly QB-1284): the
    # binary replaces the global operator new to fail the client's scheduling of that end, so it shares its binary with no
    # other test.
    if(QBM_HTTP_HAS_HTTP3)
        qhttp_test(system http3-client-alloc-failure system/http3/http3-client-alloc-failure.cpp REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl)
        # An HTTP/3 server whose generation's end, then whose answers, cannot allocate (Huly QB-1284): the binary fails the
        # n-th allocation of either, so it shares its binary with no other test.
        qhttp_test(system http3-generation-alloc-failure "system/http3/http3-generation-alloc-failure.cpp;system/http3/http3-answer-alloc-failure.cpp" REQUIRES quic ssl live EXTRA_LABELS http3 quic ssl)
        # The exchange of refused-exchange above, on the HTTP/3 server.
        qhttp_test(system refused-exchange-http3 system/server/refused-exchange.cpp REQUIRES quic ssl live TIMEOUT 300 DEFINES QB_REFUSED_EXCHANGE_OVER=3
                   EXTRA_LABELS http3 quic ssl)
    endif()
else ()
    # Not silent: what this runtime's strong new/delete keeps out, by name.
    qb_status_message("qbm-http tests not built under QB_SANITIZE=${QB_SANITIZE} (clang off Apple): http1-parse-alloc-failure, body-alloc-failure, context-cancel-alloc-failure, middleware-alloc-failure, cancel-alloc-failure, server-pipelined-queue, routing-throws, refused-exchange, refused-exchange-http2, refused-exchange-http3, ws-refused-exchange, callable-alloc-failure, client-alloc-failure, batch-alloc-failure, http2-head-alloc-failure, http2-protocol-identity, http3-client-alloc-failure, http3-generation-alloc-failure")
endif ()

# SSL resources are copied by qb_setup_test_resources() (qb/CMakeLists.txt); tests find them in CWD.
qb_status_message("Configured qbm-http tests (tiers: unit, system)")


# -----------------------------------------------------------------------------
# Benchmarks — google-benchmark harnesses (qbm-http-bench-<name>). REQUIRES gates as for tests.
# -----------------------------------------------------------------------------
function(qhttp_bench NAME RELPATH)
    cmake_parse_arguments(B "" "" "REQUIRES;EXTRA_LABELS" ${ARGN})
    qb_register_module_benchmark(
        MODULE_NAME http BENCH_NAME ${NAME}
        SOURCES ${RELPATH}
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}
        LABELS module:qbm-http bench ${B_EXTRA_LABELS}
        REQUIRES ${B_REQUIRES})
endfunction()

qhttp_bench(route-match      benchmark/routing/route-match.bench.cpp     EXTRA_LABELS routing)
qhttp_bench(validation-rules benchmark/validation/validation-rules.bench.cpp EXTRA_LABELS validation)
qhttp_bench(http1-parser     benchmark/http1/http1-parser.bench.cpp      EXTRA_LABELS http1)
qhttp_bench(http1-serialize  benchmark/http1/http1-serialize.bench.cpp   EXTRA_LABELS http1)
qhttp_bench(http1-access-log-loopback benchmark/http1/access-log-loopback.bench.cpp EXTRA_LABELS http1 middleware)
qhttp_bench(hpack            benchmark/http2/hpack.bench.cpp             EXTRA_LABELS http2)
qhttp_bench(frame-codec      benchmark/http2/frame-codec.bench.cpp       EXTRA_LABELS http2)
qhttp_bench(http2-server-request benchmark/http2/server-request.bench.cpp EXTRA_LABELS http2)
qhttp_bench(http2-client-loopback benchmark/http2/client-loopback.bench.cpp REQUIRES ssl EXTRA_LABELS http2 ssl)
qhttp_bench(cors             benchmark/middleware/cors.bench.cpp         EXTRA_LABELS middleware)
qhttp_bench(static-files     benchmark/middleware/static-files.bench.cpp EXTRA_LABELS middleware)
qhttp_bench(body-codec       benchmark/message/body-codec.bench.cpp      EXTRA_LABELS message)
qhttp_bench(uri-parse        benchmark/uri/uri-parse.bench.cpp           EXTRA_LABELS uri)
qhttp_bench(ws-throughput    benchmark/ws/ws-throughput.bench.cpp        REQUIRES ssl         EXTRA_LABELS ws)
qhttp_bench(auth-verify      benchmark/middleware/auth-verify.bench.cpp  REQUIRES ssl         EXTRA_LABELS middleware ssl)
qhttp_bench(compression      benchmark/middleware/compression.bench.cpp  REQUIRES compression EXTRA_LABELS middleware)
if(QBM_HTTP_HAS_HTTP3)
    qhttp_bench(http3-field-block benchmark/http3/field-block.bench.cpp  EXTRA_LABELS http3)
    qhttp_bench(http3-client-loopback benchmark/http3/client-loopback.bench.cpp REQUIRES quic ssl EXTRA_LABELS http3 quic ssl)
endif()

# --- observability (Huly QB-166, QB-90, QB-154) ---
qhttp_test(unit middleware-request-id unit/middleware/middleware-request-id.cpp EXTRA_LABELS middleware)
qhttp_test(unit router-observer unit/routing/router-observer.cpp EXTRA_LABELS routing)
qhttp_test(unit middleware-access-log unit/middleware/middleware-access-log.cpp EXTRA_LABELS middleware)
qhttp_test(unit middleware-metrics unit/middleware/middleware-metrics.cpp EXTRA_LABELS middleware)
qhttp_test(system metrics-endpoint system/middleware/metrics-endpoint.cpp EXTRA_LABELS middleware requires-multicore coroutine)
# Huly QB-1246: the HTTP/2 client with static storage at process exit (the other clients: client-static-exit above).
qhttp_test(system http2-client-static-exit system/http2/http2-client-static-exit.cpp REQUIRES ssl live EXTRA_LABELS http2 ssl)
if (TARGET qbm-http-test-system-http2-client-static-exit)
    target_include_directories(qbm-http-test-system-http2-client-static-exit PRIVATE "${QB_ROOT_DIR}/tests/io/shared")
endif ()
