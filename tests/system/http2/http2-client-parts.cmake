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

# http2-client-parts (Huly QB-1283, round 63): every case of http2-client.cpp is registered by exactly ONE of the four
# binaries built from it (QB_HTTP2_CLIENT_CASES=1..4, tests/CMakeLists.txt). A case the file's preprocessor puts in no
# part -- or in a region every part compiles -- ran nowhere, or ran twice, and nothing else would say so: each binary
# passes on what it registered.
#   cmake -DSOURCE=<http2-client.cpp> -DBINARIES=<b1>|<b2>|<b3>|<b4> -DLOGGING=<QB_WITH_LOGGING> -P http2-client-parts.cmake
# The cases of the source are its TEST / TEST_F lines; those inside `#ifdef QB_WITH_LOGGING` are expected only in a build
# with a logger. Each binary is asked `--gtest_list_tests`. Prints "http2-client-parts: <n> cases, each registered by
# exactly one binary" when they agree (the test's PASS_REGULAR_EXPRESSION), and every case in none or in two otherwise.
cmake_minimum_required(VERSION 3.24)

foreach (_input SOURCE BINARIES LOGGING)
    if (NOT DEFINED ${_input})
        message(FATAL_ERROR "http2-client-parts: -D${_input}=... is required")
    endif ()
endforeach ()

# The source's cases, in order, each with whether a `#ifdef QB_WITH_LOGGING` encloses it.
file(STRINGS "${SOURCE}" _lines REGEX "^(#[ \t]*(if|ifdef|ifndef|elif|else|endif)|TEST(_F)?\\()")
set(_expected "")
set(_stack "")
foreach (_line IN LISTS _lines)
    if (_line MATCHES "^#[ \t]*ifdef[ \t]+QB_WITH_LOGGING")
        list(APPEND _stack L)
    elseif (_line MATCHES "^#[ \t]*(if|ifdef|ifndef)")
        list(APPEND _stack O)
    elseif (_line MATCHES "^#[ \t]*(else|elif)")
        list(LENGTH _stack _depth)
        if (_depth GREATER 0)
            list(GET _stack -1 _top)
            if (_top STREQUAL "L") # the other branch of `#ifdef QB_WITH_LOGGING`: a build with no logger
                list(POP_BACK _stack)
                list(APPEND _stack E)
            endif ()
        endif ()
    elseif (_line MATCHES "^#[ \t]*endif")
        list(LENGTH _stack _depth)
        if (_depth EQUAL 0)
            message(FATAL_ERROR "http2-client-parts: an #endif with no #if in ${SOURCE}")
        endif ()
        list(POP_BACK _stack)
    elseif (_line MATCHES "^TEST(_F)?\\(([A-Za-z0-9_]+),[ \t]*([A-Za-z0-9_]+)\\)")
        set(_case "${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
        if (("L" IN_LIST _stack AND NOT LOGGING) OR ("E" IN_LIST _stack AND LOGGING))
            continue () # a case of a build with a logger, or of one without
        endif ()
        if (_case IN_LIST _expected)
            message(FATAL_ERROR "http2-client-parts: ${_case} is defined twice in ${SOURCE}")
        endif ()
        list(APPEND _expected "${_case}")
    endif ()
endforeach ()
list(LENGTH _expected _expected_count)
if (_expected_count EQUAL 0)
    message(FATAL_ERROR "http2-client-parts: no TEST / TEST_F case read in ${SOURCE}")
endif ()

# What each binary registers.
string(REPLACE "|" ";" _binaries "${BINARIES}")
list(LENGTH _binaries _binary_count)
if (NOT _binary_count EQUAL 4)
    message(FATAL_ERROR "http2-client-parts: four binaries expected, ${_binary_count} given (${BINARIES})")
endif ()
set(_listed "") # every case listed, once per binary that lists it
set(_counts "")
foreach (_binary IN LISTS _binaries)
    execute_process(COMMAND "${_binary}" --gtest_list_tests RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err)
    if (NOT _rc EQUAL 0)
        message(FATAL_ERROR "http2-client-parts: ${_binary} --gtest_list_tests exited ${_rc}: ${_err}")
    endif ()
    string(REPLACE ";" "," _out "${_out}")
    string(REPLACE "\r" "" _out "${_out}")
    string(REPLACE "\n" ";" _out "${_out}")
    set(_suite "")
    set(_mine 0)
    foreach (_entry IN LISTS _out)
        if (_entry MATCHES "^([A-Za-z0-9_]+)\\.")
            set(_suite "${CMAKE_MATCH_1}")
        elseif (_entry MATCHES "^  ([A-Za-z0-9_]+)" AND NOT _suite STREQUAL "")
            list(APPEND _listed "${_suite}.${CMAKE_MATCH_1}")
            math(EXPR _mine "${_mine} + 1")
        endif ()
    endforeach ()
    if (_mine EQUAL 0)
        message(FATAL_ERROR "http2-client-parts: ${_binary} registers no case")
    endif ()
    list(APPEND _counts "${_mine}")
endforeach ()

set(_problems "")
foreach (_case IN LISTS _expected)
    set(_n 0)
    foreach (_one IN LISTS _listed)
        if (_one STREQUAL _case)
            math(EXPR _n "${_n} + 1")
        endif ()
    endforeach ()
    if (NOT _n EQUAL 1)
        list(APPEND _problems "${_case} is registered by ${_n} binaries")
    endif ()
endforeach ()
foreach (_one IN LISTS _listed)
    if (NOT _one IN_LIST _expected)
        list(APPEND _problems "${_one} is registered but is no case of ${SOURCE}")
    endif ()
endforeach ()
list(REMOVE_DUPLICATES _problems)
if (_problems)
    list(JOIN _problems "\n  " _text)
    message(FATAL_ERROR "http2-client-parts: the binaries do not partition the cases:\n  ${_text}")
endif ()
list(JOIN _counts " + " _sum)
message(STATUS "http2-client-parts: ${_expected_count} cases, each registered by exactly one binary (${_sum})")
