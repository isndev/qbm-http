#!/usr/bin/env python3
"""Write the vendored llhttp from a release of nodejs/llhttp.

    python3 vendor.py <directory of the release> <version> <date> <commit>

The directory holds the release as upstream publishes it: the archive of the tag release/v<version>,
whose src/ and include/ are generated already. The script writes src/llhttp.c, src/api.c, src/http.c,
src/llhttp_sse42.c, src/llhttp_sse42_rename.h, src/link_names.h and LICENSE-MIT here, and the public
header src/qbm/http/vendor/llhttp.h. It makes every change this copy has against upstream, and
THIRD-PARTY-NOTICES says why each is made. Run on the release a copy came from, it writes the same bytes
again. Each edit must land exactly once: an upstream that moved under one stops the script.
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
HEADER = HERE.parent.parent / "src" / "qbm" / "http" / "vendor" / "llhttp.h"

NOTICE = """/*
 * llhttp — HTTP request/response parser.
 *
 * SPDX-License-Identifier: MIT
 * Copyright Fedor Indutny, 2018.
 *
 * Vendored from llhttp (https://github.com/nodejs/llhttp), release {version} ({date}, commit {commit}),
 * with the `http_` symbol prefix so it cannot collide with — or be substituted by — a system llhttp.
 * Written by not-qb/llhttp/vendor.py: change that script, not this file. qbm-http's THIRD-PARTY-NOTICES
 * (section 1) lists what differs from upstream.
 *
{licence} */

"""

LINK_NAMES_NOTE = """/*
 * Link names (qbm-http local change, Huly QB-1139, QB-1284).
 *
 * The `http_` prefix keeps this fork from colliding with a system llhttp, but it is the prefix of
 * Node's older http_parser too, and two names are shared outright: http_should_keep_alive and
 * http_errno_name, with other signatures. A program that linked qbm-http and anything carrying
 * http_parser held two definitions of each, and the link line chose between them. So every
 * function this fork defines links as `qb_` + its UPSTREAM name, and is declared here under that
 * name: qb_llhttp_execute. Its `http_` spelling, http_execute, stands at the end of this header as
 * an inline function that calls it.
 *
 * No macro does it here: this header reaches every program that includes qbm-http, and a macro
 * would rewrite the same word wherever that program writes it, a member of its own included. The
 * fork's own sources keep upstream's text; not-qb/llhttp/src/link_names.h, which is installed
 * nowhere, renames what they define. qbm-http-test-unit-llhttp-symbols reads the built archive and
 * fails on any exported http_* that list misses, qbm-http-test-unit-llhttp-identifiers holds the
 * program's side.
 */
"""

SPELLINGS_NOTE = """/*
 * The `http_` spelling of the functions above (qbm-http local change, Huly QB-1284): what a program writes, as it
 * did in 3.3.0. An inline C++ function has a mangled name and a C one here none, so neither meets the http_parser of
 * the same program. http_alloc and http_free are defined for WebAssembly alone, as upstream.
 */
#ifndef QB_LLHTTP_LINK_NAMES /* the fork's own sources define these names themselves */
#ifdef __cplusplus
#define QB_LLHTTP_SPELLING inline
#else
#define QB_LLHTTP_SPELLING static inline
#endif
"""

NAMES_NOTE = """#ifndef QB_LLHTTP_LINK_NAMES
#define QB_LLHTTP_LINK_NAMES

/*
 * The names this fork's functions link under (qbm-http, Huly QB-1139): each source of the fork reads this file before
 * anything else, so that upstream's text defines qb_llhttp_execute where it writes http_execute. Why they are renamed is
 * in the public header, src/qbm/http/vendor/llhttp.h, which declares them under these names. This file is the library's
 * own: it is installed nowhere, for a macro in a program's sight would rewrite the program's own words.
 *
 * The list is every function the fork defines, the two wasm-only allocators included; qbm-http-test-unit-llhttp-symbols
 * reads the built archive and fails on any exported http_* it misses.
 */
"""

SSE42_NOTE = """#ifndef QB_LLHTTP_SSE42_RENAME
#define QB_LLHTTP_SSE42_RENAME

/*
 * The functions of llhttp.c a second time, for llhttp_sse42.c: that unit compiles the same source with SSE4.2 on, so each
 * function it defines has a link name of its own beside the first one's (qbm-http, Huly QB-1463). Upstream's file of this
 * name renames for the same purpose; this one starts from link_names.h.
 */
#include "link_names.h"

"""

WASM_ONLY = ("http_alloc", "http_free")
DEFINITION = re.compile(r"^(?!static\b|typedef\b|return\b|else\b)[A-Za-z_][\w ]*[\w*][ *]+(http_\w+)\s*\([^;{]*\)\s*\{", re.M)
DECLARATION = re.compile(r"^((?:const )?\w+\*?) (http_\w+)\(([^;]*)\);", re.M)


def prefixed(text):
    """Upstream's text with the fork's prefix: llhttp_, llhttp__ and LLHTTP_ become http_, http__ and http_. Two file names
    keep theirs."""
    return re.sub(r"llhttp_(?!sse42(?:\.c|_rename\.h))|LLHTTP_", "http_", text)


def once(text, old, new):
    if text.count(old) != 1:
        sys.exit(f"vendor.py: {text.count(old)} places for an edit that has one: {old[:70]!r}")
    return text.replace(old, new)


def spelling(match):
    """The inline http_ function that calls a declared one."""
    returned, name, parameters = match.group(1), match.group(2), " ".join(match.group(3).split())
    arguments = ", ".join(re.search(r"(\w+)$", p).group(1) for p in parameters.split(","))
    call = f"qb_ll{name}({arguments});"
    return f"QB_LLHTTP_SPELLING {returned} {name}({parameters}) {{ {call if returned == 'void' else 'return ' + call} }}\n"


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    release, version, date, commit = pathlib.Path(sys.argv[1]), *sys.argv[2:]
    read = lambda path: (release / path).read_text(encoding="utf-8")
    write = lambda path, text: path.write_text(text, encoding="utf-8", newline="\n")

    licence_file = read("LICENSE-MIT")
    licence = licence_file[licence_file.index("Permission is hereby granted"):].strip()
    notice = NOTICE.format(version=version, date=date, commit=commit,
                           licence="".join(f" * {line}".rstrip() + "\n" for line in licence.splitlines()))

    sources = {name: prefixed(read(f"src/{name}")) for name in ("llhttp.c", "api.c", "http.c")}
    defined = {name: set(DEFINITION.findall(text)) for name, text in sources.items()}
    names = sorted(set().union(*defined.values()) | {"http__internal_execute_sse42"})
    for name in WASM_ONLY + ("http_execute", "http_should_keep_alive", "http__internal_execute", "http__on_body"):
        if name not in names:
            sys.exit(f"vendor.py: {name} was not read among the functions the release defines")

    for name, text in sources.items():
        write(HERE / "src" / name, notice + '#include "link_names.h"\n' + text)
    write(HERE / "src" / "link_names.h",
          notice + NAMES_NOTE + "".join(f"#define {n} qb_ll{n}\n" for n in names) + "\n#endif  /* QB_LLHTTP_LINK_NAMES */\n")
    write(HERE / "src" / "llhttp_sse42_rename.h",
          notice + SSE42_NOTE + "".join(f"#undef {n}\n#define {n} qb_ll{n}_sse42\n" for n in sorted(defined["llhttp.c"]))
          + "\n#endif  /* QB_LLHTTP_SSE42_RENAME */\n")
    write(HERE / "src" / "llhttp_sse42.c", notice + prefixed(read("src/llhttp_sse42.c")))
    write(HERE / "LICENSE-MIT", licence_file)

    header = prefixed(read("include/llhttp.h"))
    declared = [m for m in DECLARATION.finditer(re.sub(r"/\*.*?\*/", lambda c: re.sub(r"[^\n]", " ", c.group()), header, flags=re.S))]
    if {m.group(2) for m in declared} - set(names):
        sys.exit("vendor.py: the header declares a function the sources do not define")
    header = once(header, "#define http_VERSION_MAJOR", LINK_NAMES_NOTE + "#define http_VERSION_MAJOR")
    header = once(header, "enum http_method {\n", "enum http_method {\n  HTTP_UNINITIALIZED = -1,\n")
    for m in declared:
        old = f"{m.group(1)} {m.group(2)}({m.group(3)});"
        header = once(header, old, f"{m.group(1)} qb_ll{m.group(2)}({m.group(3)});".replace("\n", "\n   "))
    everywhere = "".join(spelling(m) for m in declared if m.group(2) not in WASM_ONLY)
    wasm = "".join(spelling(m) for m in declared if m.group(2) in WASM_ONLY)
    spellings = (SPELLINGS_NOTE + everywhere + "#if defined(__wasm__)\n" + wasm
                 + "#endif\n#undef QB_LLHTTP_SPELLING\n#endif  /* QB_LLHTTP_LINK_NAMES */\n\n")
    end = "#endif  /* INCLUDE_http_H_ */"
    write(HEADER, notice + once(header, end, spellings + end))
    print(f"llhttp {version}: {len(names)} link names, {len(declared)} functions declared")


if __name__ == "__main__":
    main()
