# `.github/ci/` — how qbm-http tests itself

This directory exists because of one fact that is easy to rediscover the hard way:

> **qbm-http cannot be configured on its own.**

```console
$ cmake -S . -B build
CMake Error at CMakeLists.txt:40 (message):
  [qbm-http] this module cannot be configured on its own.
```

That `FATAL_ERROR` is deliberate — it fires before CMake reaches the first `qb_*` call, so the
symptom names the cause instead of reading like a missing `include()`.

## Why an installed qb does not fix it

The build calls `qb_status_message()` from `qb/cmake/qbConfig.cmake` and
`qb_register_module()` and `qb_register_module_test()` from `qb/cmake/qbFunctions.cmake`.
The installed package supplies targets for consumers and omits these build helpers.
This standalone invocation therefore fails.

```console
$ cmake -S . -B build -DCMAKE_PREFIX_PATH=/opt/qb   # does NOT help
```

is the mistake the guard is there to name. There is no combination of `find_package(qb)` arguments
that makes a standalone configure work, and there is not meant to be — `find_package(qb)` is for
*consuming* qb, not for building a module's test tree.

## What does work

A minimal root that `add_subdirectory()`s a qb **source** tree first and this module second — which
is exactly what the (private) `qb-dev` superproject root does. That root is committed here:

    .github/ci/superbuild/CMakeLists.txt

It takes the two trees as cache variables instead of assuming a layout, and it is **byte-identical**
in `qbm-http`, `qbm-pgsql` and `qbm-redis` (nothing in it names a module). `qb-dev`'s
`dev/agent/verify.sh` asserts the three copies have not drifted.

### Reproduce the CI lane locally

```sh
git clone --depth 1 -b main https://github.com/isndev/qb ../qb

cmake -S .github/ci/superbuild -B ../build-qbm-http -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DQBM_CI_QB_DIR="$PWD/../qb" \
      -DQBM_CI_MODULE_DIR="$PWD"

# List the module tests. Some share a binary or check the build itself.
ctest --test-dir ../build-qbm-http -N -L module:qbm-http

cmake --build ../build-qbm-http --parallel
ctest --test-dir ../build-qbm-http -L module:qbm-http
```

`main` is the last release, in qb as here. To build a tag, use qb's tag of the same name; for
a branch, replace `main` with the name of the branch under test. For a change targeting
`develop`, use qb's `develop` branch as well. The two branches can differ between releases.
`.github/workflows/tests.yml` checks that the requested ref exists before checkout,
and uses the development branch for its scheduled runs.

CI builds only targets that actually exist. The calls in `tests/CMakeLists.txt` register
`http1-serialize-limits-huge-body` and `http2-client-parts` to rerun existing binaries.
The `llhttp-symbols` check inspects the archive. Passing the full list of test names as
build targets fails on these entries.

### Reproduce the HTTP/3 row

The third row of the workflow builds with g++ 14 and with HTTP/3. The image's OpenSSL has no QUIC, so the row takes
OpenSSL, ngtcp2 and nghttp3 from vcpkg, as static archives: `.github/ci/http3/vcpkg.json` names them, at the baseline
qb's own `quic-static-vcpkg.yml` uses. With a vcpkg checkout at that baseline, add to the configure above:

```sh
      -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
      -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake \
      -DVCPKG_MANIFEST_DIR="$PWD/.github/ci/http3" -DVCPKG_TARGET_TRIPLET=x64-linux \
      -DQB_WITH_SSL=ON -DQB_WITH_QUIC=ON -DQB_REQUIRE_FEATURES=ON
```

### Daemons

qbm-http needs none. Its `REQUIRES live` tests bind a **loopback port they open themselves** — no
PostgreSQL, no Redis, no network egress. (`REQUIRES live` on a qbm module means "this test needs a
real socket", and for pgsql/redis it additionally means a reachable server.)

## One trap before you make this a required check

`tests.yml` carries `paths:` filters — the same shape `doc-lint.yml` here already uses — so a
pull request that touches only Markdown does not run it. That is deliberate: a docs-only PR cannot
break a test, and the lane costs a full build of qbm-http's binaries.

It has a consequence, and it is the classic one. If `tests` is ever added to this branch's
protection rules as a **required** status check, a docs-only PR will sit forever on
*"Expected — Waiting for status to be reported"*, because a filtered-out workflow reports nothing
at all rather than reporting success. GitHub's answer is a companion job with the same check name
that always runs and passes when the real one is filtered out; this repository does not have one
yet. Decide that before turning the check on, not after.

## What this lane covers, and what it does not

It builds and runs the suite three times: with clang 22, with clang 22 and no logger, and with g++ 14 and HTTP/3. On
each, a warning is an error in qb, in the module and in the tests.

It answers **"does qbm-http still work with qb?"**. It does not answer *"do all three modules still
work together?"* — a qb-side change lands with no push here, so nothing in this repository fires for
it. The superproject's `qbm-tests.yml` remains the only lane that sees qb and all three modules at
once, and the only one that runs them against a live PostgreSQL **and** Redis in the same job.

A `100% tests passed` summary can include skipped tests. The workflow therefore checks
a registration floor before the build
(with the `http3` tests tied all-or-none to the capability the configure step reported, since
`ubuntu-24.04` has no ngtcp2 OpenSSL crypto helper, and required on the row that takes one from vcpkg), a non-zero
translation-unit count, an executable on disk for every registered test, an **executed** floor, and
`skipped == 0`. One entry is held by its name instead, where HTTP/3 is built: `http3-interop` talks to other HTTP/3
programs, this lane has none, and it has to skip. A case skipped inside a program that passes is held against the
row's list, in `.github/ci/gtest-skips/`. A floor may only ever go **up**.
