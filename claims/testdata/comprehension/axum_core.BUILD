# SPDX-License-Identifier: MIT

load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")

DEPS = [
    "@rattle//library/std",
    "@rattle_framework_base//:base",
    "@rattle_framework_http//:http",
    "@rattle_framework_json//:json",
]

rattle_library(
    name = "axum_core",
    const_eval = True,
    # A test that fails has to panic. The library itself may not.
    unproved_tests = [
        "form-tests",
        "origin-tests",
        "path-tests",
        "query-tests",
        "request_id-tests",
    ],
    deps = DEPS,
)

rattle_test(
    name = "axum_core_test",
    size = "small",
    const_eval = True,
    crate = ":axum_core",
    # Only the test modules above go unproved. `:axum_core` is proved in full.
    proved = False,
)
