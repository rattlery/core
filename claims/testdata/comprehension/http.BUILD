# SPDX-License-Identifier: MIT

load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")

DEPS = [
    "@rattle//library/std",
    "@rattle_framework_base//:base",
]

rattle_library(
    name = "http",
    # A test that fails has to panic. The library itself may not.
    unproved_tests = [
        "buffered-tests",
        "client-tests",
        "cookie-tests",
        "error-tests",
        "header-tests",
        "tests",
        "limits-tests",
        "method-tests",
        "parse-tests",
        "read-tests",
        "request-tests",
        "response-tests",
        "status-tests",
        "uri-tests",
        "url-tests",
        "write-tests",
    ],
    deps = DEPS,
)

rattle_test(
    name = "http_test",
    size = "small",
    crate = ":http",
    # Only the test modules above go unproved. `:http` is proved in full.
    proved = False,
)

rattle_library(
    name = "http_unproved",
    proved = False,
    deps = DEPS,
)

# The programs in README.md.
[
    rattle_binary(
        name = name,
        root = "examples/" + name + ".rt",
        srcs = ["examples/" + name + ".rt"],
        deps = [
            ":http",
            "@rattle//library/std",
        ],
    )
    for name in [
        "hello",
        "parts",
    ]
]
