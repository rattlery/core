# SPDX-License-Identifier: MIT

load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")

rattle_library(
    name = "json",
    # A test that fails has to panic. The library itself may not.
    unproved_tests = [
        "dict_tests",
        "error-tests",
        "parse-tests",
        "schema-tests",
        "tests",
        "typed-tests",
        "value-tests",
        "write-tests",
    ],
    deps = ["@rattle//library/std"],
)

rattle_test(
    name = "json_test",
    size = "small",
    crate = ":json",
    # Only the test modules above go unproved. `:json` is proved in full.
    proved = False,
)

rattle_library(
    name = "json_unproved",
    proved = False,
    deps = ["@rattle//library/std"],
)

# The programs in README.md.
[
    rattle_binary(
        name = name,
        root = "examples/" + name + ".rt",
        srcs = ["examples/" + name + ".rt"],
        deps = [
            ":json",
            "@rattle//library/std",
        ],
    )
    for name in [
        "task",
        "messages",
    ]
]
