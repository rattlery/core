# SPDX-License-Identifier: MIT

load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")

rattle_library(
    name = "axum",
    # `routes!` checks its table in the compiler.
    const_eval = True,
    # A test that fails has to panic. The library itself may not.
    unproved_tests = ["tests"],
    deps = [
        "//core:axum_core",
        "@rattle//library/std",
        "@rattle_framework_base//:base",
        "@rattle_framework_http//:http",
        "@rattle_framework_json//:json",
    ],
)

rattle_test(
    name = "axum_test",
    const_eval = True,
    size = "small",
    crate = ":axum",
    # Only the test modules above go unproved. `:axum` is proved in full.
    proved = False,
)

# Apart from the other tests, because it takes every file that a process may open.
rattle_library(
    name = "out_of_files",
    const_eval = True,
    root = "tests/out_of_files.rt",
    srcs = ["tests/out_of_files.rt"],
    proved = False,
    deps = [
        ":axum",
        "@rattle//library/std",
    ],
)

rattle_test(
    name = "out_of_files_test",
    const_eval = True,
    size = "small",
    crate = ":out_of_files",
    proved = False,
)

rattle_library(
    name = "axum_unproved",
    const_eval = True,
    proved = False,
    deps = [
        "//core:axum_core",
        "@rattle//library/std",
        "@rattle_framework_base//:base",
        "@rattle_framework_http//:http",
        "@rattle_framework_json//:json",
    ],
)

# The samples in README.md. `scripts/check_stop.py` runs both.
[
    rattle_binary(
        name = app,
        const_eval = True,
        root = "examples/" + app + ".rt",
        srcs = ["examples/" + app + ".rt"],
        deps = [
            ":axum",
            "@rattle//library/std",
            "@rattle_framework_base//:base",
            "@rattle_framework_json//:json",
        ],
    )
    for app in [
        "tasks",
        "more",
    ]
]
