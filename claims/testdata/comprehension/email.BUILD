# SPDX-License-Identifier: MIT

load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")

rattle_library(
    name = "email",
    const_eval = True,
    # A test that fails has to panic. The library itself may not.
    unproved_tests = [
        "address-tests",
        "date-tests",
        "mail-tests",
        "message-tests",
        "relay-tests",
    ],
    deps = [
        "@rattle//library/std",
        "@rattle_framework_base//:base",
        "@rattle_framework_html//:html",
    ],
)

rattle_test(
    name = "email_test",
    size = "small",
    const_eval = True,
    crate = ":email",
    # Only the test modules above go unproved. `:email` is proved in full.
    proved = False,
)

# The programs in README.md.
[
    rattle_binary(
        name = name,
        const_eval = True,
        root = "examples/" + name + ".rt",
        srcs = ["examples/" + name + ".rt"],
        deps = [
            ":email",
            "@rattle//library/std",
            "@rattle_framework_base//:base",
            "@rattle_framework_html//:html",
        ],
    )
    for name in [
        "receipt",
        "welcome",
    ]
]
