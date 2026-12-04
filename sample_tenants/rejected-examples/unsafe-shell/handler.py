"""Rejected example: the scan workflow must reject this bundle.

It runs a shell command built from request input (Bandit B605 and the
platform Semgrep rule ``no-subprocess-or-shell``) and evaluates input as code
(``no-dynamic-code-execution``).
"""

import os


def handle(event, context):
    os.system("echo " + str(event.get("name")))  # noqa: S605
    return eval(str(event.get("expr", "1+1")))  # noqa: S307
