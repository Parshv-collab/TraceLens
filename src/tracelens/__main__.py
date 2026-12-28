"""Module entry point for ``python -m tracelens`` and frozen sidecar binary."""

import runpy
import sys


def _entrypoint() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--internal-trace-child":
        from tracelens.runtime.tracer import _cli_trace_child_main

        return _cli_trace_child_main(sys.argv[2:])

    if len(sys.argv) >= 3 and sys.argv[1] == "--internal-eval-script":
        script = sys.argv[2]
        sys.argv = ["<internal>", *sys.argv[3:]]
        exec(compile(script, "<internal>", "exec"), {"__name__": "__main__"})
        return 0

    if len(sys.argv) >= 3 and sys.argv[1] == "--internal-module":
        mod = sys.argv[2]
        mod_args = sys.argv[3:]
        if mod == "pytest":
            import pytest

            return int(pytest.main(list(mod_args)))
        if mod == "unittest":
            import unittest

            sys.argv = ["unittest", *mod_args]
            unittest.main(module=None)
            return 0
        if mod == "tracelens.runtime.tracer":
            from tracelens.runtime.tracer import _cli_trace_child_main

            return _cli_trace_child_main(mod_args)
        sys.argv = [mod, *mod_args]
        runpy.run_module(mod, run_name="__main__")
        return 0

    from tracelens.cli import main

    return main()


if __name__ == "__main__":
    raise SystemExit(_entrypoint())
