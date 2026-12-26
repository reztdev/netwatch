"""Entry point: `netwatch` for the interactive shell.

Non-interactive (scripting):
  netwatch ifconfig lo                        -> a global command, as usual
  netwatch scanner/portscan RHOSTS=10.0.0.5   -> set options, then run a tool
                                                  (the "tools/" prefix is optional)
"""
import shlex
import sys

from .commands import REGISTRY
from .shell import NetwatchShell, run_shell
from .tools import TOOLS


def main() -> int:
    if len(sys.argv) <= 1:
        run_shell()
        return 0

    name, rest = sys.argv[1], sys.argv[2:]
    shell = NetwatchShell()

    command = REGISTRY.get(name)
    if command is not None:
        shell.onecmd(" ".join([name, *[shlex.quote(a) for a in rest]]))
        return 0

    path = name[len("tools/"):] if name.startswith("tools/") else name
    if path in TOOLS:
        shell.context = path
        for assignment in rest:
            if "=" not in assignment:
                print(f"Expected OPTION=value, got: {assignment}")
                return 1
            option_name, value = assignment.split("=", 1)
            shell.onecmd(f"set {option_name} {shlex.quote(value)}")
        shell.onecmd("run")
        return 0

    print(f"Unknown command or tool: {name}")
    print(f"Global commands: {', '.join(sorted(REGISTRY))}")
    print(f"Tools: {', '.join(sorted(TOOLS))}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
