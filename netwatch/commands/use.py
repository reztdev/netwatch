"""use: load a tool category or a specific tool, Metasploit-style.

  use scanner              -> enters the scanner category; its tools become
                              loadable by bare name (e.g. typing "portscan")
  use network/ping         -> loads that one tool directly; configure it
                              with "set OPTION value", then run it with "run"
  use tools/scanner        -> the "tools/" prefix is accepted and stripped

Changes the prompt to netwatch (<name>) >. 'back' steps back one level.
"""
import argparse

from ..tools import CATEGORIES, TOOLS
from . import Command, register


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="use", description="Load a tool category or a specific tool")
    parser.add_argument("path", help="e.g. scanner, network/ping, tools/scanner")
    return parser


def _run(args: argparse.Namespace, shell) -> None:
    path = args.path.strip("/")
    if path.startswith("tools/"):
        path = path[len("tools/"):]

    if path in TOOLS or path in CATEGORIES:
        shell._enter(path)
        return

    print(f"No such tool or category: {path!r}")
    print("Try 'show tools' to see what's available.")


def _complete(text, line, begidx, endidx) -> list[str]:
    candidates = list(CATEGORIES) + list(TOOLS)
    return sorted(c for c in candidates if c.startswith(text))


register(Command("use", "Load a tool or category: use <category|category/tool>", _parser, _run, _complete))
