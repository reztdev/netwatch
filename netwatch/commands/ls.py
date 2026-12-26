"""ls / dir: list the current working directory. Kept separate from the
network tools — this is a plain local-filesystem convenience, not a tool."""
import argparse
import os

from . import Command, register


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ls", description="List the current directory")
    parser.add_argument("path", nargs="?", default=".", help="Directory to list (default: here)")
    return parser


def _run(args: argparse.Namespace, shell) -> None:
    try:
        entries = sorted(os.scandir(args.path), key=lambda e: e.name.lower())
    except OSError as exc:
        print(f"Could not list {args.path!r}: {exc}")
        return
    if not entries:
        print("(empty)")
        return
    for entry in entries:
        print(f"{entry.name}/" if entry.is_dir() else entry.name)


register(Command("ls", "List the current directory (alias: dir)", _parser, _run))
