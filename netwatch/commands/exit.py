"""exit / quit: leave the shell. Returning True here is what stops cmd.Cmd's loop
(shell.py's _make_do passes a command's return value straight through to cmdloop)."""
import argparse

from . import Command, register


def _parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(prog="exit", description="Leave the shell")


def _run(_args: argparse.Namespace, shell) -> bool:
    print("Bye.")
    return True


register(Command("exit", "Leave the shell (alias: quit)", _parser, _run))
