"""clear: clear the terminal screen."""
import argparse

from . import Command, register


def _parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(prog="clear", description="Clear the screen")


def _run(_args: argparse.Namespace, shell) -> None:
    print("\033[2J\033[H", end="")


register(Command("clear", "Clear the screen", _parser, _run))
