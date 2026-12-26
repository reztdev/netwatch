"""pwd: print the current working directory."""
import argparse
import os

from . import Command, register


def _parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(prog="pwd", description="Print the current working directory")


def _run(_args: argparse.Namespace, shell) -> None:
    print(os.getcwd())


register(Command("pwd", "Print the current working directory", _parser, _run))
