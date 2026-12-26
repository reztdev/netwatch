"""Global commands only: ifconfig, ls/dir, pwd, clear, exit/quit, use — always
available regardless of context. netwatch/shell.py wires each into do_<name>.
Tool-specific commands (the ones you reach via `use <category>/<tool>`) live
under netwatch/tools/ instead — see that package.
"""
from dataclasses import dataclass
from typing import Any, Callable

import argparse


@dataclass(frozen=True)
class Command:
    name: str
    help: str
    build_parser: Callable[[], argparse.ArgumentParser]
    run: Callable[[argparse.Namespace, Any], Any]  # (args, shell) -> None, or True to exit
    complete: Callable[[str, str, int, int], list[str]] | None = None


REGISTRY: dict[str, Command] = {}


def register(command: Command) -> None:
    if command.name in REGISTRY:
        raise ValueError(f"Command already registered: {command.name}")
    REGISTRY[command.name] = command


def _discover() -> None:
    """Import every sibling module so its register() call runs. Add a file here
    and it shows up with no other wiring, the same pattern as netwatch/shell.py expects."""
    import importlib
    import pkgutil

    import netwatch.commands as _pkg
    for info in pkgutil.iter_modules(_pkg.__path__):
        if info.name != "__init__":
            importlib.import_module(f"{_pkg.__name__}.{info.name}")


_discover()
