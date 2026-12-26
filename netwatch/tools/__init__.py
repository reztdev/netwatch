"""Metasploit-style tool registry.

Each tool declares OPTIONS (like msf's datastore) instead of argparse flags.
The shell's `set`/`unset`/`show options`/`run` commands operate on those —
see shell.py. A tool lives at tools/<category>/<name>.py and is addressed as
"<category>/<name>" (optionally prefixed "tools/"). A category is just the
folder; its __init__.py may set DESCRIPTION for `show info`/`show tools`.
"""
import importlib
import pkgutil
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class Option:
    name: str                  # convention: UPPERCASE, e.g. "RHOSTS", like msf
    description: str
    required: bool = True
    default: str = ""          # datastore values are always strings, like msf


@dataclass(frozen=True)
class Tool:
    category: str
    name: str
    help: str                                        # one-line summary (listings)
    description: str                                  # longer text, for show info
    options: tuple[Option, ...]
    run: Callable[[dict[str, str], Any], None]        # (values, shell) -> None
    complete: Callable[[str, str, int, int], list[str]] | None = None

    @property
    def path(self) -> str:
        return f"{self.category}/{self.name}"

    def option(self, name: str) -> Option | None:
        name = name.upper()
        return next((o for o in self.options if o.name == name), None)


TOOLS: dict[str, Tool] = {}
CATEGORIES: dict[str, str] = {}


def register(category: str, name: str, help: str, description: str,
             options, run, complete=None) -> None:
    tool = Tool(category, name, help, description, tuple(options), run, complete)
    if tool.path in TOOLS:
        raise ValueError(f"Tool already registered: {tool.path}")
    TOOLS[tool.path] = tool


def _discover() -> None:
    import netwatch.tools as _pkg

    for cat_info in pkgutil.iter_modules(_pkg.__path__):
        if not cat_info.ispkg:
            continue  # only category folders are walked; stray .py files here are ignored
        category_module = importlib.import_module(f"{_pkg.__name__}.{cat_info.name}")
        CATEGORIES[cat_info.name] = getattr(category_module, "DESCRIPTION", "")
        for tool_info in pkgutil.iter_modules(category_module.__path__):
            importlib.import_module(f"{category_module.__name__}.{tool_info.name}")


_discover()
