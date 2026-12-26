"""Interactive shell, Metasploit-style.

Two kinds of command:
  - Global commands (netwatch/commands/): ifconfig, ls/dir, pwd, clear, exit/quit,
    use, help — always available, regardless of context.
  - Module commands (built in below): back, show, and — only once a specific
    tool is loaded (not just a category) — set, unset, run. A loaded category
    makes its tools enterable by bare name (typing the name is like `use
    <category>/<name>`); a loaded tool is configured with `set OPTION value`
    and executed with a bare `run` (no inline arguments, like msf).

`help` lists both groups separately; `-h`/`--help` at the bare prompt or after
any global command shows the same info (handled via argparse's own -h).
"""
import cmd
import shlex
from pathlib import Path

from .commands import REGISTRY  # importing this runs commands/_discover(), which
                                 # also pulls in netwatch.tools via commands/use.py
from .tools import CATEGORIES, TOOLS

HISTORY_FILE = Path.home() / ".netwatch_history"

BUILTIN_HELP = {"help": "List commands, or show full usage for one: help <command>"}
MODULE_HELP = {
    "back": "Return to the previous prompt",
    "show": "Show info, options, or sibling tools: show info | show options | show tools",
    "set": "Set an option: set <OPTION> <value>",
    "unset": "Clear an option, reverting to its default: unset <OPTION>",
    "run": "Run the loaded tool using its currently set options",
}


class NetwatchShell(cmd.Cmd):
    intro = (
        "netwatch — network diagnostics for your own network\n"
        "Type 'help' or '-h' for commands, Tab to complete, Ctrl+D/'exit' to quit.\n"
    )
    prompt = "netwatch> "

    def __init__(self) -> None:
        super().__init__()
        self.context: str | None = None  # "scanner" (category) or "network/ping" (loaded tool)
        self._datastore: dict[str, dict[str, str]] = {}  # tool.path -> {OPTION: value}

    # --- bookkeeping -----------------------------------------------------

    def preloop(self) -> None:
        try:
            import readline
            if HISTORY_FILE.exists():
                readline.read_history_file(HISTORY_FILE)
        except (ImportError, OSError):
            pass  # no readline/pyreadline3 available, or no history yet

    def postloop(self) -> None:
        try:
            import readline
            readline.set_history_length(1000)
            readline.write_history_file(HISTORY_FILE)
        except (ImportError, OSError):
            pass

    def emptyline(self) -> bool:
        return False  # don't repeat the last command on blank Enter

    def precmd(self, line: str) -> str:
        # '-h'/'--help' typed alone isn't a valid token for cmd.Cmd's own parser
        # (it doesn't start with an identifier character), so translate it here
        # rather than special-casing it in default().
        return "help" if line.strip() in ("-h", "--help") else line

    # --- navigation: use / back / entering a tool by bare name -------------

    def _enter(self, path: str) -> None:
        self.context = path
        label = TOOLS[path].name if path in TOOLS else path
        self.prompt = f"netwatch ({label}) > "

    def _category_scope(self) -> str | None:
        """The category in view right now, whether context is that category
        itself or a specific tool loaded from inside it."""
        if self.context is None:
            return None
        return TOOLS[self.context].category if self.context in TOOLS else self.context

    def completenames(self, text, *ignored):
        names = super().completenames(text, *ignored)
        if self.context is not None and self.context not in TOOLS:
            names += [t.name for t in TOOLS.values()
                      if t.category == self.context and t.name.startswith(text)]
        return names

    def default(self, line: str) -> None:
        tokens = line.strip().split(None, 1)
        name = tokens[0] if tokens else ""
        if self.context is not None and self.context not in TOOLS:
            candidate = f"{self.context}/{name}"
            if candidate in TOOLS:
                self._enter(candidate)  # bare tool name inside a category = "use" it
                return
        print(f"Unknown command: {name!r}. Type 'help' or '-h' for the list.")

    def do_back(self, _arg: str) -> None:
        """Return to the previous prompt (out of a tool to its category, or to the top)."""
        if self.context is None:
            return
        parent = TOOLS[self.context].category if self.context in TOOLS else None
        if parent is None:
            self.context = None
            self.prompt = "netwatch> "
        else:
            self._enter(parent)

    # --- the currently loaded tool's datastore ------------------------------

    def _loaded_tool(self, quiet: bool = False):
        if self.context is None or self.context not in TOOLS:
            if not quiet:
                print("Nothing loaded. Use 'use <category>/<tool>' first, e.g. use network/ping.")
            return None
        return TOOLS[self.context]

    def _resolve_values(self, tool) -> dict[str, str]:
        stored = self._datastore.get(tool.path, {})
        return {option.name: stored.get(option.name, option.default) for option in tool.options}

    def do_set(self, arg: str) -> None:
        """Set an option on the loaded tool: set <OPTION> <value>"""
        tool = self._loaded_tool()
        if tool is None:
            return
        parts = arg.split(None, 1)
        if len(parts) < 2:
            print("Usage: set <OPTION> <value>")
            return
        name, value = parts[0].upper(), parts[1]
        if tool.option(name) is None:
            print(f"Unknown option for {tool.name}: {name}. See 'show options'.")
            return
        self._datastore.setdefault(tool.path, {})[name] = value
        print(f"{name} => {value}")

    def complete_set(self, text, line, begidx, endidx) -> list[str]:
        tool = self._loaded_tool(quiet=True)
        if tool is None or len(line[:begidx].split()) > 1:
            return []  # only complete the OPTION name, not its value
        return [o.name for o in tool.options if o.name.startswith(text.upper())]

    def do_unset(self, arg: str) -> None:
        """Clear an option, reverting to its default: unset <OPTION>"""
        tool = self._loaded_tool()
        if tool is None:
            return
        name = arg.strip().upper()
        if not name:
            print("Usage: unset <OPTION>")
            return
        self._datastore.get(tool.path, {}).pop(name, None)
        print(f"Unset {name}")

    def complete_unset(self, text, line, begidx, endidx) -> list[str]:
        tool = self._loaded_tool(quiet=True)
        if tool is None:
            return []
        return [o.name for o in tool.options if o.name.startswith(text.upper())]

    def do_run(self, arg: str) -> None:
        """Run the loaded tool using its currently set options (no inline arguments)."""
        tool = self._loaded_tool()
        if tool is None:
            return
        if arg.strip():
            print("Note: 'run' doesn't take arguments — use 'set <OPTION> <value>', then bare 'run'.")
        values = self._resolve_values(tool)
        missing = [o.name for o in tool.options if o.required and not values[o.name]]
        if missing:
            print(f"Missing required option(s): {', '.join(missing)}. Use 'set <OPTION> <value>'.")
            return
        tool.run(values, self)

    # --- show tools / show info / show options ------------------------------

    def do_show(self, arg: str) -> None:
        """Show info, options, or sibling tools: show info | show options | show tools"""
        parts = arg.split(None, 1)
        sub = parts[0] if parts else ""
        rest = parts[1].strip() if len(parts) > 1 else ""
        if sub == "tools":
            self._show_tools(rest or self._category_scope())
        elif sub == "info":
            self._show_info(rest or self.context)
        elif sub == "options":
            self._show_options()
        else:
            print("Usage: show tools | show info [category/tool] | show options")

    def complete_show(self, text, line, begidx, endidx) -> list[str]:
        subs = ["tools", "info"]
        if self._loaded_tool(quiet=True) is not None:
            subs.append("options")
        return [s for s in subs if s.startswith(text)]

    def _show_tools(self, scope: str | None) -> None:
        if scope in TOOLS:
            scope = TOOLS[scope].category
        if scope is None:
            print("Categories:")
            for category in sorted(CATEGORIES):
                count = sum(1 for t in TOOLS.values() if t.category == category)
                plural = "" if count == 1 else "s"
                print(f"  {category:<12} ({count} tool{plural}) — {CATEGORIES[category]}")
            print("\nUse 'use <category>' to enter one, or 'show tools <category>' to list its tools.")
            return
        if scope in CATEGORIES:
            print(f"Tools in {scope}/:")
            for tool in sorted((t for t in TOOLS.values() if t.category == scope), key=lambda t: t.name):
                print(f"  {tool.name:<12} {tool.help}")
            return
        print(f"No such category or tool: {scope!r}")

    def _print_options_table(self, tool, values: dict[str, str]) -> None:
        name_w = max([len(o.name) for o in tool.options] + [len("Name")])
        val_w = max([len(values[o.name]) for o in tool.options] + [len("Current Setting")])
        print(f"   {'Name':<{name_w}}  {'Current Setting':<{val_w}}  Required  Description")
        print(f"   {'-' * name_w}  {'-' * val_w}  --------  -----------")
        for option in tool.options:
            required = "yes" if option.required else "no"
            print(f"   {option.name:<{name_w}}  {values[option.name]:<{val_w}}  {required:<8}  {option.description}")

    def _show_options(self) -> None:
        tool = self._loaded_tool()
        if tool is None:
            return
        print(f"\nModule options ({tool.path}):\n")
        self._print_options_table(tool, self._resolve_values(tool))
        print()

    def _show_info(self, scope: str | None) -> None:
        if scope in TOOLS:
            tool = TOOLS[scope]
            values = self._resolve_values(tool) if self.context == scope \
                else {o.name: o.default for o in tool.options}
            print(f"\n       Name: {tool.name}")
            print(f"     Module: tools/{tool.path}")
            print(f"\nDescription:\n  {tool.description}\n")
            print("Options:\n")
            self._print_options_table(tool, values)
            print()
            return
        if scope in CATEGORIES:
            print(f"Category: {scope}")
            print(CATEGORIES[scope] or "(no description)")
            print()
            self._show_tools(scope)
            return
        if scope is None:
            print("Nothing loaded. Try 'show info <category/tool>', or 'use' one first.")
            return
        print(f"No such category or tool: {scope!r}")

    # --- help, grouped into Global vs Module commands ----------------------

    def do_help(self, arg: str) -> None:
        """List commands, or show full usage for one: help <command>"""
        name = arg.strip()
        if not name:
            self._print_help_tables()
            return
        if name == "help":
            print(f"help — {BUILTIN_HELP['help']}")
            return
        command = REGISTRY.get(name)
        if command is not None:
            command.build_parser().print_help()
            return
        if name in MODULE_HELP:
            print(f"{name} — {MODULE_HELP[name]}")
            return
        path = name if name in TOOLS else self._path_in_context(name)
        if path is not None:
            self._show_info(path)
            return
        print(f"No help for {name!r}. Type 'help' for the list.")

    def _path_in_context(self, name: str) -> str | None:
        if self.context is None:
            return None
        if self.context in TOOLS:
            return self.context if name == TOOLS[self.context].name else None
        candidate = f"{self.context}/{name}"
        return candidate if candidate in TOOLS else None

    def _print_help_tables(self) -> None:
        self._print_table("Global Commands",
                           {**BUILTIN_HELP, **{n: c.help for n, c in REGISTRY.items()}})
        if self.context is None:
            return
        if self.context in TOOLS:
            rows = {name: MODULE_HELP[name] for name in ("back", "show", "set", "unset")}
            rows["run"] = f"Run the loaded tool with its current options  (loaded: {self.context})"
        else:
            rows = {name: MODULE_HELP[name] for name in ("back", "show")}
            for tool in sorted((t for t in TOOLS.values() if t.category == self.context),
                                key=lambda t: t.name):
                rows[tool.name] = f"{tool.help}  (type '{tool.name}' to load it)"
        self._print_table("Module Commands", rows)

    @staticmethod
    def _print_table(title: str, rows: dict) -> None:
        rows = dict(sorted(rows.items()))
        width = max(len(name) for name in (*rows, "Command"))
        print(f"\n{title}")
        print("=" * len(title) + "\n")
        print(f"    {'Command':<{width}}    Description")
        print(f"    {'-' * width}    -----------")
        for name, desc in rows.items():
            print(f"    {name:<{width}}    {desc}")
        print()

    # --- exit plumbing -----------------------------------------------------

    def do_EOF(self, _arg: str) -> bool:
        print()
        return bool(self.onecmd("exit"))


def _make_do(command):
    def handler(self, arg: str):
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            print(f"Could not parse arguments: {exc}")
            return
        parser = command.build_parser()
        try:
            ns = parser.parse_args(tokens)
        except SystemExit:
            return  # argparse already printed usage/help/error (-h included)
        return command.run(ns, self)
    handler.__doc__ = command.help
    return handler


def _make_complete(command):
    def handler(self, text, line, begidx, endidx):
        if text.startswith("-"):
            flags = {opt for action in command.build_parser()._actions
                      for opt in action.option_strings if opt.startswith(text)}
            return sorted(flags)
        return command.complete(text, line, begidx, endidx) if command.complete else []
    return handler


for _command in REGISTRY.values():
    setattr(NetwatchShell, f"do_{_command.name}", _make_do(_command))
    setattr(NetwatchShell, f"complete_{_command.name}", _make_complete(_command))
NetwatchShell.do_quit = NetwatchShell.do_exit
NetwatchShell.do_dir = NetwatchShell.do_ls  # ls/dir stay a pair, unlike ifconfig/ipconfig


def run_shell() -> None:
    NetwatchShell().cmdloop()
