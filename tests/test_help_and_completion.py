import dataclasses
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

from netwatch.commands import ifconfig as net_info
from netwatch.shell import NetwatchShell
from netwatch.tools import TOOLS


class ShellHelpTests(unittest.TestCase):
    def setUp(self):
        self.shell = NetwatchShell()

    def test_bare_dash_h_translates_to_help(self):
        self.assertEqual(self.shell.precmd("-h"), "help")
        self.assertEqual(self.shell.precmd("--help"), "help")
        self.assertEqual(self.shell.precmd("  -h  "), "help")

    def test_other_lines_pass_through_unchanged(self):
        self.assertEqual(self.shell.precmd("ifconfig lo"), "ifconfig lo")

    def test_help_with_no_context_lists_only_global_commands(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_help("")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("Global Commands", printed)
        for name in ("ifconfig", "ls", "pwd", "clear", "exit", "use", "help"):
            self.assertIn(name, printed)
        self.assertNotIn("Module Commands", printed)

    def test_help_inside_a_category_lists_tools_to_load(self):
        self.shell._enter("scanner")
        with patch("builtins.print") as mock_print:
            self.shell.do_help("")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("Module Commands", printed)
        self.assertIn("back", printed)
        self.assertIn("show", printed)
        self.assertIn("hostscan", printed)
        self.assertIn("portscan", printed)
        self.assertNotIn("set", printed)  # no tool loaded yet, just browsing the category

    def test_help_inside_a_loaded_tool_offers_set_unset_run(self):
        self.shell._enter("network/ping")
        with patch("builtins.print") as mock_print:
            self.shell.do_help("")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("set", printed)
        self.assertIn("unset", printed)
        self.assertIn("run", printed)

    def test_help_for_full_tool_path_shows_description_and_options(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_help("scanner/hostscan")
        printed = buffer.getvalue()
        self.assertIn("tools/scanner/hostscan", printed)
        self.assertIn("RHOSTS", printed)
        self.assertIn("IFACE", printed)

    def test_help_for_bare_tool_name_resolves_via_current_context(self):
        self.shell._enter("scanner")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_help("hostscan")
        self.assertIn("RHOSTS", buffer.getvalue())

    def test_help_for_global_command(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_help("exit")
        self.assertIn("usage: exit", buffer.getvalue())

    def test_help_for_unknown_name(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_help("nope")
        self.assertIn("No help for", mock_print.call_args[0][0])


class UseAndNavigationTests(unittest.TestCase):
    def setUp(self):
        self.shell = NetwatchShell()

    def test_use_category_sets_context_and_short_prompt(self):
        with patch("builtins.print"):
            self.shell.onecmd("use scanner")
        self.assertEqual(self.shell.context, "scanner")
        self.assertEqual(self.shell.prompt, "netwatch (scanner) > ")

    def test_use_leaf_tool_prompt_shows_bare_name_not_full_path(self):
        with patch("builtins.print"):
            self.shell.onecmd("use network/ping")
        self.assertEqual(self.shell.context, "network/ping")
        self.assertEqual(self.shell.prompt, "netwatch (ping) > ")

    def test_use_accepts_tools_prefix(self):
        with patch("builtins.print"):
            self.shell.onecmd("use tools/network/ping")
        self.assertEqual(self.shell.context, "network/ping")

    def test_use_unknown_path_leaves_context_unchanged(self):
        with patch("builtins.print") as mock_print:
            self.shell.onecmd("use nope/nope")
        self.assertIsNone(self.shell.context)
        self.assertIn("No such tool or category", mock_print.call_args_list[0].args[0])

    def test_bare_tool_name_inside_category_loads_it(self):
        self.shell._enter("scanner")
        self.shell.default("portscan")
        self.assertEqual(self.shell.context, "scanner/portscan")
        self.assertEqual(self.shell.prompt, "netwatch (portscan) > ")

    def test_back_from_leaf_returns_to_its_category(self):
        self.shell._enter("scanner/portscan")
        self.shell.do_back("")
        self.assertEqual(self.shell.context, "scanner")
        self.assertEqual(self.shell.prompt, "netwatch (scanner) > ")

    def test_back_from_category_returns_to_top(self):
        self.shell._enter("scanner")
        self.shell.do_back("")
        self.assertIsNone(self.shell.context)
        self.assertEqual(self.shell.prompt, "netwatch> ")

    def test_back_at_top_level_is_a_no_op(self):
        self.shell.do_back("")
        self.assertIsNone(self.shell.context)
        self.assertEqual(self.shell.prompt, "netwatch> ")

    def test_unknown_bare_command_outside_any_context_is_reported(self):
        with patch("builtins.print") as mock_print:
            self.shell.default("portscan")
        self.assertIn("Unknown command", mock_print.call_args[0][0])


class SetUnsetRunTests(unittest.TestCase):
    def setUp(self):
        self.shell = NetwatchShell()
        self.shell._enter("network/ping")

    def test_set_stores_a_value_and_echoes_it(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_set("RHOSTS 127.0.0.1")
        self.assertEqual(self.shell._datastore["network/ping"]["RHOSTS"], "127.0.0.1")
        self.assertEqual(mock_print.call_args[0][0], "RHOSTS => 127.0.0.1")

    def test_set_is_case_insensitive_on_option_name(self):
        self.shell.do_set("rhosts 10.0.0.1")
        self.assertEqual(self.shell._datastore["network/ping"]["RHOSTS"], "10.0.0.1")

    def test_set_unknown_option_is_rejected(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_set("NOPE value")
        self.assertIn("Unknown option", mock_print.call_args[0][0])

    def test_set_requires_both_name_and_value(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_set("RHOSTS")
        self.assertIn("Usage: set", mock_print.call_args[0][0])

    def test_unset_reverts_to_default(self):
        self.shell.do_set("COUNT 10")
        self.shell.do_unset("COUNT")
        values = self.shell._resolve_values(TOOLS["network/ping"])
        self.assertEqual(values["COUNT"], "4")  # the tool's own default

    def test_run_without_required_option_reports_whats_missing(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_run("")
        self.assertIn("Missing required option(s): RHOSTS", mock_print.call_args[0][0])

    def test_run_with_required_option_set_invokes_the_tool(self):
        self.shell.do_set("RHOSTS 127.0.0.1")
        real_tool = TOOLS["network/ping"]
        run_mock = MagicMock()
        TOOLS["network/ping"] = dataclasses.replace(real_tool, run=run_mock)
        try:
            with patch("builtins.print"):
                self.shell.do_run("")
        finally:
            TOOLS["network/ping"] = real_tool
        values, shell_arg = run_mock.call_args.args
        self.assertEqual(values["RHOSTS"], "127.0.0.1")
        self.assertEqual(values["COUNT"], "4")  # default, since COUNT was never set
        self.assertIs(shell_arg, self.shell)

    def test_run_with_stray_inline_text_warns_but_still_runs(self):
        self.shell.do_set("RHOSTS 127.0.0.1")
        real_tool = TOOLS["network/ping"]
        run_mock = MagicMock()
        TOOLS["network/ping"] = dataclasses.replace(real_tool, run=run_mock)
        try:
            with patch("builtins.print") as mock_print:
                self.shell.do_run("extra stuff")
        finally:
            TOOLS["network/ping"] = real_tool
        run_mock.assert_called_once()
        self.assertIn("doesn't take arguments", mock_print.call_args_list[0].args[0])

    def test_datastore_persists_across_back_and_reuse(self):
        self.shell.do_set("RHOSTS 127.0.0.1")
        self.shell.do_back("")
        self.shell._enter("network/ping")
        values = self.shell._resolve_values(TOOLS["network/ping"])
        self.assertEqual(values["RHOSTS"], "127.0.0.1")

    def test_set_unset_run_unavailable_without_a_loaded_tool(self):
        self.shell.do_back("")  # back to top: nothing loaded
        with patch("builtins.print") as mock_print:
            self.shell.do_set("RHOSTS 1.2.3.4")
        self.assertIn("Nothing loaded", mock_print.call_args[0][0])


class ShowCommandTests(unittest.TestCase):
    def setUp(self):
        self.shell = NetwatchShell()

    def test_show_tools_with_no_context_lists_categories(self):
        with patch("builtins.print") as mock_print:
            self.shell.do_show("tools")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("scanner", printed)
        self.assertIn("network", printed)
        self.assertIn("monitor", printed)

    def test_show_tools_inside_category_lists_its_tools(self):
        self.shell._enter("scanner")
        with patch("builtins.print") as mock_print:
            self.shell.do_show("tools")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("hostscan", printed)
        self.assertIn("portscan", printed)

    def test_show_tools_works_from_inside_a_loaded_leaf_too(self):
        self.shell._enter("scanner/portscan")
        with patch("builtins.print") as mock_print:
            self.shell.do_show("tools")
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("hostscan", printed)  # sibling in the same category

    def test_show_info_for_a_loaded_leaf_tool(self):
        self.shell._enter("network/curl")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_show("info")
        printed = buffer.getvalue()
        self.assertIn("tools/network/curl", printed)
        self.assertIn("URL", printed)

    def test_show_info_reflects_a_value_that_was_set(self):
        self.shell._enter("network/curl")
        self.shell.do_set("URL http://example.com")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_show("info")
        self.assertIn("http://example.com", buffer.getvalue())

    def test_show_options_requires_a_loaded_tool(self):
        self.shell._enter("scanner")  # a category, not a specific tool
        with patch("builtins.print") as mock_print:
            self.shell.do_show("options")
        self.assertIn("Nothing loaded", mock_print.call_args[0][0])

    def test_show_info_with_explicit_path_argument(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.shell.do_show("info monitor/sniff")
        self.assertIn("tools/monitor/sniff", buffer.getvalue())


class CompletionTests(unittest.TestCase):
    def test_completenames_includes_tool_names_inside_a_category(self):
        shell = NetwatchShell()
        shell._enter("scanner")
        names = shell.completenames("p")
        self.assertIn("portscan", names)

    def test_completenames_outside_a_category_does_not_add_tool_names(self):
        shell = NetwatchShell()
        names = shell.completenames("portsc")
        self.assertNotIn("portscan", names)

    def test_use_completes_categories_and_tool_paths(self):
        shell = NetwatchShell()
        results = shell.complete_use("scanner", "use scanner", 4, 11)
        self.assertIn("scanner", results)
        self.assertIn("scanner/hostscan", results)
        self.assertIn("scanner/portscan", results)

    def test_set_completes_option_names_for_the_loaded_tool(self):
        shell = NetwatchShell()
        shell._enter("network/ping")
        results = shell.complete_set("P", "set P", 4, 5)
        self.assertIn("PROTO", results)

    def test_set_does_not_complete_a_second_word(self):
        shell = NetwatchShell()
        shell._enter("network/ping")
        self.assertEqual(shell.complete_set("ic", "set PROTO ic", 9, 11), [])

    def test_non_dash_text_falls_back_to_custom_completer(self):
        shell = NetwatchShell()
        with patch("psutil.net_if_addrs", return_value={"lo": None, "eth0": None}):
            results = shell.complete_ifconfig("e", "ifconfig e", 9, 10)
        self.assertEqual(results, ["eth0"])


class DetailedIfconfigTests(unittest.TestCase):
    def test_broadcast_is_derived_from_address_and_netmask(self):
        self.assertEqual(net_info._broadcast("192.168.1.10", "255.255.255.0"), "192.168.1.255")

    def test_invalid_netmask_does_not_crash(self):
        self.assertIsNone(net_info._broadcast("192.168.1.10", "not-a-mask"))

    def test_human_readable_sizes(self):
        self.assertEqual(net_info._human(512), "512.0B")
        self.assertEqual(net_info._human(2048), "2.0KB")


if __name__ == "__main__":
    unittest.main()
