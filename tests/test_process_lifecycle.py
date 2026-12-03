from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import socket
import unittest
from unittest import mock

import xl_stat_mitm as tool


class ProcessIdentityTest(unittest.TestCase):
    def test_windows_listener_lookup_filters_local_address_and_exact_port(self) -> None:
        output = (
            " TCP 127.0.0.1:8866 0.0.0.0:0 LISTENING 42\n"
            " TCP 127.0.0.2:8866 0.0.0.0:0 LISTENING 84\n"
            " TCP 127.0.0.1:18866 0.0.0.0:0 LISTENING 99\n"
            " TCP 127.0.0.1:8080 127.0.0.1:8866 ESTABLISHED 123\n"
        )
        with mock.patch.object(tool.sys, "platform", "win32"), mock.patch.object(
            tool.subprocess, "check_output", return_value=output,
        ):
            self.assertEqual(tool._pids_listening_on_port(8866, host="127.0.0.1"), [42])
            self.assertEqual(tool._pids_listening_on_port(8866, host="127.0.0.2"), [84])
            self.assertEqual(tool._pids_listening_on_port(8866), [42, 84])

    def test_linux_listener_lookup_associates_local_address_with_its_pid(self) -> None:
        output = (
            'LISTEN 0 128 127.0.0.1:8866 0.0.0.0:* users:(("python",pid=42,fd=7))\n'
            'LISTEN 0 128 127.0.0.2:8866 0.0.0.0:* users:(("python",pid=84,fd=8))\n'
            'LISTEN 0 128 [::1]:8866 [::]:* users:(("python",pid=126,fd=9))\n'
        )
        with mock.patch.object(tool.sys, "platform", "linux"), mock.patch.object(
            tool.subprocess, "check_output", return_value=output,
        ):
            self.assertEqual(tool._pids_listening_on_port(8866, host="127.0.0.2"), [84])
            self.assertEqual(tool._pids_listening_on_port(8866, host="::1"), [126])

    def test_macos_listener_lookup_tracks_each_pid_and_its_local_addresses(self) -> None:
        output = "p42\nn127.0.0.1:8866\nn[::1]:8866\np84\nn127.0.0.2:8866\np126\nn127.0.0.2:18866\n"
        for host, expected in (("127.0.0.1", [42]), ("127.0.0.2", [84]), ("::1", [42])):
            with self.subTest(host=host), mock.patch.object(tool.sys, "platform", "darwin"), mock.patch.object(
                tool.subprocess, "check_output", side_effect=[FileNotFoundError(), output],
            ):
                self.assertEqual(tool._pids_listening_on_port(8866, host=host), expected)

    def test_wildcard_and_ipv4_mapped_addresses_overlap_only_when_proven(self) -> None:
        ipv4 = tool._binding_addresses("127.0.0.1")
        self.assertTrue(tool._binding_overlap("0.0.0.0", ipv4))
        self.assertTrue(tool._binding_overlap("::ffff:127.0.0.1", ipv4))
        self.assertFalse(tool._binding_overlap("127.0.0.2", ipv4))
        self.assertFalse(tool._binding_overlap("::1", ipv4))
        self.assertIsNone(tool._binding_overlap("::", ipv4))
        self.assertIsNone(tool._binding_overlap("*", ipv4))
        self.assertTrue(tool._binding_overlap("::", tool._binding_addresses("::1")))
        self.assertIsNone(tool._binding_overlap("127.0.0.1", tool._binding_addresses("::")))

    def test_localhost_expands_both_families_without_other_loopback_ips(self) -> None:
        resolved = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
        ]
        with mock.patch.object(tool.socket, "getaddrinfo", return_value=resolved):
            addresses = tool._binding_addresses("localhost")
        self.assertTrue(tool._binding_overlap("127.0.0.1", addresses))
        self.assertTrue(tool._binding_overlap("::1", addresses))
        self.assertFalse(tool._binding_overlap("127.0.0.2", addresses))

    def test_readable_owner_does_not_hide_unreadable_reuseport_listener(self) -> None:
        output = (
            'LISTEN 0 128 127.0.0.1:8866 0.0.0.0:* users:(("python",pid=42,fd=7))\n'
            'LISTEN 0 128 127.0.0.1:8866 0.0.0.0:*\n'
        )
        with mock.patch.object(tool.sys, "platform", "linux"), mock.patch.object(
            tool.subprocess, "check_output", side_effect=[output, "p42\nn127.0.0.1:8866\n"],
        ):
            owners = tool._pids_listening_on_port(8866, host="127.0.0.1")
        self.assertEqual(owners, [42])
        self.assertTrue(owners.unverified)

    def test_ss_only_reads_pid_fields(self) -> None:
        output = 'LISTEN 0 128 127.0.0.1:8866 0.0.0.0:* users:(("python",pid=4242,fd=7))\n'
        with mock.patch.object(tool.sys, "platform", "linux"), mock.patch.object(
            tool.subprocess, "check_output", return_value=output,
        ):
            self.assertEqual(tool._pids_listening_on_port(8866), [4242])

    def test_lsof_uses_machine_readable_pid_fields(self) -> None:
        with mock.patch.object(tool.sys, "platform", "darwin"), mock.patch.object(
            tool.subprocess, "check_output", side_effect=[FileNotFoundError(), "p42\nf10\nn127.0.0.1:8866\np84\n"],
        ) as check:
            self.assertEqual(tool._pids_listening_on_port(8866), [42, 84])
            self.assertIn("-Fpn", check.call_args.args[0])

    def test_unknown_ss_owner_is_not_guessed_from_numbers(self) -> None:
        with mock.patch.object(tool.sys, "platform", "linux"), mock.patch.object(
            tool.subprocess, "check_output", side_effect=["LISTEN 0 128 127.0.0.1:8866\n", ""],
        ):
            self.assertEqual(tool._pids_listening_on_port(8866), [])

    def test_frozen_proxy_requires_same_executable_and_proxy_subcommand(self) -> None:
        executable = str(Path("fixture/app/xl_stat_mitm.exe").resolve())
        other = str(Path("fixture/other/xl_stat_mitm.exe").resolve())
        with mock.patch.object(tool, "_frozen", return_value=True), mock.patch.object(
            tool.sys, "executable", executable,
        ):
            self.assertTrue(tool._is_our_proxy((executable, [executable, "_mitmweb_fg", "--port=8866"])))
            self.assertFalse(tool._is_our_proxy((other, [other, "web"])))
            self.assertFalse(tool._is_our_proxy((executable, [executable, "start"])))
            self.assertFalse(tool._is_our_proxy((executable, [executable, "--exe=browser.exe"])))
            self.assertFalse(tool._is_our_proxy(None))

    def test_source_proxy_requires_our_script_and_interpreter(self) -> None:
        executable = tool.sys.executable
        script = str(Path(tool.__file__).resolve())
        with mock.patch.object(tool, "_frozen", return_value=False):
            self.assertTrue(tool._is_our_proxy((executable, [executable, script, "web"])))
            self.assertFalse(tool._is_our_proxy((executable, [executable, script, "start"])))
            self.assertFalse(tool._is_our_proxy((executable, [executable, str(Path(script).with_name("other.py")), "web"])))

    def test_source_venv_base_interpreter_is_recognized_only_with_same_script(self) -> None:
        base = str(Path("fixture/base/python.exe").resolve())
        script = str(Path(tool.__file__).resolve())
        with mock.patch.object(tool, "_frozen", return_value=False), mock.patch.object(
            tool.sys, "_base_executable", base, create=True,
        ):
            self.assertTrue(tool._is_our_proxy((base, [tool.sys.executable, script, "_mitmweb_fg"])))
            self.assertFalse(tool._is_our_proxy((base, [tool.sys.executable, "other.py", "_mitmweb_fg"])))

    @unittest.skipUnless(os.name == "nt", "Windows command-line API")
    def test_windows_argv_preserves_quoted_paths(self) -> None:
        arguments = [r"C:\Tool Folder\xl_stat_mitm.exe", "_mitmweb_fg", "--host", "127.0.0.1"]
        self.assertEqual(tool._windows_command_argv(subprocess.list2cmdline(arguments)), arguments)

    def test_windows_snapshot_keeps_paths_and_argument_boundaries(self) -> None:
        executable = r"C:\Tool Folder\xl_stat_mitm.exe"
        row = {"ProcessId": 1234, "ExecutablePath": executable, "CommandLine": "raw"}
        argv = [executable, "web"]
        with mock.patch.object(tool.sys, "platform", "win32"), mock.patch.object(
            tool.subprocess, "check_output", return_value=json.dumps(row),
        ), mock.patch.object(tool, "_windows_command_argv", return_value=argv):
            self.assertEqual(tool._process_snapshot(), {1234: (executable, argv)})

    def test_browser_identity_uses_full_executable_path(self) -> None:
        wanted = Path("fixture/dev/XunleiBrowser.exe").resolve()
        installed = Path("fixture/installed/XunleiBrowser.exe").resolve()
        snapshot = {100: (str(wanted), []), 101: (str(installed), []), 102: (str(wanted), [])}
        with mock.patch.object(tool, "_process_snapshot", return_value=snapshot):
            self.assertEqual(tool._browser_already_running(wanted), [100, 102])


class ProxyOwnershipTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.original_kill = tool._kill_pids
        self.original_lookup = tool._pids_listening_on_port
        self.kill = self.stack.enter_context(mock.patch.object(tool, "_kill_pids"))
        self.ports = self.stack.enter_context(mock.patch.object(tool, "_pids_listening_on_port", return_value=[]))
        self.open = self.stack.enter_context(mock.patch.object(tool, "_port_open", return_value=False))
        self.closed = self.stack.enter_context(mock.patch.object(tool, "_wait_port_closed", return_value=True))
        self.snapshot = self.stack.enter_context(mock.patch.object(tool, "_process_snapshot", return_value={}))
        self.stack.enter_context(mock.patch.object(tool, "_frozen", return_value=True))
        self.proxy = (tool.sys.executable, [tool.sys.executable, "_mitmweb_fg"])

    def test_unrelated_web_port_aborts_before_stopping_known_proxy(self) -> None:
        self.ports.side_effect = [[4200], [7007]]
        self.snapshot.return_value = {4200: self.proxy, 7007: ("other-service.exe", [])}
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_not_called()

    def test_only_listener_is_stopped_not_old_launcher_or_browser(self) -> None:
        self.ports.side_effect = [[4200], [4200]]
        self.snapshot.return_value = {
            4100: (tool.sys.executable, [tool.sys.executable, "start"]),
            4200: self.proxy,
            4300: ("XunleiBrowser.exe", []),
        }
        tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_called_once_with([4200], "previous proxy")
        self.assertEqual(self.ports.call_args_list, [
            mock.call(8866, host="127.0.0.1"), mock.call(8081, host="127.0.0.1"),
        ])

    def test_other_local_address_same_port_is_preserved_when_both_are_listening(self) -> None:
        self.ports.side_effect = self.original_lookup
        output = (
            "TCP 127.0.0.1:8866 0.0.0.0:0 LISTENING 4200\n"
            "TCP 127.0.0.2:8866 0.0.0.0:0 LISTENING 7007\n"
        )
        self.open.side_effect = lambda host, port: port == 8866
        self.snapshot.return_value = {4200: self.proxy, 7007: self.proxy}
        with mock.patch.object(tool.sys, "platform", "win32"), mock.patch.object(
            tool.subprocess, "check_output", return_value=output,
        ):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_called_once_with([4200], "previous proxy")
        self.assertEqual(self.ports.call_args_list, [
            mock.call(8866, host="127.0.0.1"), mock.call(8081, host="127.0.0.1"),
        ])

    def test_unknown_web_owner_prevents_stopping_known_proxy(self) -> None:
        self.ports.side_effect = [[4200], []]
        self.open.return_value = True
        self.snapshot.return_value = {4200: self.proxy}
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_not_called()

    def test_ambiguous_ipv6_wildcard_is_not_stopped_for_ipv4_bind(self) -> None:
        self.ports.side_effect = [tool._ListenerPids([4200], ambiguous=[4200]), []]
        self.snapshot.return_value = {4200: self.proxy}
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_not_called()

    def test_same_owner_with_definite_bind_conflict_can_be_stopped(self) -> None:
        self.ports.side_effect = [tool._ListenerPids([4200], ambiguous=[4200]), [4200]]
        self.snapshot.return_value = {4200: self.proxy}
        tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_called_once_with([4200], "previous proxy")

    def test_unreadable_listener_prevents_all_cleanup(self) -> None:
        self.ports.side_effect = [tool._ListenerPids([4200], unverified=True), []]
        self.snapshot.return_value = {4200: self.proxy}
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("0.0.0.0", 8866, 8081)
        self.kill.assert_not_called()

    def test_unknown_listener_and_unreadable_snapshot_are_preserved(self) -> None:
        for failed_snapshot in (False, True):
            with self.subTest(failed_snapshot=failed_snapshot):
                self.ports.return_value = [7007]
                self.snapshot.side_effect = OSError("access denied") if failed_snapshot else None
                with self.assertRaises(SystemExit):
                    tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
                self.kill.assert_not_called()

    def test_occupied_port_without_pid_is_not_stopped(self) -> None:
        self.open.return_value = True
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)
        self.kill.assert_not_called()

    def test_port_release_failure_aborts_new_launch(self) -> None:
        self.ports.return_value = [4200]
        self.snapshot.return_value = {4200: self.proxy}
        self.closed.return_value = False
        with self.assertRaises(SystemExit):
            tool._stop_existing_mitm("127.0.0.1", 8866, 8081)

    def test_windows_kill_never_uses_tree_or_image_switch(self) -> None:
        with mock.patch.object(tool.sys, "platform", "win32"), mock.patch.object(
            tool.subprocess, "run",
        ) as run, contextlib.redirect_stdout(io.StringIO()):
            self.original_kill([12345], "owned process")
        self.assertEqual(run.call_args.args[0], ["taskkill", "/PID", "12345", "/F"])


class StartCleanupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        browser = Path("fixture/XunleiBrowser.exe").resolve()
        self.stack.enter_context(mock.patch.object(tool, "_require_browser", return_value=browser))
        paths = {tool.ENV_MAP_FILENAME: Path("env.json"), tool.BROWSER_ARGS_FILENAME: Path("args.json")}
        self.stack.enter_context(mock.patch.object(tool, "resolve_runtime_config_files", return_value=paths))
        self.stack.enter_context(mock.patch.object(tool, "_resolve_and_apply_configs", return_value=paths))
        self.stack.enter_context(mock.patch.object(tool, "load_browser_args_beside_exe", return_value=([], Path("args.json"))))
        self.stop_existing = self.stack.enter_context(mock.patch.object(tool, "_stop_existing_mitm"))
        self.proc = mock.Mock()
        self.proc.pid = 4200
        self.proc.poll.return_value = None
        self.terminate = self.stack.enter_context(mock.patch.object(tool.subprocess, "run", return_value=mock.Mock(returncode=0)))
        self.spawn = self.stack.enter_context(mock.patch.object(tool, "_start_mitm_background", return_value=self.proc))
        self.wait = self.stack.enter_context(mock.patch.object(tool, "_wait_port", return_value=True))
        self.launch = self.stack.enter_context(mock.patch.object(tool, "_launch_browser"))
        self.stack.enter_context(mock.patch.object(tool.webbrowser, "open"))
        self.wait_browser = self.stack.enter_context(mock.patch.object(tool, "_wait_launched_exe_exit"))
        self.args = argparse.Namespace(host="127.0.0.2", port=8866, web_port=8081, browser=str(browser), browser_args=[], exe_index=None, no_close_browser=True)

    def assert_reaped(self) -> None:
        if tool.sys.platform == "win32":
            self.assertEqual(self.terminate.call_args.args[0], ["taskkill", "/PID", "4200", "/T", "/F"])
        else:
            self.proc.terminate.assert_called_once_with()
        self.proc.wait.assert_called_once_with(timeout=5)

    def test_browser_launch_exception_reaps_own_proxy(self) -> None:
        self.launch.side_effect = OSError("launch failed")
        with self.assertRaises(OSError):
            tool.cmd_start(self.args)
        self.assert_reaped()
        self.stop_existing.assert_called_once()

    def test_timeout_and_interrupt_reap_own_proxy(self) -> None:
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt):
                self.proc.reset_mock()
                self.terminate.reset_mock()
                self.wait.return_value = False
                self.wait.side_effect = KeyboardInterrupt if interrupt else None
                if interrupt:
                    tool.cmd_start(self.args)
                else:
                    with self.assertRaises(SystemExit):
                        tool.cmd_start(self.args)
                self.assert_reaped()
                self.launch.assert_not_called()

    def test_success_keeps_preserve_flag_and_host_and_uses_only_owned_handle(self) -> None:
        tool.cmd_start(self.args)
        self.assertEqual(self.spawn.call_args.kwargs["host"], "127.0.0.2")
        self.assertFalse(self.launch.call_args.kwargs["close_existing"])
        self.assert_reaped()
        self.stop_existing.assert_called_once_with("127.0.0.2", 8866, 8081)

    def test_finished_old_child_does_not_clean_ports_or_new_instance(self) -> None:
        self.proc.poll.return_value = 0
        tool._stop_mitm_child(self.proc, "127.0.0.1", 8866, 8081)
        self.proc.terminate.assert_not_called()
        self.terminate.assert_not_called()
        self.stop_existing.assert_not_called()


class ListenAddressTest(unittest.TestCase):
    def test_all_proxy_modes_accept_host_and_default_to_loopback(self) -> None:
        parser = tool.build_parser()
        for command in ("start", "web", "dump", "_mitmweb_fg"):
            with self.subTest(command=command):
                self.assertEqual(parser.parse_args([command]).host, "127.0.0.1")
                self.assertEqual(parser.parse_args([command, "--host=127.0.0.2"]).host, "127.0.0.2")
        args = tool._mitm_runtime_args(8866)
        self.assertEqual(args[args.index("--listen-host") + 1], "127.0.0.1")
        args = tool._mitm_runtime_args(8866, "127.0.0.2")
        self.assertEqual(args[args.index("--listen-host") + 1], "127.0.0.2")

    def test_wildcard_ready_probe_connects_to_loopback(self) -> None:
        with mock.patch.object(tool.socket, "create_connection") as connect:
            tool._port_open("0.0.0.0", 8866)
            connect.assert_called_once_with(("127.0.0.1", 8866), timeout=0.3)


if __name__ == "__main__":
    unittest.main()
