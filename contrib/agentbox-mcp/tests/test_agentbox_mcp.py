#!/usr/bin/env python3
"""Black-box tests for the contrib/agentbox-mcp stdio bridge.

Only public seams are exercised: the MCP stdio protocol, the agentbox
``run --json`` event stream, the ``agentbox log`` Snapshot metadata, the argv
the bridge passes to a fake agentbox, and the host config sample.  No bridge
internals are imported; the script is launched as a subprocess exactly as the
host would launch it.

Run from the repository root with::

    python3 -m unittest discover -s contrib/agentbox-mcp/tests -v

The default suite is hermetic: fake ``agentbox``, ``opencode`` and ``bwrap``
executables live in a throwaway directory and no bubblewrap, network, auth or
real Run is needed.  Set ``AGENTBOX_MCP_E2E=1`` (plus a model) to enable the
opt-in real-Run test.
"""
from __future__ import annotations

import fcntl
import json
import os
import selectors
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BRIDGE = REPO / "contrib" / "agentbox-mcp" / "agentbox-mcp"
HOST_CONFIG = REPO / "contrib" / "agentbox-mcp" / "host-config-sample.jsonc"


FAKE_AGENTBOX = r'''#!/usr/bin/env python3
"""Fake agentbox executable: records argv and emits a controlled event stream."""
import datetime as dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BEHAVIOR = HERE / "behavior.json"
RECORD = HERE / "invocations.jsonl"


def read_behavior():
    try:
        return json.loads(BEHAVIOR.read_text(encoding="utf-8"))
    except Exception:
        return {}


def record(entry):
    with open(RECORD, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def emit(payload):
    sys.stdout.write(payload if isinstance(payload, str) else json.dumps(payload))
    sys.stdout.write("\n")
    sys.stdout.flush()


def run_bootstrap(bootstrap, behavior):
    home = Path(behavior.get("bootstrap_home", str(HERE / "bootstrap-home")))
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["PATH"] = str(HERE) + os.pathsep + env.get("PATH", "")
    result = subprocess.run(
        ["/bin/sh", "-c", bootstrap], env=env, capture_output=True, text=True
    )
    (HERE / "bootstrap-result.json").write_text(
        json.dumps(
            {
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        ),
        encoding="utf-8",
    )


def inspect_profile(bootstrap):
    info = {"profile": None, "entries": []}
    match = re.search(r"([^\s'\"]*/profiles/run-\d+-\d+)", bootstrap)
    if match:
        profile = Path(match.group(1))
        info["profile"] = str(profile)
        info["exists"] = profile.exists()
        if profile.exists():
            info["profile_mode"] = oct(profile.stat().st_mode & 0o777)
            for root, dirs, files in os.walk(str(profile)):
                for name in dirs + files:
                    item = Path(root) / name
                    info["entries"].append(
                        {
                            "path": str(item.relative_to(profile)),
                            "islink": item.is_symlink(),
                        }
                    )
            task_file = profile / "task.txt"
            info["task"] = (
                task_file.read_text(encoding="utf-8") if task_file.exists() else None
            )
            auth_file = profile / "auth.json"
            info["auth_exists"] = auth_file.exists()
            if auth_file.exists():
                info["auth_mode"] = oct(auth_file.stat().st_mode & 0o777)
                info["auth_text"] = auth_file.read_text(encoding="utf-8")
    (HERE / "profile-inspection.json").write_text(
        json.dumps(info), encoding="utf-8"
    )


def main():
    argv = sys.argv[1:]
    try:
        stdin_target = os.readlink("/proc/self/fd/0")
    except OSError:
        stdin_target = None
    record({
        "mode": argv[0] if argv else None,
        "argv": [sys.argv[0]] + argv,
        "stdin": stdin_target,
    })
    behavior = read_behavior()
    if not argv:
        return 1
    mode = argv[0]
    if mode == "run":
        if behavior.get("inspect_profile"):
            inspect_profile(argv[-1])
        if behavior.get("stderr_text"):
            sys.stderr.write(behavior["stderr_text"])
            sys.stderr.flush()
        if behavior.get("execute_bootstrap"):
            run_bootstrap(argv[-1], behavior)
        for event in behavior.get("events", []):
            emit(event)
        for raw in behavior.get("raw_events", []):
            emit(raw)
        if not behavior.get("suppress_events"):
            emit(
                {
                    "version": 1,
                    "type": "stdout",
                    "text": behavior.get("stdout", "task finished"),
                }
            )
            emit(
                {
                    "version": 1,
                    "type": "exited",
                    "code": behavior.get("exit", 0),
                    "timed_out": behavior.get("timed_out", False),
                }
            )
        sys.stdout.flush()
        return behavior.get("exit", 0)
    if mode == "log":
        kind = behavior.get("log", "snapshot")
        if kind == "snapshot":
            age = behavior.get("log_age", 0)
            when = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=age)
            emit(
                {
                    "kind": "snapshot",
                    "run_id": behavior.get("run_id", "snap-default"),
                    "started_at": when.isoformat(),
                    "project": behavior.get("log_project", ""),
                }
            )
        return behavior.get("log_exit", 0)
    if mode == "undo":
        sys.stdout.write(behavior.get("undo_text", "restored\n"))
        return behavior.get("undo_exit", 0)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


FAKE_OPENCODE = r'''#!/usr/bin/env python3
"""Fake Linux-native opencode: auth export/import and an argv-recording run."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RECORD = HERE / "opencode-invocations.jsonl"


def record(entry):
    with open(RECORD, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def main():
    argv = sys.argv[1:]
    if argv[:2] == ["auth", "export"]:
        sys.stdout.write(
            json.dumps({"test": {"type": "api", "key": "sk-fake-1234567890123456"}})
        )
        return 0
    if argv[:2] == ["auth", "import"]:
        record({"mode": "auth-import", "stdin": sys.stdin.read()})
        return 0
    if argv[:2] == ["service", "set"]:
        record({"mode": "service-set", "argv": argv})
        return 0
    if argv and argv[0] == "run":
        record({"mode": "run", "argv": argv})
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments while leaving string literals intact."""
    out: list[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == "/" and text[index:index + 2] == "//":
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and text[index:index + 2] == "/*":
            index += 2
            while index < len(text) and text[index:index + 2] != "*/":
                index += 1
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


class Harness:
    """A throwaway HOME, project, state dir and fake bin directory."""

    def __init__(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="agentbox-mcp-test-"))
        self.home = self.root / "home"
        self.project = self.root / "project"
        self.state = self.root / "state"
        self.bin = self.root / "bin"
        self.config = self.root / "config.toml"
        self.home.mkdir()
        self.project.mkdir()
        self.bin.mkdir()

        config_dir = self.home / ".config" / "opencode"
        (config_dir / "agents").mkdir(parents=True)
        (config_dir / "skills").mkdir()
        (config_dir / "opencode.json").write_text(
            '{"agent": {}}\n', encoding="utf-8"
        )
        (config_dir / "agents" / "builder.md").write_text(
            "builder agent\n", encoding="utf-8"
        )

        self.config.write_text(
            '[proxy]\nallow = ["api.example.com"]\n\n'
            '[credentials.test]\nhost = "api.example.com"\nheader = "authorization"\nvalue = "Bearer test"\n',
            encoding="utf-8",
        )

        self._write_executable("agentbox", FAKE_AGENTBOX)
        self._write_executable("opencode", FAKE_OPENCODE)
        self._write_executable(
            "bwrap", "#!/usr/bin/env python3\nraise SystemExit(0)\n"
        )
        self.set_behavior()

        self.env = os.environ.copy()
        self.env.update(
            {
                "HOME": str(self.home),
                "PATH": str(self.bin) + os.pathsep + self.env.get("PATH", ""),
                "AGENTBOX_MCP_STATE_DIR": str(self.state),
                "AGENTBOX_MCP_AGENTBOX": str(self.bin / "agentbox"),
                "AGENTBOX_MCP_OPENCODE": str(self.bin / "opencode"),
                "AGENTBOX_MCP_CONFIG": str(self.config),
                "PYTHONUNBUFFERED": "1",
            }
        )
        for name in (
            "AGENTBOX_MCP_ALLOW_MNT",
            "AGENTBOX_MCP_E2E",
            "XDG_CONFIG_HOME",
            "OPENCODE_CONFIG_DIR",
        ):
            self.env.pop(name, None)

    def _write_executable(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def set_behavior(self, **values: object) -> None:
        self.behavior = dict(values)
        (self.bin / "behavior.json").write_text(
            json.dumps(self.behavior), encoding="utf-8"
        )

    def invocations(self) -> list[dict]:
        record_file = self.bin / "invocations.jsonl"
        if not record_file.exists():
            return []
        return [
            json.loads(line)
            for line in record_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def calls(self, mode: str) -> list[dict]:
        return [item for item in self.invocations() if item.get("mode") == mode]

    def last_call(self, mode: str) -> dict:
        calls = self.calls(mode)
        if not calls:
            raise AssertionError("no recorded %r invocation" % mode)
        return calls[-1]

    def opencode_calls(self) -> list[dict]:
        record_file = self.bin / "opencode-invocations.jsonl"
        if not record_file.exists():
            return []
        return [
            json.loads(line)
            for line in record_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


class Bridge:
    """A running bridge subprocess driven over newline-delimited JSON-RPC."""

    def __init__(self, harness: Harness) -> None:
        self.harness = harness
        self.stderr_path = harness.root / "bridge.stderr"
        self._stderr = open(self.stderr_path, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, "-u", str(BRIDGE)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            text=True,
            bufsize=1,
            env=harness.env,
            cwd=str(harness.root),
        )
        self._id = 0

    def request(self, method: str, params: dict | None = None, timeout: int = 120) -> dict:
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        return self._read(timeout)

    def _read(self, timeout: int) -> dict:
        assert self.proc.stdout is not None
        selector = selectors.DefaultSelector()
        selector.register(self.proc.stdout, selectors.EVENT_READ)
        try:
            if not selector.select(timeout):
                raise AssertionError(
                    "bridge did not answer within %ss; stderr:\n%s"
                    % (timeout, self.stderr_text())
                )
        finally:
            selector.close()
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError(
                "bridge closed stdout; stderr:\n" + self.stderr_text()
            )
        return json.loads(line)

    def stderr_text(self) -> str:
        try:
            return self.stderr_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                if self.proc.stdin is not None:
                    self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        if self.proc.stdout is not None:
            self.proc.stdout.close()
        if not self._stderr.closed:
            self._stderr.close()


class BridgeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.addCleanup(self.h.cleanup)
        self.bridge = Bridge(self.h)
        self.addCleanup(self.bridge.close)

    def call_tool(self, name: str, arguments: dict) -> tuple[dict, bool]:
        response = self.bridge.request(
            "tools/call", {"name": name, "arguments": arguments}
        )
        self.assertNotIn("error", response, response)
        result = response["result"]
        self.assertEqual(result["content"][0]["type"], "text")
        return json.loads(result["content"][0]["text"]), result["isError"]

    def task_args(self, **overrides: object) -> dict:
        arguments = {
            "project": str(self.h.project),
            "task": "fix the bug",
            "model": "provider/model#variant",
        }
        arguments.update(overrides)
        return arguments

    def call_task(self, **overrides: object) -> tuple[dict, bool]:
        return self.call_tool("sandbox_task", self.task_args(**overrides))


def flag_value(argv: list[str], flag: str) -> str:
    index = argv.index(flag)
    return argv[index + 1]


class ProtocolTests(BridgeTestCase):
    def test_initialize_and_tools_list(self) -> None:
        initialized = self.bridge.request(
            "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}}
        )
        self.assertEqual(initialized["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(initialized["result"]["serverInfo"]["name"], "agentbox-mcp")

        listed = self.bridge.request("tools/list", {})
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        self.assertEqual(set(tools), {"sandbox_task", "sandbox_undo"})

        task = tools["sandbox_task"]
        schema = task["inputSchema"]
        self.assertEqual(set(schema["required"]), {"project", "task", "model"})
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["properties"]), {
            "project", "task", "model", "timeout_seconds", "agent", "resource_profile",
        })
        timeout = schema["properties"]["timeout_seconds"]
        self.assertEqual(timeout["minimum"], 60)
        self.assertEqual(timeout["maximum"], 86400)
        self.assertEqual(timeout["default"], 3600)
        profile = schema["properties"]["resource_profile"]
        self.assertEqual(profile["enum"], ["light", "coding", "heavy"])
        self.assertEqual(profile["default"], "coding")

        undo = tools["sandbox_undo"]
        self.assertEqual(undo["inputSchema"]["required"], ["project"])
        self.assertEqual(
            set(undo["inputSchema"]["properties"]), {"project", "snapshot"}
        )
        self.assertFalse(undo["inputSchema"]["additionalProperties"])

    def test_missing_or_empty_required_arguments(self) -> None:
        valid = self.task_args()
        cases: list[dict] = []
        for key in ("project", "task", "model"):
            absent = dict(valid)
            del absent[key]
            cases.append(absent)
            for empty in ("", "   "):
                cases.append(dict(valid, **{key: empty}))
        for arguments in cases:
            with self.subTest(arguments=arguments):
                payload, is_error = self.call_tool("sandbox_task", arguments)
                self.assertTrue(is_error)
                self.assertEqual(payload["status"], "rejected")
                self.assertEqual(self.h.invocations(), [])

    def test_rejected_paths_start_no_run(self) -> None:
        file_path = self.h.root / "plain-file.txt"
        file_path.write_text("not a directory\n", encoding="utf-8")
        cases = {
            "relative": "relative/project",
            "root": "/",
            "home": str(self.h.home),
            "ancestor": str(self.h.root),
            "nonexistent": str(self.h.root / "does-not-exist"),
            "file": str(file_path),
            "mnt": "/mnt/c/Users",
        }
        for label, project in cases.items():
            with self.subTest(label=label):
                payload, is_error = self.call_tool(
                    "sandbox_task", self.task_args(project=project)
                )
                self.assertTrue(is_error)
                self.assertEqual(payload["status"], "rejected")
        self.assertEqual(self.h.calls("run"), [])
        self.assertEqual(self.h.invocations(), [])


class RunContractTests(BridgeTestCase):
    def test_argv_contract_and_success_result(self) -> None:
        self.h.set_behavior(exit=0)
        payload, is_error = self.call_task(
            timeout_seconds=300,
            resource_profile="light",
            agent="builder",
        )
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["exit_code"], 0)
        self.assertEqual(payload["project"], os.path.realpath(str(self.h.project)))
        self.assertEqual(payload["model"], "provider/model#variant")
        self.assertEqual(
            set(payload),
            {
                "status", "exit_code", "project", "run_id", "model",
                "changed_files", "summary", "log_tail", "limits", "warnings",
            },
        )

        argv = self.h.last_call("run")["argv"]
        self.assertEqual(argv[1], "run")
        self.assertEqual(self.h.last_call("run")["stdin"], "/dev/null")
        self.assertEqual(flag_value(argv, "--project"), os.path.realpath(str(self.h.project)))
        self.assertEqual(flag_value(argv, "--agent"), "opencode")
        self.assertEqual(flag_value(argv, "--net"), "proxy")
        self.assertEqual(flag_value(argv, "--timeout"), "300")
        self.assertIn("--json", argv)
        self.assertNotIn("--best-effort", argv)
        self.assertEqual(argv.count("--net"), 1)

        expected_limits = {
            "--memory-limit": "25769803776",
            "--cpu-limit": "300",
            "--process-limit": "128",
            "--file-size-limit": "268435456",
            "--output-size-limit": "26214400",
            "--max-files-changed": "200",
            "--max-processes-spawned": "256",
        }
        for flag, value in expected_limits.items():
            self.assertEqual(flag_value(argv, flag), value)
        self.assertEqual(payload["limits"]["memory"], 25769803776)
        self.assertEqual(payload["limits"]["max_processes_spawned"], 256)

        separator = argv.index("--")
        self.assertEqual(argv[separator + 1:separator + 3], ["sh", "-c"])
        bootstrap = argv[separator + 3]
        self.assertIn("opencode", bootstrap)
        self.assertIn("run --model", bootstrap)
        self.assertIn("--agent", bootstrap)
        self.assertNotIn("--net on", bootstrap)
        self.assertNotIn("--net install", bootstrap)
        # The fresh sandbox HOME must set its own service port before the
        # service can start; the host service.json must not survive the copy.
        self.assertIn("opencode service set port", bootstrap)
        self.assertIn("rm -f \"$HOME/.config/opencode/service.json\"", bootstrap)

    def test_exit_code_mapping(self) -> None:
        cases = {0: "success", 123: "limit", 124: "timeout", 125: "setup_error", 7: "failed"}
        for code, expected in cases.items():
            with self.subTest(exit=code):
                self.h.set_behavior(exit=code)
                payload, is_error = self.call_task()
                self.assertFalse(is_error)
                self.assertEqual(payload["status"], expected)
                self.assertEqual(payload["exit_code"], code)

    def test_timed_out_event_prefers_timeout(self) -> None:
        self.h.set_behavior(exit=5, timed_out=True)
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "timeout")
        self.assertEqual(payload["exit_code"], 5)

    def test_unknown_event_version_and_malformed_stream(self) -> None:
        self.h.set_behavior(
            events=[{"version": 2, "type": "exited", "code": 0}],
            suppress_events=True,
            exit=0,
        )
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "setup_error")

        self.h.set_behavior(
            raw_events=['{"version": 1,'],
            suppress_events=True,
            exit=0,
        )
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "setup_error")

    def test_changed_files_git_repo_and_non_repo(self) -> None:
        project = self.h.project
        subprocess.run(["git", "init", "-q", str(project)], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(project), "config", "user.email", "test@example.com"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(project), "config", "user.name", "Test"],
            check=True,
        )
        (project / "a.txt").write_text("one\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(project), "add", "a.txt"], check=True, capture_output=True
        )
        subprocess.run(
            ["git", "-C", str(project), "commit", "-qm", "init"],
            check=True,
            capture_output=True,
        )
        (project / "a.txt").write_text("two\n", encoding="utf-8")
        (project / "Z.txt").write_text("untracked\n", encoding="utf-8")

        payload, _ = self.call_task()
        self.assertEqual(payload["changed_files"], ["Z.txt", "a.txt"])

        plain = self.h.root / "not-a-repo"
        plain.mkdir()
        payload, _ = self.call_task(project=str(plain))
        self.assertIsNone(payload["changed_files"])

    def test_run_id_from_snapshot_and_null_fallback(self) -> None:
        self.h.set_behavior(run_id="snap-123")
        payload, _ = self.call_task()
        self.assertEqual(payload["run_id"], "snap-123")

        self.h.set_behavior(log="none")
        payload, _ = self.call_task()
        self.assertIsNone(payload["run_id"])


class ProfileTests(BridgeTestCase):
    def test_missing_profile_is_setup_error(self) -> None:
        shutil.rmtree(self.h.home / ".config" / "opencode")
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "setup_error")
        self.assertIn("OpenCode profile missing", payload["summary"])
        self.assertEqual(self.h.calls("run"), [])

    def test_host_service_json_never_staged(self) -> None:
        (self.h.home / ".config" / "opencode" / "service.json").write_text(
            '{"password": "host-service-secret"}\n', encoding="utf-8"
        )
        (self.h.home / ".config" / "opencode" / "opencode.json").write_text(
            "{}\n", encoding="utf-8"
        )
        self.h.set_behavior(execute_bootstrap=True)
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")
        home = self.h.bin / "bootstrap-home"
        self.assertFalse(
            (home / ".config" / "opencode" / "service.json").exists()
        )
        self.assertTrue(
            (home / ".config" / "opencode" / "opencode.json").exists()
        )

    def test_plugin_cache_restores_and_data_is_not_copied(self) -> None:
        cache = self.h.home / ".cache" / "opencode" / "plugins"
        cache.mkdir(parents=True)
        (cache / "plugin.js").write_text("plugin\n", encoding="utf-8")
        data = self.h.home / ".local" / "share" / "opencode" / "storage"
        data.mkdir(parents=True)
        (data / "state.json").write_text("{}\n", encoding="utf-8")

        self.h.set_behavior(execute_bootstrap=True)
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")

        home = self.h.bin / "bootstrap-home"
        self.assertTrue((home / ".cache" / "opencode" / "plugins" / "plugin.js").is_file())
        self.assertFalse(
            (home / ".local" / "share" / "opencode" / "storage" / "state.json").exists()
        )
        self.assertFalse((home / ".local" / "share" / "opencode" / "plugins").exists())
        self.assertFalse((home / ".local" / "share" / "plugins").exists())

    def test_retained_log_is_redacted_and_private(self) -> None:
        self.h.set_behavior(stderr_text="token sk-fake-1234567890123456\n")
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")

        logs = list((self.h.state / "logs").glob("*.log"))
        self.assertEqual(len(logs), 1)
        text = logs[0].read_text(encoding="utf-8")
        self.assertNotIn("sk-fake-1234567890123456", text)
        self.assertIn("[REDACTED]", text)
        self.assertEqual(oct(logs[0].stat().st_mode & 0o777), "0o600")
        self.assertNotIn("sk-fake-1234567890123456", json.dumps(payload))

    def test_profile_lifecycle(self) -> None:
        self.h.set_behavior(inspect_profile=True)
        payload, is_error = self.call_task(task="fix the bug")
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")

        inspection = json.loads(
            (self.h.bin / "profile-inspection.json").read_text(encoding="utf-8")
        )
        self.assertTrue(inspection["exists"])
        self.assertEqual(inspection["profile_mode"], "0o700")
        self.assertTrue(inspection["auth_exists"])
        self.assertEqual(inspection["auth_mode"], "0o600")
        self.assertEqual(inspection["task"], "fix the bug")

        profile = Path(inspection["profile"])
        self.assertFalse(profile.exists())
        self.assertEqual(list((self.h.state / "profiles").iterdir()), [])
        retained = list((self.h.state / "logs").glob("*.log"))
        self.assertTrue(retained, "per-run log should be retained")
        self.assertNotIn(inspection["auth_text"].strip(), json.dumps(payload))

    def test_profile_copy_skips_escaping_symlinks(self) -> None:
        config_dir = self.h.home / ".config" / "opencode"
        outside = self.h.root / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("TOP SECRET\n", encoding="utf-8")
        (config_dir / "skills" / "escape").symlink_to(outside, target_is_directory=True)
        (config_dir / "agents" / "escape.md").symlink_to(outside / "secret.txt")
        (config_dir / "skills" / "win").symlink_to("/mnt/c", target_is_directory=True)

        self.h.set_behavior(inspect_profile=True)
        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")
        self.assertNotIn("TOP SECRET", json.dumps(payload))

        inspection = json.loads(
            (self.h.bin / "profile-inspection.json").read_text(encoding="utf-8")
        )
        paths = [entry["path"] for entry in inspection["entries"]]
        self.assertTrue(paths)
        self.assertFalse(any(entry["islink"] for entry in inspection["entries"]))
        self.assertFalse([path for path in paths if "escape" in path])
        self.assertFalse([path for path in paths if path.endswith("/win")])


class ConcurrencyTests(BridgeTestCase):
    def test_global_lock_busy_and_release(self) -> None:
        self.h.state.mkdir(parents=True, exist_ok=True)
        lock_path = self.h.state / "task.lock"
        held = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            payload, is_error = self.call_task()
            self.assertTrue(is_error)
            self.assertEqual(payload["status"], "busy")
            self.assertEqual(self.h.calls("run"), [])
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)
            os.close(held)

        payload, is_error = self.call_task()
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")
        self.assertEqual(len(self.h.calls("run")), 1)

        probe = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)


class InjectionTests(BridgeTestCase):
    def test_task_model_and_agent_are_not_executed(self) -> None:
        pwned_task = self.h.root / "pwned-task"
        pwned_model = self.h.root / "pwned-model"
        task = (
            "line one\n"
            "$(touch %s)\n"
            "`touch %s`\n"
            "\"double quoted\" and 'single quoted'\n"
            "semi; colon && pipe | true"
        ) % (pwned_task, pwned_task)
        model = "provider/model#variant$(touch %s)" % pwned_model
        self.h.set_behavior(
            execute_bootstrap=True,
            bootstrap_home=str(self.h.root / "sandbox-home"),
        )

        payload, is_error = self.call_task(task=task, model=model, agent="builder")
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")

        bootstrap_result = json.loads(
            (self.h.bin / "bootstrap-result.json").read_text(encoding="utf-8")
        )
        self.assertEqual(bootstrap_result["returncode"], 0, bootstrap_result["stderr"])

        runs = [entry for entry in self.h.opencode_calls() if entry["mode"] == "run"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(
            runs[0]["argv"],
            ["run", "--model", model, "--agent", "builder", "--", task],
        )
        self.assertFalse(pwned_task.exists())
        self.assertFalse(pwned_model.exists())

        before = len(self.h.calls("run"))
        payload, is_error = self.call_tool(
            "sandbox_task", self.task_args(agent="bad; touch /tmp/pwned-agent")
        )
        self.assertTrue(is_error)
        self.assertEqual(payload["status"], "rejected")
        self.assertEqual(len(self.h.calls("run")), before)


class UndoTests(BridgeTestCase):
    def test_undo_exit_code_mapping(self) -> None:
        cases = {0: "success", 2: "no_snapshot", 125: "setup_error", 1: "failed"}
        for code, expected in cases.items():
            with self.subTest(exit=code):
                self.h.set_behavior(undo_exit=code, undo_text="undo output\n")
                payload, is_error = self.call_tool(
                    "sandbox_undo", {"project": str(self.h.project)}
                )
                self.assertFalse(is_error)
                self.assertEqual(payload["status"], expected)
                self.assertEqual(payload["exit_code"], code)
                self.assertEqual(
                    payload["project"], os.path.realpath(str(self.h.project))
                )

    def test_undo_passes_snapshot_through(self) -> None:
        self.h.set_behavior(undo_exit=0)
        payload, is_error = self.call_tool(
            "sandbox_undo",
            {"project": str(self.h.project), "snapshot": "snap-42"},
        )
        self.assertFalse(is_error)
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["snapshot"], "snap-42")
        argv = self.h.last_call("undo")["argv"]
        self.assertEqual(argv[1:3], ["undo", "--project"])
        self.assertEqual(flag_value(argv, "--snapshot"), "snap-42")

        payload, is_error = self.call_tool(
            "sandbox_undo", {"project": str(self.h.project)}
        )
        self.assertFalse(is_error)
        self.assertIsNone(payload["snapshot"])
        self.assertNotIn("--snapshot", self.h.last_call("undo")["argv"])

    def test_undo_rejects_invalid_snapshot(self) -> None:
        for snapshot in ("", 123):
            with self.subTest(snapshot=snapshot):
                payload, is_error = self.call_tool(
                    "sandbox_undo",
                    {"project": str(self.h.project), "snapshot": snapshot},
                )
                self.assertTrue(is_error)
                self.assertEqual(payload["status"], "rejected")
        self.assertEqual(self.h.calls("undo"), [])


class HostConfigTests(unittest.TestCase):
    def test_host_config_contract(self) -> None:
        config = json.loads(strip_jsonc(HOST_CONFIG.read_text(encoding="utf-8")))

        servers = config["mcp"]["servers"]
        self.assertIn("agentbox", servers)
        server = servers["agentbox"]
        self.assertEqual(server["type"], "local")
        self.assertEqual(server["protocol"], "legacy")
        self.assertEqual(server["command"][0], "wsl.exe")
        self.assertEqual(server["timeout"]["startup"], 60000)
        # The host must outlast the tool's 86400 s ceiling, or it kills the
        # client while the Run continues.
        self.assertGreater(server["timeout"]["execution"], 86400 * 1000)

        primary = config["agents"]["primary"]
        sandboxed = config["agents"]["sandboxed"]

        self.assertEqual(primary.get("mcps", []), [])
        self.assertNotIn("agentbox", primary.get("mcps", []))
        primary_effects = {
            (perm["action"], perm["resource"]): perm["effect"]
            for perm in primary["permissions"]
        }
        self.assertEqual(primary_effects[("shell", "*")], "deny")
        self.assertEqual(primary_effects[("edit", "*")], "deny")

        self.assertIn("agentbox", sandboxed["mcps"])
        sandboxed_effects = {
            (perm["action"], perm["resource"]): perm["effect"]
            for perm in sandboxed["permissions"]
        }
        for action in (
            "shell", "edit", "read", "glob", "grep",
            "webfetch", "websearch", "skill", "subagent",
        ):
            self.assertEqual(sandboxed_effects[(action, "*")], "deny")
        allowed = {
            action for (action, _resource), effect in sandboxed_effects.items()
            if effect == "allow"
        }
        self.assertEqual(
            allowed, {"agentbox_sandbox_task", "agentbox_sandbox_undo"}
        )


@unittest.skipUnless(
    os.environ.get("AGENTBOX_MCP_E2E") == "1",
    "set AGENTBOX_MCP_E2E=1 and AGENTBOX_MCP_E2E_MODEL to run the real-Run test",
)
class EndToEndTests(unittest.TestCase):
    """Opt-in real Run: needs bwrap, a Linux-native opencode, auth and proxy config."""

    def setUp(self) -> None:
        self.model = os.environ.get("AGENTBOX_MCP_E2E_MODEL", "")
        if not self.model:
            self.skipTest("AGENTBOX_MCP_E2E_MODEL is not set")
        for binary in ("agentbox", "bwrap"):
            if shutil.which(binary) is None:
                self.skipTest("%s is not installed" % binary)
        if shutil.which("opencode") is None:
            self.skipTest("a Linux-native opencode is not installed")

        self.root = Path(tempfile.mkdtemp(prefix="agentbox-mcp-e2e-", dir="/var/tmp"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "keep.txt").write_text("before\n", encoding="utf-8")
        self.state = self.root / "state"
        self.env = os.environ.copy()
        self.env["AGENTBOX_MCP_STATE_DIR"] = str(self.state)
        self.env.pop("AGENTBOX_MCP_AGENTBOX", None)
        self.env.pop("AGENTBOX_MCP_OPENCODE", None)
        self.env.pop("AGENTBOX_MCP_CONFIG", None)
        self.bridge = Bridge.__new__(Bridge)
        self.bridge.harness = None
        self.bridge.stderr_path = self.root / "bridge.stderr"
        self.bridge._stderr = open(self.bridge.stderr_path, "w", encoding="utf-8")
        self.bridge.proc = subprocess.Popen(
            [sys.executable, "-u", str(BRIDGE)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.bridge._stderr,
            text=True,
            bufsize=1,
            env=self.env,
            cwd=str(self.root),
        )
        self.bridge._id = 0
        self.addCleanup(self.bridge.close)

    def test_real_run_snapshot_and_undo(self) -> None:
        response = self.bridge.request(
            "tools/call",
            {
                "name": "sandbox_task",
                "arguments": {
                    "project": str(self.project),
                    "task": "Append the word sandboxed to keep.txt",
                    "model": self.model,
                    "timeout_seconds": 600,
                    "resource_profile": "coding",
                },
            },
            timeout=900,
        )
        result = response["result"]
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["status"], "success", payload.get("log_tail"))
        self.assertIsNotNone(payload["run_id"])
        after_run = (self.project / "keep.txt").read_text(encoding="utf-8")
        self.assertNotEqual(after_run, "before\n")
        self.assertIn("sandboxed", after_run)

        log = subprocess.run(
            ["agentbox", "log", "--project", str(self.project), "--tail"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(log.returncode, 0, log.stderr)
        snapshots = [
            json.loads(line) for line in log.stdout.splitlines() if line.strip()
        ]
        self.assertTrue(
            [item for item in snapshots if item.get("kind") == "snapshot"]
        )

        undo = self.bridge.request(
            "tools/call",
            {
                "name": "sandbox_undo",
                "arguments": {"project": str(self.project)},
            },
            timeout=300,
        )
        undo_payload = json.loads(undo["result"]["content"][0]["text"])
        self.assertEqual(undo_payload["status"], "success")
        self.assertEqual(
            (self.project / "keep.txt").read_text(encoding="utf-8"), "before\n"
        )


if __name__ == "__main__":
    unittest.main()
