"""Executable regression tests for verification failure propagation.

The shell runner is exercised unmodified in a disposable directory. Only external
boundaries (python3, git, and the proxy controller) are stubbed, so these tests
run without the payload, network, or proxy dependencies. The QA layer-regeneration
boundary is exercised through its production helper with a synthetic child result.
"""

import contextlib
import hashlib
import importlib.util
import io
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PROXY_FAILURE = "SYNTHETIC_PROXY_FAILURE_RECEIPT"
LAYER_STDOUT = "SYNTHETIC_LAYER_STDOUT_RECEIPT"
LAYER_STDERR = "SYNTHETIC_LAYER_STDERR_RECEIPT"


def load_qa_module():
    spec = importlib.util.spec_from_file_location("qa_vm_under_test", ROOT / "vm/qa_vm.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_executable(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class ShellRunnerFixture:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / "bin").mkdir()
        (self.root / "proxy").mkdir()
        self.script = self.root / "verify_all.sh"
        self.script.write_bytes((ROOT / "verify_all.sh").read_bytes())
        digest = hashlib.sha256(self.script.read_bytes()).hexdigest()
        (self.root / "SHA256SUMS").write_text(
            f"{digest}  verify_all.sh\n", encoding="utf-8"
        )
        write_executable(
            self.root / "bin/python3",
            "#!/bin/sh\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in\n"
            "    *run_offline_repro.py) printf '%s\\n' "
            "'{\"pass\":true,\"gates\":{\"asks_executed_146\":true}}' ;;\n"
            "  esac\n"
            "done\n"
            "exit 0\n",
        )
        write_executable(self.root / "bin/git", "#!/bin/sh\nexit 0\n")

    def run(self, proxy_rc=0):
        proxy = self.root / "proxy/proxy_ctl.sh"
        if proxy_rc:
            body = f"#!/bin/sh\necho '{PROXY_FAILURE}'\nexit {proxy_rc}\n"
        else:
            body = "#!/bin/sh\necho 'synthetic proxy suite passed'\nexit 0\n"
        write_executable(proxy, body)
        env = dict(os.environ, PATH=f"{self.root / 'bin'}:{os.environ.get('PATH', '')}")
        return subprocess.run(  # noqa: PLW1510 - result is asserted by callers
            ["bash", str(self.script)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )


class VerificationFailClosedTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory(prefix="verification-failclosed-test-")
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)

    def test_verify_all_propagates_proxy_failure_and_never_prints_all_green(self):
        result = ShellRunnerFixture(self.root).run(proxy_rc=7)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn(PROXY_FAILURE, result.stdout)
        self.assertNotIn("ALL GREEN", result.stdout)
        self.assertNotIn("ALL GREEN", result.stderr)

    def test_verify_all_reaches_all_green_when_every_boundary_succeeds(self):
        result = ShellRunnerFixture(self.root).run(proxy_rc=0)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ALL GREEN", result.stdout)

    def test_layer_regeneration_failure_exits_and_preserves_diagnostics(self):
        qa = load_qa_module()
        child = subprocess.CompletedProcess(
            ["synthetic-re-layers"], 23, LAYER_STDOUT + "\n", LAYER_STDERR + "\n"
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(qa, "run", return_value=child) as run_mock,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as caught,
        ):
            qa.regenerate_layers(self.root)
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("G0 layer regeneration completed", stdout.getvalue())
        self.assertIn(LAYER_STDOUT, stdout.getvalue())
        self.assertIn(LAYER_STDERR, stderr.getvalue())
        command = run_mock.call_args.args[0]
        self.assertEqual(command[-1], str(self.root / "layers"))
        self.assertFalse((self.root / "layers").exists())

    def test_layer_regeneration_uses_fresh_output_on_success(self):
        qa = load_qa_module()
        child = subprocess.CompletedProcess(["synthetic-re-layers"], 0, "", "")
        with patch.object(qa, "run", return_value=child) as run_mock:
            output = qa.regenerate_layers(self.root)
        self.assertEqual(output, self.root / "layers")
        self.assertEqual(run_mock.call_args.args[0][-1], str(output))


if __name__ == "__main__":
    unittest.main()
