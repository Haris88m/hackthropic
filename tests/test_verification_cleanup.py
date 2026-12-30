"""Synthetic cleanup/diagnostic contracts, NOT VM or proxy verification.

Only selected function definitions are compiled from production source. Decoder
imports and real children are never executed; all child/layer boundaries are
explicit fakes. Leaked directories are contained by the test's own sandbox.
"""

import argparse
import ast
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
STDOUT_MARKER = "SYNTHETIC_CHILD_STDOUT_RECEIPT"
STDERR_MARKER = "SYNTHETIC_CHILD_STDERR_RECEIPT"
LAYERS = (
    "l0_container", "l1_plaintext", "l2_descriptor",
    "l3_wasm", "l4_memory", "l5_asks",
)


def load_functions(relative_path, names, namespace):
    """Include direct helper dependencies, but never replace injected boundaries."""
    path = ROOT / relative_path
    definitions = {
        node.name: node
        for node in ast.parse(path.read_text(), filename=str(path)).body
        if isinstance(node, ast.FunctionDef)
    }
    selected, pending = {}, list(names)
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        node = selected[name] = definitions[name]
        for call in ast.walk(node):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
                dependency = call.func.id
                if dependency in definitions and dependency not in namespace:
                    pending.append(dependency)
    tree = ast.Module(body=list(selected.values()), type_ignores=[])
    exec(compile(tree, str(path), "exec"), namespace)  # noqa: S102 - synthetic, selected source only
    return namespace


class TempLedger:
    """Route both old mkdtemp and proposed TemporaryDirectory into one sandbox."""

    def __init__(self, parent):
        self.parent, self.paths = parent, []

    def mkdtemp(self, *args, **kwargs):
        kwargs["dir"] = self.parent
        name = tempfile.mkdtemp(*args, **kwargs)
        self.paths.append(Path(name))
        return name

    def TemporaryDirectory(self, *args, **kwargs):
        kwargs["dir"] = self.parent
        directory = tempfile.TemporaryDirectory(*args, **kwargs)
        self.paths.append(Path(directory.name))
        return directory


def environment(root, ledger, child):
    forbidden = Mock(side_effect=AssertionError("unexpected research boundary"))
    return {
        "Path": Path, "argparse": argparse, "json": json, "sys": sys,
        "shutil": shutil, "tempfile": ledger,
        "ROOT": root, "HERE": root / "vm", "OUT": root / "layers",
        "run": forbidden, "vm": forbidden,
        "subprocess": types.SimpleNamespace(
            run=child,
            CalledProcessError=subprocess.CalledProcessError,
            TimeoutExpired=subprocess.TimeoutExpired,
            CompletedProcess=subprocess.CompletedProcess,
        ),
        **{name: Mock(return_value={"synthetic": True}) for name in LAYERS},
    }


def diagnostic_fixture(which, failure, root):
    """Harmless Python child: exercise actual runner code against a fake child."""
    root = Path(root)
    if failure == "timeout":
        error = subprocess.TimeoutExpired(
            ["synthetic-child"], 0.01,
            output=(STDOUT_MARKER + "\n").encode(),
            stderr=(STDERR_MARKER + "\n").encode(),
        )
    else:
        error = subprocess.CalledProcessError(
            23, ["synthetic-child"],
            output=STDOUT_MARKER + "\n", stderr=STDERR_MARKER + "\n",
        )
    namespace = environment(root, TempLedger(root), Mock(side_effect=error))
    if which == "qa":
        load_functions("vm/qa_vm.py", ["run"], namespace)
        result = namespace["run"](["synthetic-child"], timeout=0.01)
    else:
        load_functions("vm/re_layers.py", ["run_vm"], namespace)
        result = namespace["run_vm"](root / "explicit-run")
    # An uncaught exception naturally exits nonzero. Also accept an explicitly
    # returned failure status, but never invent failure for a successful return.
    raise SystemExit(getattr(result, "returncode", 0))


class VerificationCleanupTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory(prefix="verification-cleanup-test-")
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)

    def assert_diagnostics(self, which, failure):
        child = subprocess.run(  # noqa: PLW1510 - outcome asserted below
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
             "--diagnostic-fixture", which, failure, str(self.root)],
            env={"PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(self.root)},
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(child.returncode, 0, "failure was reported as success")
        self.assertIn(STDOUT_MARKER, child.stdout, child.stderr)
        self.assertIn(STDERR_MARKER, child.stderr)

    def test_qa_run_timeout_reports_both_streams_and_fails(self):
        self.assert_diagnostics("qa", "timeout")

    def test_re_layers_run_vm_nonzero_reports_both_streams_and_fails(self):
        self.assert_diagnostics("layers", "nonzero")

    def test_re_layers_run_vm_timeout_reports_both_streams_and_fails(self):
        self.assert_diagnostics("layers", "timeout")

    def test_qa_main_cleans_owned_tempdir_on_early_missing_input(self):
        empty = self.root / "empty-root"
        empty.mkdir()
        ledger = TempLedger(self.root)
        child = Mock(side_effect=AssertionError("real child must not be reached"))
        namespace = load_functions(
            "vm/qa_vm.py", ["main"], environment(empty, ledger, child)
        )
        with self.assertRaises(FileNotFoundError) as caught:
            namespace["main"]()
        self.assertEqual(Path(caught.exception.filename), empty / "payload/field-ids.txt")
        child.assert_not_called()
        namespace["run"].assert_not_called()
        self.assertTrue(ledger.paths, "owned-directory allocation was not exercised")
        self.assertEqual([p for p in ledger.paths if p.exists()], [],
                         "QA leaked its owned temporary directory")

    def exercise_layer_main(self, keep=None, writer_error=True):
        ledger = TempLedger(self.root)
        summary = dict.fromkeys(
            ("unpackAddr", "unpackIters", "hostCalls", "wraps", "outputBytes", "asks"), 0
        )
        child = Mock(return_value=subprocess.CompletedProcess(
            ["synthetic-child"], 0, json.dumps(summary) + "\n", ""
        ))
        namespace = load_functions(
            "vm/re_layers.py", ["main"], environment(self.root, ledger, child)
        )
        argv = ["re_layers.py", "--out", str(self.root / "output")]
        if keep is not None:
            argv += ["--keep-run", str(keep)]
        writer = Mock(
            side_effect=OSError("synthetic writer failure") if writer_error else None,
            return_value=0,
        )
        with (
            patch.object(sys, "argv", argv),
            patch.object(Path, "write_text", writer),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            if writer_error:
                with self.assertRaisesRegex(OSError, "synthetic writer failure"):
                    namespace["main"]()
            else:
                namespace["main"]()
        child.assert_called_once()
        self.assertTrue(writer.called, "synthetic writer boundary was not reached")
        return ledger

    def test_re_layers_main_cleans_owned_run_dir_on_writer_error(self):
        ledger = self.exercise_layer_main()
        self.assertTrue(ledger.paths, "owned-directory allocation was not exercised")
        self.assertEqual([p for p in ledger.paths if p.exists()], [],
                         "layer main leaked its owned run directory")

    def test_re_layers_main_preserves_user_keep_run_on_success_and_error(self):
        keep = self.root / "user-kept-run"
        keep.mkdir()
        sentinel = keep / "ownership-marker"
        sentinel.write_bytes(b"synthetic user-owned data")
        for writer_error in (False, True):
            with self.subTest(writer_error=writer_error):
                self.exercise_layer_main(keep, writer_error)
                self.assertTrue(keep.is_dir(), "user-owned run directory was removed")
                self.assertEqual(sentinel.read_bytes(), b"synthetic user-owned data")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--diagnostic-fixture"]:
        diagnostic_fixture(*sys.argv[2:])
    else:
        unittest.main()
