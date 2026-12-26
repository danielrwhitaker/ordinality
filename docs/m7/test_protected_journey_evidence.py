#!/usr/bin/env python3
"""Contract checks for the M7-3.1 protected-journey evidence helper."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

from docs.m7 import m7_wire as wire, protected_journey_evidence as evidence_helper

HELPER = HERE / "protected_journey_evidence.py"
V1_PROOF = ROOT / "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp"


def run_helper(*args: object, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        [sys.executable, str(HELPER), *[str(arg) for arg in args]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"helper failed ({result.returncode})\nstdout={result.stdout.decode()}\nstderr={result.stderr.decode()}"
        )
    return result


def run_helper_in_process(*args: object, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    argv = [str(arg) for arg in args]
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        try:
            rc = evidence_helper.main(argv)
        except SystemExit as exc:
            rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
    result = subprocess.CompletedProcess(
        [sys.executable, str(HELPER), *argv],
        rc,
        stdout_buf.getvalue().encode("utf-8"),
        stderr_buf.getvalue().encode("utf-8"),
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"helper failed ({result.returncode})\nstdout={result.stdout.decode()}\nstderr={result.stderr.decode()}"
        )
    return result


def make_epoch(
    root: Path,
    name: str,
    epoch: int,
    tree_size: int,
    prior: list[Path] | None = None,
    cuts: list[int] | None = None,
    *,
    in_process: bool = True,
) -> Path:
    evidence = root / f"{name}-git-evidence.bin"
    evidence.write_bytes(f"publication evidence {name}".encode())
    out = root / name
    args: list[object] = [
        "--v1-proof",
        V1_PROOF,
        "--git-evidence",
        evidence,
        "--output-dir",
        out,
        "--epoch",
        epoch,
        "--tree-size",
        tree_size,
    ]
    for cut in cuts or []:
        args.extend(["--cut-size", cut])
    for receipt in prior or []:
        args.extend(["--prior-receipt", receipt])
    runner = run_helper_in_process if in_process else run_helper
    runner(*args)
    return out


class ProtectedJourneyEvidenceTests(unittest.TestCase):
    _fixture_tempdir: tempfile.TemporaryDirectory[str]
    _fixture_root: Path
    base: Path
    donor: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._fixture_tempdir = tempfile.TemporaryDirectory()
        cls._fixture_root = Path(cls._fixture_tempdir.name)
        cls.base = make_epoch(cls._fixture_root, "base", 0, 1, in_process=True)
        cls.donor = make_epoch(
            cls._fixture_root,
            "donor",
            1,
            2,
            prior=[cls.base / "receipt.bin"],
            cuts=[1],
            in_process=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._fixture_tempdir.cleanup()

    def test_epoch_zero_closure_and_receipt_shape(self) -> None:
        out = self.base
        metadata = json.loads((out / "metadata.json").read_text())
        descriptor = wire.decode_evidence_descriptor((out / "descriptor.bin").read_bytes())
        request = wire.decode_witness_request((out / "request.bin").read_bytes())
        receipt = wire.decode_witness_receipt((out / "receipt.bin").read_bytes())
        self.assertEqual(0, descriptor["epoch"])
        self.assertEqual(0, request["roster"]["epoch"])
        self.assertEqual(request["digest"].hex(), metadata["requestDigest"])
        self.assertEqual(receipt["digest"].hex(), metadata["receiptDigest"])
        self.assertEqual(request["digest"], receipt["requestDigest"])
        self.assertEqual([], receipt["chainLinkEvidence"])
        kinds = {(entry["kind"], entry["index"]) for entry in descriptor["entries"]}
        self.assertIn((wire.EVIDENCE_KIND["request"], 0), kinds)
        self.assertIn((wire.EVIDENCE_KIND["receipt"], 0), kinds)
        self.assertIn((wire.EVIDENCE_KIND["git-mapping"], 0), kinds)
        self.assertTrue((out / "proof.ocp").read_bytes())

    def test_object_source_is_flattened_and_digest_checked(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = b"fanout object bytes"
            object_id = wire.sha384(payload).hex()
            fanout = root / "objects" / object_id[:2]
            fanout.mkdir(parents=True)
            (fanout / object_id[2:]).write_bytes(payload)
            evidence = root / "evidence.bin"
            evidence.write_bytes(b"git evidence")
            out = root / "out"
            run_helper_in_process(
                "--v1-proof", V1_PROOF,
                "--git-evidence", evidence,
                "--object-source", root / "objects",
                "--output-dir", out,
                "--epoch", 0,
                "--tree-size", 1,
            )
            self.assertEqual(payload, (out / "objects" / object_id).read_bytes())

            bad_root = root / "bad-objects" / object_id[:2]
            bad_root.mkdir(parents=True)
            (bad_root / object_id[2:]).write_bytes(b"corrupt")
            bad = run_helper_in_process(
                "--v1-proof", V1_PROOF,
                "--git-evidence", evidence,
                "--object-source", root / "bad-objects",
                "--output-dir", root / "bad-out",
                "--epoch", 0,
                "--tree-size", 1,
                check=False,
            )
            self.assertNotEqual(0, bad.returncode)
            self.assertIn(b"object digest mismatch", bad.stderr)

    def test_substituted_descriptor_has_coherent_outer_donor_pins(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "substituted"
            run_helper_in_process(
                "--substitute",
                "--v1-proof", V1_PROOF,
                "--base-descriptor", self.base / "descriptor.bin",
                "--base-reconciliation", self.base / "reconciliation.bin",
                "--donor-request", self.donor / "request.bin",
                "--donor-receipt", self.donor / "receipt.bin",
                "--source-objects", self.base / "objects",
                "--output-dir", output,
                "--git-evidence", self._fixture_root / "base-git-evidence.bin",
                "--epoch", 0,
                "--tree-size", 1,
            )
            descriptor = wire.decode_evidence_descriptor((output / "descriptor.bin").read_bytes())
            donor_request = wire.decode_witness_request((self.donor / "request.bin").read_bytes())
            donor_receipt = wire.decode_witness_receipt((self.donor / "receipt.bin").read_bytes())
            self.assertEqual(0, descriptor["epoch"])
            self.assertEqual(donor_request["digest"], descriptor["requestDigest"])
            self.assertEqual(donor_receipt["digest"], descriptor["receiptDigest"])
            self.assertTrue((output / "objects" / donor_request["digest"].hex()).is_file())
            self.assertTrue((output / "objects" / donor_receipt["digest"].hex()).is_file())

    def test_substitute_mode_requires_base_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = run_helper_in_process(
                "--substitute",
                "--v1-proof", V1_PROOF,
                "--base-descriptor", self.base / "descriptor.bin",
                "--donor-request", self.donor / "request.bin",
                "--donor-receipt", self.donor / "receipt.bin",
                "--source-objects", self.base / "objects",
                "--output-dir", root / "substituted",
                "--git-evidence", self._fixture_root / "base-git-evidence.bin",
                "--epoch", 0,
                "--tree-size", 1,
                check=False,
            )
            self.assertNotEqual(0, result.returncode)
            self.assertIn(b"base reconciliation", result.stderr)

    def test_cli_entrypoint_smoke(self) -> None:
        result = run_helper("--help")
        self.assertEqual(0, result.returncode)
        self.assertIn(b"--v1-proof", result.stdout)


if __name__ == "__main__":
    unittest.main()
