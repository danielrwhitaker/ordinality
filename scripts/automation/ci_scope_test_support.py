import ast
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

try:
    from scripts.automation.ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from scripts.automation.ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from scripts.automation.ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from scripts.automation.harness_helpers import git as _harness_git, write_executable
except ModuleNotFoundError:
    from ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from harness_helpers import git as _harness_git, write_executable
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
# Resolve bash through PATH: on Windows a bare "bash" resolves to System32 (WSL), which cannot read C:/ paths.
BASH = shutil.which("bash") or "bash"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CODEQL_WORKFLOW = ROOT / ".github" / "workflows" / "codeql.yml"
CODEQL_CONFIG = ROOT / ".github" / "codeql" / "codeql-config.yml"
ZERO_OID = "0" * 40


def _load_ci_scope_graph_module() -> Any:
    spec = importlib.util.spec_from_file_location("ci_scope_graph", GRAPH_HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_CLASSIFY_WORKER_SCRIPT = (
    'source "$1"\n'
    "while IFS=' ' read -r _req_mode _req_n; do\n"
    '  _req_n="${_req_n%$\'\\r\'}"\n'
    '  mode="$_req_mode"; _input=""; _i=0\n'
    '  while (( _i < _req_n )); do IFS= read -r _line; _line="${_line%$\'\\r\'}"; (( _i == 0 )) && _input="$_line" || _input+=$'"'"'\\n'"'"'"$_line"; _i=$(( _i + 1 )); done\n'
    '  classify_paths "$_input"\n'
    '  printf "rust=%s\\nlinux_rust=%s\\nwindows_rust=%s\\nmacos_rust=%s\\nmacos_specific=%s\\nstatic_scripts=%s\\nconformance_static=%s\\ndocs_static=%s\\nprototype_browser=%s\\nbinary_replay=%s\\ndeps=%s\\nactions=%s\\naction_pins=%s\\nautomation=%s\\nm8_lab=%s\\ncache_pruning=%s\\nsign_action=%s\\nverify_proof_action=%s\\nsentry_sidecar=%s\\npulumi=%s\\ntier=%s\\naffected_crates=%s\\n__END__\\n" '
    '"$rust" "$linux_rust" "$windows_rust" "$macos_rust" "$macos_specific" "$static_scripts" "$conformance_static" "$docs_static" "$prototype_browser" "$binary_replay" "$deps" "$actions" "$action_pins" "$automation" "$m8_lab" "$cache_pruning" "$sign_action" "$verify_proof_action" "$sentry_sidecar" "$pulumi" "$tier" "$affected_crates"\n'
    "done\n"
)


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    if env is None and args == ("rev-parse", "HEAD"):
        head_file = repo / ".git" / "HEAD"
        if head_file.is_file():
            head_text = head_file.read_text(encoding="utf-8").strip()
            if head_text.startswith("ref: "):
                ref_file = repo / ".git" / head_text[5:].strip()
                if ref_file.is_file():
                    return ref_file.read_text(encoding="utf-8").strip()
            elif len(head_text) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in head_text):
                return head_text
    return _harness_git(repo, *args, env=env)


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def expected_check_outputs(
    rust: bool,
    actions: bool,
    *,
    linux_rust: bool | None = None,
    windows_rust: bool | None = None,
    cache_pruning: bool = False,
    sign_action: bool | None = None,
    fault: bool | None = None,
    no_default: bool | None = None,
    e5: bool | None = None,
    doctest: bool | None = None,
) -> dict[str, str]:
    linux_rust = rust if linux_rust is None else linux_rust
    windows_rust = rust if windows_rust is None else windows_rust
    sign_action = actions if sign_action is None else sign_action
    if not rust:
        fault = False if fault is None else fault
        no_default = False if no_default is None else no_default
        e5 = False if e5 is None else e5
        doctest = False if doctest is None else doctest
    else:
        fault = True if fault is None else fault
        no_default = True if no_default is None else no_default
        e5 = True if e5 is None else e5
        doctest = True if doctest is None else doctest
    linux_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultBackend", no_default),
            ("FaultInjection", fault),
        )
        if enabled
    ]
    windows_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultTests", no_default),
            ("FaultTests", fault),
        )
        if enabled
    ]
    return {
        "rust": "true" if rust else "false",
        "linux_rust": "true" if linux_rust else "false",
        "windows_rust": "true" if windows_rust else "false",
        "actions": "true" if actions else "false",
        "cache_pruning": "true" if cache_pruning else "false",
        "sign_action": "true" if sign_action else "false",
        "fault": "true" if fault else "false",
        "no_default": "true" if no_default else "false",
        "e5": "true" if e5 else "false",
        "doctest": "true" if doctest else "false",
        "linux_secondary_lanes": json.dumps(linux_lanes, separators=(",", ":")),
        "windows_secondary_lanes": json.dumps(windows_lanes, separators=(",", ":")),
    }



@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTestBase(unittest.TestCase):
    _template_tmp: tempfile.TemporaryDirectory[str]
    _template_repo: Path
    _template_head_sha: str
    _workspace_template_repo: Path
    _workspace_base_sha: str
    _workspace_pr_shas: dict[str, str]
    _ci_scope_graph: Any
    _workspace_graph: Any
    _classify_worker: subprocess.Popen[bytes]

    def _extract_check_workflow_job_body(self, workflow_text: str, job_name: str) -> str:
        match = re.search(
            rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
        assert match is not None
        return match.group(1)

    @classmethod
    def setUpClass(cls) -> None:
        cls._ci_scope_graph = _load_ci_scope_graph_module()
        cls._workspace_graph = cls._ci_scope_graph.load_workspace_graph(ROOT)
        cls._referenced_repo_paths_cache: dict[Path, frozenset[str]] = {}
        cls._classify_worker = subprocess.Popen(
            [BASH, "-euo", "pipefail", "-c", _CLASSIFY_WORKER_SCRIPT, "--", SCRIPT.as_posix()],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        cls._template_tmp = tempfile.TemporaryDirectory()
        cls._template_repo = Path(cls._template_tmp.name) / "repo"
        cls._template_repo.mkdir()
        git(cls._template_repo, "init")
        (cls._template_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        with (cls._template_repo / ".git" / "config").open("a", encoding="utf-8") as cfg:
            cfg.write(
                "\n[user]\n\tname = Scope Test\n\temail = scope-test@example.invalid\n"
                "[commit]\n\tgpgsign = false\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n"
            )
        (cls._template_repo / "README.md").write_text("init\n", encoding="utf-8")
        git(cls._template_repo, "add", "README.md")
        git(cls._template_repo, "commit", "-m", "initial")
        cls._template_head_sha = git(cls._template_repo, "rev-parse", "HEAD")

        # Read-only workspace git fixture with representative PR commits initialized once per class.
        ws_repo = Path(cls._template_tmp.name) / "workspace_repo"
        cls._workspace_template_repo = ws_repo
        shutil.copytree(cls._template_repo, ws_repo, ignore=shutil.ignore_patterns("*.lock"))
        root_cargo = ROOT.joinpath("Cargo.toml").read_text(encoding="utf-8")
        (ws_repo / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
            dest_dir = ws_repo / manifest.parent.relative_to(ROOT)
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, dest_dir / "Cargo.toml")
            if (manifest.parent / "src" / "lib.rs").is_file():
                (dest_dir / "src").mkdir(parents=True, exist_ok=True)
                (dest_dir / "src" / "lib.rs").write_text("// stub\n", encoding="utf-8")
        git(ws_repo, "add", "Cargo.toml", "crates")
        git(ws_repo, "commit", "-m", "workspace manifests")
        cls._workspace_base_sha = git(ws_repo, "rev-parse", "HEAD")

        cls._workspace_pr_shas = {}
        pr_fixtures: tuple[tuple[str, dict[str, str]], ...] = (
            ("sim_tests_only", {"crates/pqvcs-server-sim/tests/pr545.rs": "// change sim_tests_only\n"}),
            ("sim_tests_plus_ci_scope_fails_closed", {"crates/pqvcs-server-sim/tests/pr545.rs": "// fc\n", "scripts/ci-scope.sh": "# fc\n"}),
            ("root_cargo_toml", {"Cargo.toml": root_cargo + "\n# touch\n"}),
            ("static_only", {"scripts/check_fmt.py": "# static script edit\n"}),
            ("static_plus_crate", {"scripts/check_fmt.py": "# static script edit\n", "crates/pqvcs-bench/src/lib.rs": "// bench\n"}),
            ("sidecar_cargo", {"sidecars/sentry-telemetry/Cargo.toml": '[package]\nname = "sentry-telemetry"\n'}),
        )
        for label, files in pr_fixtures:
            git(ws_repo, "checkout", "-B", f"pr-{label}", cls._workspace_base_sha)
            for rel_path, content in files.items():
                target = ws_repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            git(ws_repo, "add", *files.keys())
            git(ws_repo, "commit", "-m", label)
            cls._workspace_pr_shas[label] = git(ws_repo, "rev-parse", "HEAD")
        git(ws_repo, "checkout", "main")

    @classmethod
    def tearDownClass(cls) -> None:
        worker = getattr(cls, "_classify_worker", None)
        if worker is not None:
            if worker.stdin is not None:
                worker.stdin.close()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
            for stream in (worker.stdout, worker.stderr):
                if stream is not None:
                    stream.close()
        cls._template_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def classify_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("fault", "no_default", "e5", "doctest")}

    def evaluate_check_pr_in_process(self, rel_paths: list[str]) -> dict[str, str]:
        s = self.run_classify_stdin("\n".join(rel_paths) + "\n", mode="check", include_metadata=True)
        deps_on = s["deps"] == "true"
        gha_rust = s["rust"] == "true" or deps_on
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, rel_paths) if gha_rust else {"fault": False, "no_default": False, "e5": False, "doctest": False}
        return expected_check_outputs(
            gha_rust, s["actions"] == "true",
            linux_rust=True if deps_on else s["linux_rust"] == "true",
            windows_rust=True if deps_on else s["windows_rust"] == "true",
            cache_pruning=s["cache_pruning"] == "true", sign_action=s["sign_action"] == "true",
            fault=lanes["fault"], no_default=lanes["no_default"], e5=lanes["e5"], doctest=lanes["doctest"],
        )

    def run_gate_script_cases(
        self, gate_script: str, cases: list[tuple[str, dict[str, str], int, str | None]],
        *, base_env: dict[str, str] | None = None, use_github_output: bool = True, subtest_key: str = "case",
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            gate_file = tp / "gate.sh"
            gate_file.write_text(gate_script + "\n", encoding="utf-8")
            driver = ["set +e"]
            for i, (_lbl, env_ov, _rc, _ver) in enumerate(cases):
                env = dict(base_env or {}, **env_ov)
                if use_github_output:
                    (tp / f"{i}.gh").write_text("", encoding="utf-8")
                    env["GITHUB_OUTPUT"] = str(tp / f"{i}.gh")
                exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
                driver.append(
                    f"( set -e; export {exports}; source {shlex.quote(str(gate_file))} ) >{shlex.quote(str(tp / f'{i}.out'))} 2>{shlex.quote(str(tp / f'{i}.err'))}\n"
                    f"printf '%s\\n' \"$?\" >{shlex.quote(str(tp / f'{i}.rc'))}"
                )
            (tp / "driver.sh").write_text("\n".join(driver) + "\n", encoding="utf-8")
            subprocess.run([BASH, str(tp / "driver.sh")], check=True, capture_output=True, text=True)
            for i, (label, _env_ov, expected_rc, expected_verify) in enumerate(cases):
                with self.subTest(**{subtest_key: label}):
                    rc = int((tp / f"{i}.rc").read_text(encoding="utf-8").strip())
                    out_s = (tp / f"{i}.out").read_text(encoding="utf-8")
                    err_s = (tp / f"{i}.err").read_text(encoding="utf-8")
                    self.assertEqual(rc, expected_rc, f"{label}: stdout={out_s!r} stderr={err_s!r}")
                    if use_github_output:
                        gh_txt = (tp / f"{i}.gh").read_text(encoding="utf-8").strip()
                        self.assertEqual(gh_txt, "" if expected_verify is None else expected_verify)

    def run_classify_stdin(
        self, paths: str, mode: str | None = None, include_metadata: bool = False, *, use_subprocess: bool = False,
    ) -> dict[str, str]:
        if use_subprocess:
            cmd = [BASH, SCRIPT.as_posix(), *(["--mode", mode] if mode is not None else []), "--classify-stdin"]
            parsed = parse_kv(subprocess.run(cmd, input=paths, capture_output=True, text=True, check=True).stdout)
        else:
            lines = paths.splitlines()
            w = self._classify_worker
            assert w.stdin is not None and w.stdout is not None
            payload = f"{mode or 'check'} {len(lines)}\n" + "".join(f"{ln}\n" for ln in lines)
            w.stdin.write(payload.encode("utf-8"))
            w.stdin.flush()
            out_lines: list[str] = []
            while (raw_ln := w.stdout.readline()) and raw_ln.decode("utf-8", errors="replace").rstrip("\r\n") != "__END__":
                out_lines.append(raw_ln.decode("utf-8", errors="replace"))
            if not raw_ln:
                err_txt = w.stderr.read().decode("utf-8", errors="replace") if w.stderr else ""
                raise RuntimeError(f"classify worker exited unexpectedly: {err_txt}")
            parsed = parse_kv("".join(out_lines))
        if include_metadata:
            return parsed
        return {k: v for k, v in parsed.items() if k in {"rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action"}}

    def run_gha_mode(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
        mode: str = "codeql",
        include_metadata: bool = False,
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        env.update(env_overrides)
        result = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--mode", mode],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = parse_kv(output_file.read_text(encoding="utf-8"))
        if include_metadata:
            return parsed
        return {
            key: value
            for key, value in parsed.items()
            if key
            in {
                "rust",
                "linux_rust",
                "windows_rust",
                "deps",
                "actions",
                "action_pins",
                "cache_pruning",
                "sign_action",
                "fault",
                "no_default",
                "e5",
                "doctest",
                "linux_secondary_lanes",
                "windows_secondary_lanes",
            }
        }

    def init_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        shutil.copytree(self._template_repo, repo)
        return repo, self._template_head_sha

    def install_gh_json_stub(self) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / f"gh_bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        config_path = bin_dir / "config.json"
        log_path = bin_dir / "calls.log"
        jq_bin = shutil.which("jq")
        if jq_bin and shutil.which("sh"):
            write_executable(
                bin_dir / "gh",
                f"""#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "api" ]; then
    exit 2
fi
endpoint="$2"
shift 2
jq_expr=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--jq" ] && [ "$#" -ge 2 ]; then
        jq_expr="$2"
        shift 2
    else
        shift
    fi
done
if [ -n "${{GH_API_LOG:-}}" ]; then
    printf '%s\\n' "$endpoint" >> "$GH_API_LOG"
fi
entry_json="$("{jq_bin}" -c --arg ep "$endpoint" '(to_entries | map(select(.key as $k | $ep | startswith($k))) | .[0].value) // null' "$GH_API_CONFIG")"
if [ "$entry_json" = "null" ] || [ -z "$entry_json" ]; then
    exit 1
fi
case "$entry_json" in
    *'"exit_code"'*)
        exit_code="$(printf '%s' "$entry_json" | "{jq_bin}" -r '.exit_code // 0')"
        if [ "$exit_code" != "0" ]; then
            exit "$exit_code"
        fi
        ;;
esac
if [ -n "$jq_expr" ]; then
    printf '%s' "$entry_json" | "{jq_bin}" -r "(.json // {{}}) | ($jq_expr)"
else
    printf '%s' "$entry_json" | "{jq_bin}" -r '.json // {{}}'
fi
""",
            )
            return bin_dir, config_path, log_path

        stub_py = bin_dir / "gh_stub.py"
        stub_py.write_text(
            """import json
import os
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
log_path = os.environ.get("GH_API_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(endpoint + "\\n")

with open(os.environ["GH_API_CONFIG"], "r", encoding="utf-8") as handle:
    config = json.load(handle)

entry = None
for key, value in config.items():
    if endpoint.startswith(key):
        entry = value
        break

if entry is None:
    sys.exit(1)

exit_code = entry.get("exit_code", 0)
if exit_code != 0:
    sys.exit(exit_code)

payload = entry.get("json", {})
if "workflow_runs" in payload:
    run_id = os.environ.get("CURRENT_RUN_ID", "")
    eligible = [
        run
        for run in (payload.get("workflow_runs") or [])
        if run.get("event") != "pull_request"
        and str(run.get("id", "")) != run_id
        and run.get("head_sha")
    ]
    latest = eligible[0] if eligible else {}
    green = next((r["head_sha"] for r in eligible if r.get("conclusion") == "success"), "")
    sys.stdout.write(
        f"{latest.get('id', '')}|{latest.get('conclusion') or ''}|{latest.get('head_sha') or ''}|{green}\\n"
    )
elif "jobs" in payload:
    jobs = payload.get("jobs") or []
    total_count = payload.get("total_count", len(jobs))
    if not jobs or len(jobs) < total_count:
        sys.stdout.write("__TRUNCATED_OR_EMPTY__\\n")
    else:
        for job in jobs:
            if (job.get("status") or "") != "completed" or job.get("conclusion") not in ("success", "skipped", "neutral"):
                sys.stdout.write(f"{job.get('name') or ''}\\n")
elif "files" in payload:
    if endpoint.startswith("repos/") and "/compare/" in endpoint:
        if os.environ.get("EVENT_NAME") == "push" and payload.get("status") != "ahead":
            sys.exit(0)
        for item in payload.get("files") or []:
            sys.stdout.write(
                f"{item.get('filename') or ''}\\t{item.get('previous_filename') or ''}\\n"
            )
""",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
        )
        return bin_dir, config_path, log_path

    def init_workspace_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / f"workspace_repo_{len(list(self.tmp_root.iterdir()))}"
        shutil.copytree(self._workspace_template_repo, repo)
        return repo, self._workspace_base_sha


def static_scripts_windows_gate_cases() -> tuple[tuple[str, dict[str, str], int], ...]:
    return (
        (
            "static_scripts_only_with_windows_static_success_passes",
            {
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_WINDOWS_RUST": "false",
                "SCOPE_STATIC_SCRIPTS": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "WINDOWS_SECONDARY_LANES": "[]",
                "WINDOWS_BUILD_RESULT": "skipped",
                "WINDOWS_STATIC_RESULT": "success",
                "WINDOWS_SECONDARY_RESULT": "skipped",
                "WINDOWS_SHARD_RESULT": "skipped",
            },
            0,
        ),
        (
            "static_scripts_only_with_windows_static_skipped_passes",
            {
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_WINDOWS_RUST": "false",
                "SCOPE_STATIC_SCRIPTS": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "WINDOWS_SECONDARY_LANES": "[]",
                "WINDOWS_BUILD_RESULT": "skipped",
                "WINDOWS_STATIC_RESULT": "skipped",
                "WINDOWS_SECONDARY_RESULT": "skipped",
                "WINDOWS_SHARD_RESULT": "skipped",
            },
            0,
        ),
        (
            "static_scripts_only_with_windows_static_failure_fails",
            {
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_WINDOWS_RUST": "false",
                "SCOPE_STATIC_SCRIPTS": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "WINDOWS_SECONDARY_LANES": "[]",
                "WINDOWS_BUILD_RESULT": "skipped",
                "WINDOWS_STATIC_RESULT": "failure",
                "WINDOWS_SECONDARY_RESULT": "skipped",
                "WINDOWS_SHARD_RESULT": "skipped",
            },
            1,
        ),
    )


def assert_setup_rust_toolchain_action_unified_bash_contract(
    test_case: unittest.TestCase, action_text: str
) -> None:
    test_case.assertNotIn("shell: pwsh", action_text)

    steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
    steps_by_name = {block.splitlines()[0].split("- name: ", 1)[1].strip(): block for block in steps[1:]}
    test_case.assertEqual(
        list(steps_by_name.keys()),
        [
            "Resolve pinned Rust toolchain cache path",
            "Restore pinned Rust toolchain cache",
            "Install pinned Rust toolchain",
            "Save pinned Rust toolchain cache",
        ],
    )

    resolve_step = steps_by_name["Resolve pinned Rust toolchain cache path"]
    test_case.assertNotIn("runner.os", resolve_step)
    for token in (
        "id: rust_toolchain", "if: runner.environment == 'github-hosted'", "shell: bash",
        "RUSTUP_HOME", "USERPROFILE", "settings.toml", "default_host_triple", "RUNNER_OS", "RUNNER_ARCH",
        "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin",
        "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
        "RUNNER_TEMP", "rustc -vV", "cygpath -w", "GITHUB_OUTPUT",
    ):
        test_case.assertIn(token, resolve_step)
    test_case.assertLess(resolve_step.index("default_host_triple"), resolve_step.index("x86_64-pc-windows-msvc"))
    test_case.assertLess(resolve_step.index("x86_64-pc-windows-msvc"), resolve_step.index("rustc -vV"))

    cache_expr = "steps.rust_toolchain.outputs.toolchain_dir"
    restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
    test_case.assertIn(f"{cache_expr} != ''", restore_step)
    test_case.assertIn(f"path: ${{{{ {cache_expr} }}}}", restore_step)
    test_case.assertIn("key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}", restore_step)

    save_step = steps_by_name["Save pinned Rust toolchain cache"]
    test_case.assertIn(f"{cache_expr} != ''", save_step)
    test_case.assertIn(f"path: ${{{{ {cache_expr} }}}}", save_step)

    install_step = steps_by_name["Install pinned Rust toolchain"]
    for forbidden in ("if:", "runner.os", "runner.environment"):
        test_case.assertNotIn(forbidden, install_step)
    for token in ("shell: bash", 'rustc_version="$(rustc --version 2>/dev/null)"', "else", "rustup toolchain install", "cargo --version"):
        test_case.assertIn(token, install_step)
    test_case.assertLess(install_step.index('rustc_version="$(rustc --version 2>/dev/null)"'), install_step.index("else"))
    test_case.assertLess(install_step.index("else"), install_step.index("rustup toolchain install"))
