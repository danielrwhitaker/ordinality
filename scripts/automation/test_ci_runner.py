import datetime
import importlib.util
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation.harness_helpers import write_executable
except ModuleNotFoundError:
    from harness_helpers import write_executable

ROOT = Path(__file__).resolve().parents[2]
SCCACHE_PROBE = ROOT / "scripts" / "sccache-probe.sh"
RUNNER_STALENESS = ROOT / "scripts" / "ci-runner" / "runner_staleness.py"
CONTAINERFILE = ROOT / "scripts" / "ci-runner" / "Containerfile"
DOCKERFILE = ROOT / "Dockerfile"
RUN_SH = ROOT / "scripts" / "ci-runner" / "run.sh"
ENTRYPOINT_SH = ROOT / "scripts" / "ci-runner" / "entrypoint.sh"
WARM_CACHE_SH = ROOT / "scripts" / "ci-runner" / "warm-cache.sh"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
FROM_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


@unittest.skipUnless(shutil.which("bash"), "sccache-probe.sh tests need bash")
class SccacheProbeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_probe(
        self,
        stats_payload: str | None,
        *,
        stats_exit: int = 0,
        start_server_exit: int = 0,
        include_jq: bool = True,
        include_python3: bool = True,
        sccache_present: bool = True,
        cc_present: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], subprocess.CompletedProcess[str]]:
        bin_dir = self.tmp_root / f"bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        # Git Bash resolves a Windows-path shebang poorly; use its own /usr/bin/bash.
        bash_bin = "/usr/bin/bash" if os.name == "nt" else shutil.which("bash")

        if cc_present:
            write_executable(bin_dir / "cc", f"#!{bash_bin}\nexit 0\n")

        if sccache_present:
            payload_file = bin_dir / "stats.json"
            if stats_payload is not None:
                payload_file.write_text(stats_payload, encoding="utf-8")
            write_executable(
                bin_dir / "sccache",
                f"""#!{bash_bin}
if [[ "${{1:-}}" == "--show-stats" ]]; then
    if [[ -f "{payload_file}" ]]; then
        printf '%s\\n' "$(<"{payload_file}")"
    fi
    exit {stats_exit}
elif [[ "${{1:-}}" == "--start-server" ]]; then
    exit {start_server_exit}
fi
exit 0
""",
            )

        # Windows cannot run extensionless symlinks (and WinGet's jq is an app-link),
        # so copy the resolved real binary as <name>.exe there.
        for enabled, name, source in (
            (include_jq and shutil.which("jq"), "jq", shutil.which("jq")),
            (include_python3, "python3", sys.executable),
        ):
            if not enabled:
                continue
            if os.name == "nt" and name == "jq":
                shutil.copy(os.path.realpath(source), bin_dir / "jq.exe")
            elif os.name == "nt":
                # python.exe needs its DLLs beside it, so a copy would not run: use a shim.
                write_executable(bin_dir / name, f'#!/usr/bin/bash\nexec "{Path(source).as_posix()}" "$@"\n')
            else:
                os.symlink(source, bin_dir / name)

        # Keep PATH minimal so we can reliably test jq-absent and python3-fallback paths.
        github_env = bin_dir / "github_env"
        github_output = bin_dir / "github_output"
        github_env.write_text("", encoding="utf-8")
        github_output.write_text("", encoding="utf-8")
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.tmp_root),
            "GITHUB_ENV": str(github_env),
            "GITHUB_OUTPUT": str(github_output),
        }
        if extra_env:
            env.update(extra_env)

        result = subprocess.run([shutil.which("bash"), str(SCCACHE_PROBE)], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return (
            parse_kv(github_env.read_text(encoding="utf-8")),
            parse_kv(github_output.read_text(encoding="utf-8")),
            result,
        )

    @unittest.skipUnless(shutil.which("jq"), "requires jq")
    def test_compact_json_with_jq_enables_sccache(self) -> None:
        gh_env, gh_out, _ = self.run_probe(
            '{"effective_cache_mode":"Local","stats":{"compile_requests":0}}\n',
            include_jq=True, include_python3=False, extra_env={"SCCACHE_DIR": "/tmp/sccache"},
        )
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(gh_env.get("CC"), "sccache cc")
        self.assertEqual(gh_env.get("AWS_LC_SYS_CC"), "sccache cc")

    @unittest.skipUnless(shutil.which("jq"), "requires jq")
    def test_pretty_printed_json_with_jq_enables_sccache(self) -> None:
        pretty = '{\n  "stats": {\n    "compile_requests": 0\n  },\n  "effective_cache_mode": "Local"\n}\n'
        gh_env, gh_out, _ = self.run_probe(pretty, include_jq=True, include_python3=False)
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(gh_env.get("CC"), "sccache cc")
        self.assertEqual(gh_env.get("AWS_LC_SYS_CC"), "sccache cc")

    def test_pretty_printed_json_python3_fallback_when_jq_absent(self) -> None:
        gh_env, gh_out, _ = self.run_probe('{\n  "effective_cache_mode" :  "Local"\n}\n', include_jq=False, include_python3=True)
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(gh_env.get("CC"), "sccache cc")
        self.assertEqual(gh_env.get("AWS_LC_SYS_CC"), "sccache cc")

    def test_live_sccache_cc_wrapping_modes(self) -> None:
        cases = (
            ("remote_backend", '{"effective_cache_mode":"Redis"}\n', True, None, "sccache cc", "sccache cc"),
            ("missing_cc", '{"effective_cache_mode":"Local"}\n', False, None, None, None),
            ("custom_cc", '{"effective_cache_mode":"Local"}\n', True, {"CC": "clang"}, None, "sccache clang"),
            ("prewrapped_cc", '{"effective_cache_mode":"Local"}\n', True, {"CC": "sccache gcc"}, None, "sccache gcc"),
            ("explicit_aws_lc_cc", '{"effective_cache_mode":"Local"}\n', True, {"AWS_LC_SYS_CC": "clang"}, "sccache cc", None),
            ("empty_aws_lc_cc_optout", '{"effective_cache_mode":"Local"}\n', True, {"AWS_LC_SYS_CC": ""}, "sccache cc", None),
        )
        for label, payload, cc_present, extra_env, expected_cc, expected_aws_lc_cc in cases:
            with self.subTest(case=label):
                gh_env, gh_out, _ = self.run_probe(
                    payload, include_jq=True, include_python3=True, cc_present=cc_present, extra_env=extra_env
                )
                self.assertEqual(gh_out.get("enabled"), "true")
                self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")
                self.assertEqual(gh_env.get("CC"), expected_cc)
                self.assertEqual(gh_env.get("AWS_LC_SYS_CC"), expected_aws_lc_cc)

    def test_null_or_empty_mode_disables_and_clears_wrappers(self) -> None:
        for payload in ('{"effective_cache_mode":null}\n', '{"effective_cache_mode":""}\n', '{"effective_cache_mode":123}\n', '{}\n', '[]\n', 'not-json\n', ''):
            for include_jq, include_py in ((True, False), (False, True)):
                if include_jq and not shutil.which("jq"):
                    continue
                with self.subTest(payload=payload, jq=include_jq, py=include_py):
                    gh_env, gh_out, _ = self.run_probe(payload, include_jq=include_jq, include_python3=include_py)
                    self.assertEqual(gh_out.get("enabled"), "false")
                    self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
                    self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
                    self.assertNotIn("CC", gh_env)
                    self.assertNotIn("AWS_LC_SYS_CC", gh_env)

    def test_missing_sccache_disables_and_clears_wrappers(self) -> None:
        gh_env, gh_out, _ = self.run_probe(None, sccache_present=False)
        self.assertEqual(gh_out.get("enabled"), "false")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
        self.assertNotIn("CC", gh_env)
        self.assertNotIn("AWS_LC_SYS_CC", gh_env)

    def test_fallback_clears_sccache_cc_and_preserves_custom_cc(self) -> None:
        for cc_val in ("sccache cc", "/usr/local/bin/sccache cc", "sccache", "/opt/bin/sccache", "  sccache gcc"):
            for sccache_present, payload in ((True, '{"effective_cache_mode":null}\n'), (False, None)):
                with self.subTest(clear_cc=cc_val, sccache_present=sccache_present):
                    gh_env, gh_out, _ = self.run_probe(
                        payload,
                        include_jq=True,
                        include_python3=True,
                        sccache_present=sccache_present,
                        extra_env={"CC": cc_val, "AWS_LC_SYS_CC": cc_val},
                    )
                    self.assertEqual(gh_out.get("enabled"), "false")
                    self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
                    self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
                    self.assertEqual(gh_env.get("CC"), "")
                    self.assertEqual(gh_env.get("AWS_LC_SYS_CC"), "")
        for cc_val in ("clang", "/usr/bin/clang", "ccache gcc", "clang -I/tmp/sccache"):
            with self.subTest(preserve_cc=cc_val):
                gh_env, gh_out, _ = self.run_probe(
                    '{"effective_cache_mode":null}\n',
                    include_jq=True,
                    include_python3=True,
                    extra_env={"CC": cc_val, "AWS_LC_SYS_CC": cc_val},
                )
                self.assertEqual(gh_out.get("enabled"), "false")
                self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
                self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
                self.assertNotIn("CC", gh_env)
                self.assertNotIn("AWS_LC_SYS_CC", gh_env)


@unittest.skipUnless(shutil.which("bash"), "warm-cache.sh tests need bash")
class WarmCacheScriptTest(unittest.TestCase):
    def test_warm_cache_invokes_all_linux_ci_lane_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            fake_home, fake_bin = tmp_root / "home", tmp_root / "bin"
            fake_bin.mkdir()
            log_file, env_log = tmp_root / "commands.log", tmp_root / "env.log"

            # Build a tiny tar stream containing a mock scripts/check.sh.
            src_dir = tmp_root / "src"
            (src_dir / "scripts").mkdir(parents=True)
            write_executable(
                src_dir / "scripts" / "check.sh",
                f'#!/usr/bin/env bash\necho "check.sh $*" >> "{log_file}"\necho "check.sh DEV=${{CARGO_PROFILE_DEV_DEBUG:-}} TEST=${{CARGO_PROFILE_TEST_DEBUG:-}}" >> "{env_log}"\n',
            )
            tar_path = tmp_root / "repo.tar"
            with tarfile.open(tar_path, "w") as tf:
                tf.add(src_dir / "scripts" / "check.sh", arcname="scripts/check.sh")

            write_executable(fake_bin / "sccache", f'#!/usr/bin/env bash\necho "sccache $*" >> "{log_file}"\n')
            write_executable(
                fake_bin / "cargo",
                f'#!/usr/bin/env bash\necho "cargo $*" >> "{log_file}"\necho "cargo DEV=${{CARGO_PROFILE_DEV_DEBUG:-}} TEST=${{CARGO_PROFILE_TEST_DEBUG:-}}" >> "{env_log}"\n',
            )

            # Rewrite /home/runner/work to a writable temp path via a patched copy for the test.
            patched = tmp_root / "warm-cache.sh"
            patched.write_text(
                WARM_CACHE_SH.read_text(encoding="utf-8").replace("/home/runner/work", (fake_home / "work").as_posix()),
                encoding="utf-8",
            )
            patched.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
            env["SCCACHE_DIR"] = str(tmp_root / "sccache")
            with open(tar_path, "rb") as stdin_handle:
                result = subprocess.run([shutil.which("bash"), patched.as_posix(), "ordinality"], stdin=stdin_handle, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))

            commands = log_file.read_text(encoding="utf-8").splitlines()
            for expected in (
                "check.sh --compile-only",
                "cargo build --locked -p pqvcs-e5-test-adapter",
                "cargo build --locked -p pqvcs-feature-qualification-adapter",
                "cargo build --locked -p pqvcs-sign",
                "cargo build --locked -p pqvcs-cli --bin ord",
                "cargo nextest run --locked --no-run --profile ci -p pqvcs-cli-fault-tests --features fault-injection --test fault_integration",
            ):
                self.assertIn(expected, commands)
            self.assertNotIn(
                "cargo test --locked --no-run -p pqvcs-hosted-client --lib",
                commands,
            )

            env_lines = env_log.read_text(encoding="utf-8").splitlines()
            self.assertTrue(env_lines and all("DEV=0 TEST=0" in line for line in env_lines), env_lines)

    def test_containerfile_keeps_warm_cache_root_owned(self) -> None:
        text = CONTAINERFILE.read_text(encoding="utf-8")
        copy_idx = text.index("COPY --chmod=0755 warm-cache.sh /usr/local/lib/ord-ci/")
        user_idx = text.index("USER runner")
        self.assertLess(copy_idx, user_idx)


@unittest.skipUnless(
    shutil.which("bash") and shutil.which("flock") and shutil.which("git"),
    "run.sh tests need bash, flock, and git",
)
class CiRunnerCoordinationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.bin_dir = self.tmp_root / "bin"
        self.bin_dir.mkdir()
        self.cache_dir = self.tmp_root / "cache"
        self.state_dir = self.tmp_root / "state"
        self.state_dir.mkdir()
        self.podman_log = self.state_dir / "podman.log"
        self.remote_sha_file = self.state_dir / "remote_sha"
        self.remote_sha_file.write_text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8")
        self.top_output_file = self.state_dir / "podman_top"
        self.top_output_file.write_text("COMMAND\nRunner.Listener\nRunner.Worker\n", encoding="utf-8")
        self.container_sleep_file = self.state_dir / "container_sleep"
        self.container_sleep_file.write_text("0\n", encoding="utf-8")
        self.warm_delay_file = self.state_dir / "warm_delay"
        self.warm_delay_file.write_text("0\n", encoding="utf-8")

        self._install_shims()

    def _install_shims(self) -> None:
        real_git = shutil.which("git")
        # Fake git intercepts ls-remote and bare clone against github.com, delegating everything else.
        write_executable(
            self.bin_dir / "git",
            f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "ls-remote" ]]; then
    sha="$(cat "{self.remote_sha_file}")"
    printf '%s\\trefs/heads/main\\n' "$sha"
    exit 0
fi
if [[ "${{1:-}}" == "clone" ]]; then
    dest="${{@: -1}}"
    mkdir -p "$dest"
    "{real_git}" init --bare -q "$dest"
    sha="$(cat "{self.remote_sha_file}")"
    printf '%s\\n' "$sha" > "$dest/FAKE_MAIN_SHA"
    exit 0
fi
if [[ "${{1:-}}" == "-C" && "${{3:-}}" == "rev-parse" && -f "${{2:-}}/FAKE_MAIN_SHA" ]]; then
    cat "${{2}}/FAKE_MAIN_SHA"
    exit 0
fi
if [[ "${{1:-}}" == "-C" && "${{3:-}}" == "archive" && -f "${{2:-}}/FAKE_MAIN_SHA" ]]; then
    printf 'fake-tar-payload'
    exit 0
fi
exec "{real_git}" "$@"
""",
        )

        # Fake gh returns private repo visibility, disabled fork PRs, and a test token.
        write_executable(
            self.bin_dir / "gh",
            """#!/usr/bin/env bash
case "$*" in
  *"--jq .visibility"*) echo "private" ;;
  *"fork-pr-workflows-private-repos"*) echo "false" ;;
  *"registration-token"*) echo "FAKE_RUNNER_TOKEN" ;;
  *) echo "{}" ;;
esac
""",
        )

        # Fake podman logs invocations, supports image exists, top, stop, and run.
        write_executable(
            self.bin_dir / "podman",
            f"""#!/usr/bin/env bash
set -euo pipefail
sub="${{1:-}}"
shift || true
if [[ "$sub" == "image" && "${{1:-}}" == "exists" ]]; then
    exit 0
fi
if [[ "$sub" == "top" ]]; then
    cat "{self.top_output_file}"
    exit 0
fi
if [[ "$sub" == "stop" ]]; then
    cname="${{@: -1}}"
    echo "stop $cname" >> "{self.podman_log}"
    pid_file="{self.state_dir}/pid_$cname"
    if [[ -f "$pid_file" ]]; then
        kill -TERM "$(cat "$pid_file")" 2>/dev/null || true
    fi
    exit 0
fi
if [[ "$sub" == "run" ]]; then
    is_warm=0
    cname=""
    prev=""
    for a in "$@"; do
        if [[ "$prev" == "--name" ]]; then
            cname="$a"
        fi
        if [[ "$a" == "/usr/local/lib/ord-ci/warm-cache.sh" ]]; then
            is_warm=1
        fi
        prev="$a"
    done
    if [[ "$is_warm" -eq 1 ]]; then
        echo "run $*" >> "{self.podman_log}"
        cat >/dev/null
        delay="$(cat "{self.warm_delay_file}")"
        if [[ "$delay" != "0" ]]; then
            sleep "$delay"
        fi
        echo "warm_done" >> "{self.podman_log}"
        exit 0
    fi
    sleep_pid=""
    cleanup_sleep() {{
        if [[ -n "$sleep_pid" ]]; then
            kill "$sleep_pid" 2>/dev/null || true
            wait "$sleep_pid" 2>/dev/null || true
        fi
    }}
    if [[ -n "$cname" ]]; then
        echo "$$" > "{self.state_dir}/pid_$cname"
        trap 'cleanup_sleep; rm -f "{self.state_dir}/pid_$cname"; exit 143' TERM INT
    else
        trap 'cleanup_sleep; exit 143' TERM INT
    fi
    sleep_secs="$(cat "{self.container_sleep_file}")"
    echo "run $*" >> "{self.podman_log}"
    if [[ "$sleep_secs" != "0" ]]; then
        sleep "$sleep_secs" </dev/null >/dev/null 2>&1 &
        sleep_pid=$!
        wait "$sleep_pid" || true
        sleep_pid=""
    fi
    if [[ -n "$cname" ]]; then
        rm -f "{self.state_dir}/pid_$cname"
    fi
    exit 0
fi
exit 0
""",
        )

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env['PATH']}"
        env["ORD_REPO"] = "owner/ordinality"
        env["ORD_CACHE_DIR"] = str(self.cache_dir)
        env["ORD_REFRESH_CHECK_INTERVAL"] = "0.05"
        env["ORD_MAIN_POLL_INTERVAL"] = "0"
        return env

    def _start_shared_lock_holder(self, hold_seconds: str) -> subprocess.Popen[bytes]:
        import fcntl
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        lock_file = self.cache_dir / ".lock"
        lock_file.touch()
        holder = subprocess.Popen(["flock", "-s", str(lock_file), "sleep", hold_seconds])
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with open(lock_file, "ab") as handle:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return holder
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            if holder.poll() is not None:
                self.fail(f"flock holder exited before acquiring {lock_file} (rc={holder.returncode})")
            time.sleep(0.005)
        holder.terminate()
        holder.wait()
        self.fail(f"flock holder did not acquire {lock_file} within 5s")

    def test_check_container_uses_overlay_mounts_and_never_rw(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        res = subprocess.run(
            ["bash", str(RUN_SH), "--once"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        log = self.podman_log.read_text(encoding="utf-8")
        check_runs = [line for line in log.splitlines() if line.startswith("run ") and "warm-cache.sh" not in line]
        self.assertEqual(len(check_runs), 1)
        self.assertIn("/home/runner/.cache/sccache:O", check_runs[0])
        self.assertIn("/home/runner/.cargo/registry:O", check_runs[0])
        self.assertNotIn(":rw", check_runs[0])

    def test_warm_cache_waits_for_active_container_and_updates_warmed_sha(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "0000000000000000000000000000000000000000\n", encoding="utf-8"
        )
        holder = self._start_shared_lock_holder("0.15")
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "5"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.wait()

        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        log = self.podman_log.read_text(encoding="utf-8")
        self.assertIn("/home/runner/.cache/sccache:rw", log)
        self.assertIn("warm_done", log)

    def test_warm_cache_times_out_when_container_exceeds_wait_bound(self) -> None:
        holder = self._start_shared_lock_holder("3")
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "1"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.terminate()
            holder.wait()

        self.assertNotEqual(res.returncode, 0)
        self.assertIn("still in use", res.stderr)

    def test_warm_cache_if_stale_skips_when_already_warm(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        res = subprocess.run(
            ["bash", str(RUN_SH), "--warm-cache", "--if-stale", "--wait-timeout", "1"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("already warm", res.stdout)
        self.assertFalse(self.podman_log.exists())

    def test_runner_loop_drains_shared_lock_and_refreshes_warmed_sha(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "0000000000000000000000000000000000000000\n", encoding="utf-8"
        )
        holder = self._start_shared_lock_holder("0.15")
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--once", "--wait-timeout", "5"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.wait()

        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )

    def test_idle_container_stops_for_refresh_while_busy_container_finishes(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        # First container is idle (Runner.Listener only) and sleeps 10s unless stopped.
        self.top_output_file.write_text("COMMAND\nRunner.Listener\n", encoding="utf-8")
        self.container_sleep_file.write_text("10\n", encoding="utf-8")

        env = self.base_env()
        proc = subprocess.Popen(
            ["bash", str(RUN_SH), "--once", "--wait-timeout", "5"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def advance_main() -> None:
            # Wait for the first check container to start, then advance main and make the next container short.
            deadline = time.time() + 5
            while time.time() < deadline:
                if self.podman_log.exists() and "run " in self.podman_log.read_text(encoding="utf-8"):
                    break
                time.sleep(0.01)
            self.container_sleep_file.write_text("0\n", encoding="utf-8")
            self.remote_sha_file.write_text(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n", encoding="utf-8"
            )

        t = threading.Thread(target=advance_main)
        t.start()
        stdout, stderr = proc.communicate(timeout=15)
        t.join()

        self.assertEqual(proc.returncode, 0, stdout + stderr)
        self.assertIn("stopping idle runner", stdout)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )

    def test_busy_container_is_not_stopped_by_warm_cache_drain(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        # Busy container has Runner.Worker running and finishes in 0.25s.
        self.top_output_file.write_text("COMMAND\nRunner.Listener\nRunner.Worker\n", encoding="utf-8")
        self.container_sleep_file.write_text("0.25\n", encoding="utf-8")

        runner = subprocess.Popen(
            ["bash", str(RUN_SH), "--once"],
            env=self.base_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait until the check container starts, then advance main and run --warm-cache.
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.podman_log.exists() and "run " in self.podman_log.read_text(encoding="utf-8"):
                break
            time.sleep(0.01)

        self.remote_sha_file.write_text(
            "cccccccccccccccccccccccccccccccccccccccc\n", encoding="utf-8"
        )
        warmer = subprocess.run(
            ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "5"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        stdout, stderr = runner.communicate(timeout=10)

        self.assertEqual(runner.returncode, 0, stdout + stderr)
        self.assertEqual(warmer.returncode, 0, warmer.stdout + warmer.stderr)
        self.assertNotIn("stopping idle runner", stdout)
        log = self.podman_log.read_text(encoding="utf-8")
        self.assertNotIn("stop ", log)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "cccccccccccccccccccccccccccccccccccccccc",
        )


def _load_runner_staleness():
    spec = importlib.util.spec_from_file_location("runner_staleness", RUNNER_STALENESS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RS = _load_runner_staleness()


def _utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime.datetime:
    return datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)


class RunnerStalenessTest(unittest.TestCase):
    def test_parse_time_utc_and_offset(self) -> None:
        parsed_z = RS.parse_time("2026-04-01T12:30:45Z")
        self.assertEqual(parsed_z, _utc(2026, 4, 1, 12, 30, 45))
        self.assertEqual(parsed_z.tzinfo, datetime.timezone.utc)

        parsed_offset = RS.parse_time("2026-04-01T14:30:45+02:00")
        self.assertEqual(parsed_offset, _utc(2026, 4, 1, 12, 30, 45))

        with self.assertRaises(ValueError):
            RS.parse_time("not-a-timestamp")

    def test_github_deadline_selection(self) -> None:
        self.assertIsNone(RS.github_deadline({}))
        self.assertIsNone(
            RS.github_deadline(
                {
                    "registration_deprecates_at": None,
                    "runtime_deprecates_at": "",
                }
            )
        )

        reg_only = RS.github_deadline({"registration_deprecates_at": "2026-06-01T00:00:00Z"})
        self.assertEqual(reg_only, (_utc(2026, 6, 1), "registering"))

        runtime_only = RS.github_deadline({"runtime_deprecates_at": "2026-06-15T00:00:00Z"})
        self.assertEqual(runtime_only, (_utc(2026, 6, 15), "sending jobs to"))

        # Picks whichever deadline comes first.
        reg_earlier = RS.github_deadline(
            {
                "registration_deprecates_at": "2026-06-01T00:00:00Z",
                "runtime_deprecates_at": "2026-06-15T00:00:00Z",
            }
        )
        self.assertEqual(reg_earlier, (_utc(2026, 6, 1), "registering"))

        runtime_earlier = RS.github_deadline(
            {
                "registration_deprecates_at": "2026-06-20T00:00:00Z",
                "runtime_deprecates_at": "2026-06-10T00:00:00Z",
            }
        )
        self.assertEqual(runtime_earlier, (_utc(2026, 6, 10), "sending jobs to"))

    def test_first_newer_release_filters_and_orders(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        releases = [
            {"tag_name": "v2.338.1", "published_at": "2026-03-20T00:00:00Z"},
            {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"},
            {"tag_name": "v2.339.0-rc1", "published_at": "2026-04-02T00:00:00Z", "prerelease": True},
            {"tag_name": "v2.339.0-draft", "published_at": "2026-04-03T00:00:00Z", "draft": True},
            {"tag_name": "v2.339.0-unpublished", "published_at": None},
            {"tag_name": "v2.340.0", "published_at": "2026-04-20T00:00:00Z"},
            {"tag_name": "v2.339.0", "published_at": "2026-04-10T00:00:00Z"},
        ]

        first = RS.first_newer_release(pinned, releases)
        self.assertIsNotNone(first)
        self.assertEqual(first["tag_name"], "v2.339.0")

        # Returns None when no newer stable release exists.
        self.assertIsNone(RS.first_newer_release(pinned, releases[:5]))

    def test_release_state_ok(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        now = _utc(2026, 4, 15)

        state, details = RS.release_state(pinned, [pinned], {}, now)
        self.assertEqual(state, "ok")
        self.assertEqual(details, ["GitHub has scheduled no deadline", "no newer release"])

        # Distant deadline (> WARN_BEFORE) and recent newer release (< LOCAL_TARGET) remain ok.
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-05T00:00:00Z"},
        ]
        schedule = {"registration_deprecates_at": "2026-05-15T00:00:00Z"}
        state, details = RS.release_state(pinned, releases, schedule, now)
        self.assertEqual(state, "ok")
        self.assertIn("GitHub stops registering it in 30 days, on 2026-05-15", details)
        self.assertIn("first newer release v2.339.0 is 10 days old, local target 21 days", details)

    def test_release_state_stale_from_deadline_or_local_target(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        now = _utc(2026, 5, 1)

        # Within WARN_BEFORE (14 days) of GitHub deadline.
        state, details = RS.release_state(
            pinned,
            [pinned],
            {"registration_deprecates_at": "2026-05-15T00:00:00Z"},
            now,
        )
        self.assertEqual(state, "stale")
        self.assertIn("GitHub stops registering it in 14 days, on 2026-05-15", details)

        # At or past LOCAL_TARGET (21 days) behind first newer release with no deadline.
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-10T00:00:00Z"},
        ]
        state, details = RS.release_state(pinned, releases, {}, now)
        self.assertEqual(state, "stale")
        self.assertIn("first newer release v2.339.0 is 21 days old, local target 21 days", details)

    def test_release_state_expired_takes_precedence_over_stale(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-05T00:00:00Z"},
        ]
        schedule = {"runtime_deprecates_at": "2026-05-01T00:00:00Z"}

        for now in (_utc(2026, 5, 1), _utc(2026, 5, 10)):
            with self.subTest(now=now.isoformat()):
                state, details = RS.release_state(pinned, releases, schedule, now)
                self.assertEqual(state, "expired")
                self.assertIn("GitHub stopped sending jobs to it on 2026-05-01", details)

    def test_main_cli_usage_error(self) -> None:
        for argv in (
            ["runner_staleness.py"],
            ["runner_staleness.py", "2.338.2"],
            ["runner_staleness.py", "2.338.2", "owner/repo", "extra"],
        ):
            with self.subTest(argv=argv):
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    rc = RS.main(argv)
                self.assertEqual(rc, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("usage: runner_staleness.py RUNNER_VERSION OWNER/REPO", stderr.getvalue())

    def test_main_cli_success_ok_and_stale_with_mocked_gh_json(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        responses_ok = {
            "repos/actions/runner/releases/tags/v2.338.2": pinned,
            "repos/actions/runner/releases?per_page=100": [pinned],
            "repos/owner/repo/actions/runners/deprecations/2.338.2": {},
        }

        def fake_gh_ok(path: str):
            return responses_ok[path]

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(RS, "gh_json", side_effect=fake_gh_ok) as mocked:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])

        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("actions-runner 2.338.2: ok", stdout.getvalue())
        self.assertNotIn("re-pin RUNNER_VERSION and rebuild", stdout.getvalue())
        self.assertEqual(
            [call.args[0] for call in mocked.call_args_list],
            [
                "repos/actions/runner/releases/tags/v2.338.2",
                "repos/actions/runner/releases?per_page=100",
                "repos/owner/repo/actions/runners/deprecations/2.338.2",
            ],
        )

        # Expired schedule triggers re-pin advice in stdout.
        responses_expired = dict(responses_ok)
        responses_expired["repos/owner/repo/actions/runners/deprecations/2.338.2"] = {
            "registration_deprecates_at": "2020-01-01T00:00:00Z",
        }
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(RS, "gh_json", side_effect=lambda path: responses_expired[path]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])

        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("actions-runner 2.338.2: expired", stdout.getvalue())
        self.assertIn("; re-pin RUNNER_VERSION and rebuild", stdout.getvalue())

    def test_main_cli_handles_gh_errors(self) -> None:
        errors = (
            RuntimeError("gh api failed"),
            OSError("gh not found"),
            subprocess.TimeoutExpired(cmd=["gh", "api"], timeout=15),
            KeyError("published_at"),
            ValueError("bad json"),
        )
        for err in errors:
            with self.subTest(error=type(err).__name__):
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(RS, "gh_json", side_effect=err):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("actions-runner 2.338.2: staleness check failed:", stderr.getvalue())


@unittest.skipUnless(shutil.which("bash"), "bash is required for runner shell syntax checks")
class CiRunnerShellSyntaxTest(unittest.TestCase):
    def test_runner_shell_scripts_pass_bash_syntax_check(self) -> None:
        for script in (RUN_SH, ENTRYPOINT_SH, WARM_CACHE_SH):
            with self.subTest(script=script.name):
                proc = subprocess.run(
                    [shutil.which("bash"), "-n", script.as_posix()],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"bash -n failed for {script}: {proc.stdout}{proc.stderr}",
                )


class CiRunnerContractTest(unittest.TestCase):
    def _assert_base_images_pinned_by_sha256_digest(self, path: Path) -> None:
        from_lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip().upper().startswith("FROM ")
        ]
        self.assertTrue(from_lines, f"{path.name} must declare at least one FROM instruction")
        stage_aliases: set[str] = set()
        external_count = 0
        for line in from_lines:
            tokens = [tok for tok in shlex.split(line)[1:] if not tok.startswith("--")]
            self.assertTrue(tokens, f"malformed FROM line: {line}")
            image_ref = tokens[0]
            if image_ref.lower() != "scratch" and image_ref.lower() not in stage_aliases:
                external_count += 1
                self.assertRegex(
                    image_ref,
                    FROM_DIGEST_RE,
                    f"FROM image must be pinned by @sha256 digest in {path.name}: {line}",
                )
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_aliases.add(tokens[2].lower())
        self.assertGreater(external_count, 0, f"{path.name} must declare at least one external FROM image")

    def test_containerfile_base_image_pinned_by_sha256_digest(self) -> None:
        self._assert_base_images_pinned_by_sha256_digest(CONTAINERFILE)

    def test_dockerfile_base_images_pinned_by_sha256_digest(self) -> None:
        self._assert_base_images_pinned_by_sha256_digest(DOCKERFILE)

    def test_containerfile_tool_archives_pin_sha256_checksums(self) -> None:
        text = CONTAINERFILE.read_text(encoding="utf-8")
        sha_args: dict[str, str] = {}
        for line in text.splitlines():
            match = re.match(r"^\s*ARG\s+([A-Z0-9_]+_SHA256)=([^\s]+)\s*$", line)
            if match:
                sha_args[match.group(1)] = match.group(2)

        expected_args = {
            "RUNNER_SHA256",
            "NEXTEST_SHA256",
            "CARGO_DENY_SHA256",
            "SCCACHE_SHA256",
        }
        self.assertTrue(
            expected_args.issubset(sha_args.keys()),
            f"missing expected SHA-256 ARG pins: {sorted(expected_args - set(sha_args.keys()))}",
        )
        for arg_name, digest in sorted(sha_args.items()):
            with self.subTest(arg=arg_name):
                self.assertRegex(
                    digest,
                    SHA256_HEX_RE,
                    f"{arg_name} must be a 64-character lowercase hex SHA-256 digest",
                )
                self.assertRegex(
                    text,
                    rf"\$\{{{arg_name}\}}[^\n]*\|\s*sha256sum\s+-c\s+-",
                    f"{arg_name} must be verified with sha256sum -c - in Containerfile",
                )

    def test_containerfile_copy_sources_exist(self) -> None:
        runner_dir = CONTAINERFILE.parent
        copy_sources: list[str] = []
        for line in CONTAINERFILE.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.upper().startswith("COPY "):
                continue
            tokens = [tok for tok in shlex.split(stripped)[1:] if not tok.startswith("--")]
            self.assertGreaterEqual(len(tokens), 2, f"malformed COPY line: {stripped}")
            copy_sources.extend(tokens[:-1])

        self.assertIn("warm-cache.sh", copy_sources)
        self.assertIn("entrypoint.sh", copy_sources)
        for src in copy_sources:
            with self.subTest(copy_source=src):
                self.assertTrue(
                    (runner_dir / src).is_file(),
                    f"COPY source does not exist under scripts/ci-runner/: {src}",
                )

    def test_run_sh_parses_runner_version_from_containerfile(self) -> None:
        run_text = RUN_SH.read_text(encoding="utf-8")
        containerfile_text = CONTAINERFILE.read_text(encoding="utf-8")

        self.assertIn(
            'runner_version="$(sed -n \'s/^ARG RUNNER_VERSION=\\([^[:space:]]*\\).*/\\1/p\' "$HERE/Containerfile")"',
            run_text,
        )
        self.assertIn('"$HERE/runner_staleness.py"', run_text)

        matches = re.findall(r"^ARG RUNNER_VERSION=([^\s]+)", containerfile_text, flags=re.MULTILINE)
        self.assertEqual(len(matches), 1, "Containerfile must define exactly one ARG RUNNER_VERSION")
        self.assertRegex(matches[0], r"^\d+\.\d+\.\d+$")

    def test_entrypoint_sh_hardening_flags_and_token_unset(self) -> None:
        text = ENTRYPOINT_SH.read_text(encoding="utf-8")
        for flag in ("--ephemeral", "--disableupdate", "--no-default-labels"):
            with self.subTest(flag=flag):
                self.assertIn(flag, text)

        config_idx = text.find("./config.sh")
        unset_idx = text.find("unset RUNNER_TOKEN")
        exec_idx = text.find("exec ./run.sh")
        self.assertNotEqual(config_idx, -1, "entrypoint.sh must invoke ./config.sh")
        self.assertNotEqual(unset_idx, -1, "entrypoint.sh must unset RUNNER_TOKEN")
        self.assertNotEqual(exec_idx, -1, "entrypoint.sh must exec ./run.sh")
        self.assertLess(config_idx, unset_idx)
        self.assertLess(unset_idx, exec_idx)


if __name__ == "__main__":
    unittest.main()
