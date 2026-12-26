#!/usr/bin/env python3
"""Report how close the pinned actions-runner version is to GitHub's cutoff.

GitHub's deadlines come from the repository's runner end-of-life schedule: the dates after
which the version can no longer register and can no longer receive jobs. Every ephemeral
container registers again, so the earlier one is the cutoff. Separately, the local target is
to re-pin within LOCAL_TARGET of the first newer release, well ahead of GitHub's deadline.
"""

import datetime
import json
import subprocess
import sys

WARN_BEFORE = datetime.timedelta(days=14)
LOCAL_TARGET = datetime.timedelta(days=21)
DEADLINES = (("registration_deprecates_at", "registering"), ("runtime_deprecates_at", "sending jobs to"))


def parse_time(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def github_deadline(schedule):
    """The earlier scheduled deadline as (time, what stops), or None when none is scheduled."""
    dates = [(parse_time(schedule[key]), what) for key, what in DEADLINES if schedule.get(key)]
    return min(dates) if dates else None


def first_newer_release(pinned, releases):
    pinned_at = parse_time(pinned["published_at"])
    newer = [
        r
        for r in releases
        if not r.get("draft") and not r.get("prerelease") and r.get("published_at")
        and parse_time(r["published_at"]) > pinned_at
    ]
    return min(newer, key=lambda r: parse_time(r["published_at"])) if newer else None


def release_state(pinned, releases, schedule, now):
    """Return ("ok" | "stale" | "expired", details) for the pinned release at time `now`."""
    state, details = "ok", []
    deadline = github_deadline(schedule)
    if deadline is None:
        details.append("GitHub has scheduled no deadline")
    else:
        at, what = deadline
        if now >= at:
            state = "expired"
            details.append(f"GitHub stopped {what} it on {at:%Y-%m-%d}")
        else:
            if at - now <= WARN_BEFORE:
                state = "stale"
            details.append(f"GitHub stops {what} it in {(at - now).days} days, on {at:%Y-%m-%d}")
    newer = first_newer_release(pinned, releases)
    if newer is None:
        details.append("no newer release")
    else:
        behind = now - parse_time(newer["published_at"])
        if behind >= LOCAL_TARGET and state == "ok":
            state = "stale"
        details.append(
            f"first newer release {newer.get('tag_name', 'unknown')} is {behind.days} days old,"
            f" local target {LOCAL_TARGET.days} days"
        )
    return state, details


def gh_json(path):
    proc = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=15)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or f"gh api {path} failed")
    return json.loads(proc.stdout)


def check(version, repo, now):
    pinned = gh_json(f"repos/actions/runner/releases/tags/v{version}")
    releases = gh_json("repos/actions/runner/releases?per_page=100")
    schedule = gh_json(f"repos/{repo}/actions/runners/deprecations/{version}")
    return release_state(pinned, releases, schedule, now)


def main(argv):
    if len(argv) != 3:
        print(f"usage: {argv[0]} RUNNER_VERSION OWNER/REPO", file=sys.stderr)
        return 2
    version, repo = argv[1], argv[2]
    try:
        state, details = check(version, repo, datetime.datetime.now(datetime.timezone.utc))
    except (KeyError, TypeError, ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        print(f"actions-runner {version}: staleness check failed: {err}", file=sys.stderr)
        return 1
    advice = "; re-pin RUNNER_VERSION and rebuild" if state != "ok" else ""
    print(f"actions-runner {version}: {state} ({'; '.join(details)}){advice}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
