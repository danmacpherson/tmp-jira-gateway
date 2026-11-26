#!/usr/bin/env python3
"""Render deploy/out/config.json from config.tmpl.json, gateway.env and a grants file.

render.py [--grants FILE]               write deploy/out/config.json (default grants: deploy/grants.json)
render.py [--grants FILE] --verify-ids  also check every grant's ids against the GitHub API (needs gh)
render.py --print-env                   print the validated gateway.env as shell assignments (deploy.sh)

Standard library only. The gateway re-validates the rendered file (`jira-gateway -check`).
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENV_KEYS = (
    "P",
    "R",
    "N",
    "AUD",
    "ISSUER",
    "CONFIG_SECRET",
    "READ_ID_SECRET",
    "READ_SECRET_SECRET",
    "WRITE_ID_SECRET",
    "WRITE_SECRET_SECRET",
    "MIN_INSTANCES",
    "MAX_INSTANCES",
    "CONCURRENCY",
    "CPU",
    "MEMORY",
    "MAX_RESPONSE_BYTES",
    "FILTER_SLOTS",
    "CLOUD_ID",
    "GRANTS_PROPERTY_KEY",
    "GRANTS_REFRESH_SECONDS",
    "DEBUG",
)
INT_KEYS = ("MAX_INSTANCES", "CONCURRENCY", "CPU", "MAX_RESPONSE_BYTES", "FILTER_SLOTS")
# These may be empty: an empty GRANTS_PROPERTY_KEY renders the static grants file
# instead of fetching grants from Jira (and CLOUD_ID goes with it).
OPTIONAL_EMPTY = ("CLOUD_ID", "GRANTS_PROPERTY_KEY")
# This deploy is for a dev project only: the project id must have "dev" as one of its
# hyphen-separated parts and must not have "prod" or "production" as one.
PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
# Your own values go in this git-ignored file, one KEY=VALUE per line: it may
# override any gateway.env setting (typically P, and the site's CLOUD_ID).
LOCAL_ENV = "gateway.local.env"
LOCAL_KEYS = ENV_KEYS
# Memory budget per request in flight, in copies of a maximum-size response: the read
# buffer (up to 2 copies while it grows) plus the filter (measured at about 3 copies by
# internal/respfilter TestStripMemoryBudget, which asserts at most 12). 12 is the
# conservative figure, applied to every request, not only filtered ones.
COPIES_PER_RESPONSE = 12
MEMORY_HEADROOM = 32 << 20
# GOMEMLIMIT is this share of MEMORY.
GOMEMLIMIT_SHARE = 0.8
MEMORY_RE = re.compile(r"^([0-9]+)(Mi|Gi)$")
# deploy.sh evals the --print-env output: keep values to shell-inert characters.
SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/-]+$")
REPO = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
DIGITS = re.compile(r"^[0-9]{1,20}$")
CLOUD_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
PROJECT = re.compile(r"^[A-Z][A-Z0-9_]+$")
# The Jira project entity property holding grant values (set with jira-props).
GRANTS_PROPERTY_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
GRANT_KEYS = {"repository", "repository_id", "repository_owner_id", "cloudId", "level", "projects"}


def load_env() -> dict:
    """Plain KEY=VALUE lines; no quoting, no inline comments, no duplicates."""
    env = {}
    for n, line in enumerate((HERE / "gateway.env").read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key not in ENV_KEYS:
            raise ValueError(f"gateway.env:{n}: expected KEY=VALUE with KEY in {ENV_KEYS} and a plain value")
        if value == "" and key not in OPTIONAL_EMPTY:
            raise ValueError(f"gateway.env:{n}: {key} must not be empty")
        if value and not SAFE_VALUE.match(value):
            raise ValueError(f"gateway.env:{n}: expected KEY=VALUE with KEY in {ENV_KEYS} and a plain value")
        if key in env:
            raise ValueError(f"gateway.env:{n}: duplicate {key}")
        env[key] = value
    local = HERE / LOCAL_ENV
    if local.exists():
        seen = set()
        for n, line in enumerate(local.read_text().splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep or key not in LOCAL_KEYS or key in seen:
                raise ValueError(f"{LOCAL_ENV}:{n}: expected KEY=VALUE with KEY in {sorted(LOCAL_KEYS)} and a plain value")
            if value == "" and key not in OPTIONAL_EMPTY:
                raise ValueError(f"{LOCAL_ENV}:{n}: {key} must not be empty")
            if value and not SAFE_VALUE.match(value):
                raise ValueError(f"{LOCAL_ENV}:{n}: expected KEY=VALUE with KEY in {sorted(LOCAL_KEYS)} and a plain value")
            seen.add(key)
            env[key] = value
    missing = [k for k in ENV_KEYS if k not in env]
    if missing:
        raise ValueError(f"gateway.env: missing {missing}")
    for k in INT_KEYS:
        if not env[k].isdigit() or int(env[k]) < 1:
            raise ValueError(f"gateway.env: {k} must be a positive integer")
    if not env["N"].startswith("fullsend-jira-gateway-dev"):
        raise ValueError("gateway.env: N must start with fullsend-jira-gateway-dev")
    parts = env["P"].split("-")
    if not PROJECT_ID.match(env["P"]) or "dev" not in parts or "prod" in parts or "production" in parts:
        raise ValueError('P must be a dev GCP project id: "dev" as one hyphen-separated part, and no "prod" part')
    if not env["MIN_INSTANCES"].isdigit() or int(env["MIN_INSTANCES"]) > int(env["MAX_INSTANCES"]):
        raise ValueError("gateway.env: MIN_INSTANCES must be an integer between 0 and MAX_INSTANCES")
    if not MEMORY_RE.match(env["MEMORY"]):
        raise ValueError("gateway.env: MEMORY must look like 512Mi or 1Gi")
    limit = gomemlimit_bytes(env)
    need = COPIES_PER_RESPONSE * int(env["CONCURRENCY"]) * int(env["MAX_RESPONSE_BYTES"]) + MEMORY_HEADROOM
    if need > limit:
        raise ValueError(
            f"gateway.env: {COPIES_PER_RESPONSE} x CONCURRENCY x MAX_RESPONSE_BYTES + 32 MiB = "
            f"{need >> 20} MiB exceeds GOMEMLIMIT {limit >> 20} MiB (80% of MEMORY {env['MEMORY']}); "
            "lower CONCURRENCY or MAX_RESPONSE_BYTES, or raise MEMORY"
        )
    if int(env["FILTER_SLOTS"]) > 16:
        raise ValueError("gateway.env: FILTER_SLOTS must be at most 16")
    # Dynamic grants: the property key names the Jira project entity property that
    # holds grant values; CLOUD_ID is the site the gateway scans.
    r = env["GRANTS_REFRESH_SECONDS"]
    if not r.isdigit() or (int(r) != 0 and not 60 <= int(r) <= 3600):
        raise ValueError("gateway.env: GRANTS_REFRESH_SECONDS must be 0 or between 60 and 3600")
    if env["GRANTS_PROPERTY_KEY"]:
        if not CLOUD_ID.match(env["CLOUD_ID"]):
            raise ValueError("gateway.env: CLOUD_ID is required when GRANTS_PROPERTY_KEY is set")
        if not GRANTS_PROPERTY_KEY_RE.match(env["GRANTS_PROPERTY_KEY"]):
            raise ValueError("gateway.env: GRANTS_PROPERTY_KEY must be a property key")
    elif env["CLOUD_ID"]:
        raise ValueError("gateway.env: CLOUD_ID is only used with GRANTS_PROPERTY_KEY")
    if env["DEBUG"] not in ("true", "false"):
        raise ValueError("gateway.env: DEBUG must be true or false")
    return env


def gomemlimit_bytes(env: dict) -> int:
    m = MEMORY_RE.match(env["MEMORY"])
    memory = int(m.group(1)) << (20 if m.group(2) == "Mi" else 30)
    return int(memory * GOMEMLIMIT_SHARE)


def no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


def load_grants(path: Path) -> list:
    """Load and validate the static grants file.

    Several entries for one repository are merged (one level per project), so a
    repository may read one project and write another; entries that disagree about a
    repository's ids or that grant one project at two levels are refused.
    """
    grants = json.loads(path.read_text(), object_pairs_hook=no_duplicates)
    if not isinstance(grants, list) or not grants:
        raise ValueError(f"{path.name}: expected a non-empty JSON list of grants")
    merged: dict = {}  # repository → {ids, cloudId, levels: {project: level}}
    ids: dict = {}  # repository_id → repository
    for g in grants:
        if not isinstance(g, dict) or set(g) != GRANT_KEYS:
            raise ValueError(f"{path.name}: each grant needs exactly {sorted(GRANT_KEYS)}: {g!r}")
        if not isinstance(g["repository"], str) or not REPO.match(g["repository"]):
            raise ValueError(f"{path.name}: {g['repository']!r} is not owner/name")
        for k in ("repository_id", "repository_owner_id"):
            if not isinstance(g[k], str) or not DIGITS.match(g[k]):
                raise ValueError(f"{path.name}: {g['repository']}: {k} must be a quoted digit string")
        if not isinstance(g["cloudId"], str) or not CLOUD_ID.match(g["cloudId"]):
            raise ValueError(f"{path.name}: {g['repository']}: cloudId is not a cloud id")
        if g["level"] not in ("read", "write"):
            raise ValueError(f"{path.name}: {g['repository']}: level must be read or write")
        projects = g["projects"]
        if not isinstance(projects, list) or not projects or not all(isinstance(p, str) and PROJECT.match(p) for p in projects):
            raise ValueError(f"{path.name}: {g['repository']}: projects must be a non-empty list of project keys")
        repo = g["repository"]
        prev = merged.get(repo)
        if prev is None:
            other = ids.get(g["repository_id"])
            if other is not None and other != repo:
                raise ValueError(f"{path.name}: repository_id {g['repository_id']} is granted to both {other} and {repo}")
            merged[repo] = {
                "repository_id": g["repository_id"],
                "repository_owner_id": g["repository_owner_id"],
                "cloudId": g["cloudId"],
                "levels": {p: g["level"] for p in projects},
            }
            ids[g["repository_id"]] = repo
            continue
        for k in ("repository_id", "repository_owner_id", "cloudId"):
            if prev[k] != g[k]:
                raise ValueError(f"{path.name}: {repo}: {k} differs between entries for one repository")
        for p in projects:
            if prev["levels"].get(p, g["level"]) != g["level"]:
                raise ValueError(f"{path.name}: {repo}: project {p} is granted at both levels")
            prev["levels"][p] = g["level"]
    # One entry per repository and level, sorted, so the rendered file is stable.
    out = []
    for repo in sorted(merged):
        m = merged[repo]
        for level in ("read", "write"):
            ps = sorted(p for p, lvl in m["levels"].items() if lvl == level)
            if ps:
                out.append({"repository": repo, "repository_id": m["repository_id"],
                            "repository_owner_id": m["repository_owner_id"], "cloudId": m["cloudId"],
                            "level": level, "projects": ps})
    return out


def render(grants_path: Path) -> str:
    env = load_env()
    cfg = json.loads((HERE / "config.tmpl.json").read_text(), object_pairs_hook=no_duplicates)
    cfg["issuer"] = env["ISSUER"]
    cfg["audience"] = env["AUD"]
    cfg["max_response_bytes"] = int(env["MAX_RESPONSE_BYTES"])
    cfg["filter_slots"] = int(env["FILTER_SLOTS"])
    cfg["debug"] = env["DEBUG"] == "true"
    if env["GRANTS_PROPERTY_KEY"]:
        # Dynamic grants: the gateway fetches the table from the Jira site's project
        # entity properties at startup (fail closed) and refreshes it; no static file.
        cfg["cloud_id"] = env["CLOUD_ID"]
        cfg["grants_property_key"] = env["GRANTS_PROPERTY_KEY"]
        cfg["grants_refresh_seconds"] = int(env["GRANTS_REFRESH_SECONDS"])
        cfg["grants"] = []
    else:
        cfg["grants"] = load_grants(grants_path)
    return json.dumps(cfg, indent=2, sort_keys=True) + "\n"


def verify_ids(grants_path: Path) -> None:
    bad = 0
    for g in load_grants(grants_path):
        try:
            out = subprocess.run(
                ["gh", "api", f"repos/{g['repository']}", "--jq",
                 "{full_name, id: (.id|tostring), owner_id: (.owner.id|tostring)}"],
                check=True, capture_output=True, text=True,
            ).stdout
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            sys.exit(f"--verify-ids: gh api repos/{g['repository']} failed: {e}")
        got = json.loads(out)
        want = {"full_name": g["repository"], "id": g["repository_id"], "owner_id": g["repository_owner_id"]}
        if got != want:
            print(f"MISMATCH {g['repository']}: grants {want} != GitHub {got}")
            bad += 1
    if bad:
        sys.exit(1)
    print("all grant ids match GitHub")


def main(argv: list) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--grants", default=str(HERE / "grants.json"))
    ap.add_argument("--verify-ids", action="store_true")
    ap.add_argument("--print-env", action="store_true")
    ap.add_argument("--print-gomemlimit", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.print_gomemlimit:
            print(f"{gomemlimit_bytes(load_env()) >> 20}MiB")
            return
        if args.print_env:
            for k, v in load_env().items():
                print(f"{k}={v}")
            return
        grants = Path(args.grants)
        if args.verify_ids:
            verify_ids(grants)
        text = render(grants)
    except (ValueError, KeyError, TypeError, OSError) as e:
        sys.exit(str(e))
    out = HERE / "out"
    out.mkdir(exist_ok=True)
    (out / "config.json").write_text(text)
    print(f"wrote {out / 'config.json'}")


if __name__ == "__main__":
    main(sys.argv[1:])
