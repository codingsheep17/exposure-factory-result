"""Exposure Stage 3 HTTP service."""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)

PKG_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
INT_STR_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")

_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN_RE = re.compile(
    rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_HERON_RE = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?"
)
_CRANE_RE = re.compile(
    rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?"
)
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")
_CRANE_DIGITS_RE = re.compile(r"[0-9]{10}")
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)
_LONGEST_VERSION = 64

EXPORT_FORMAT_S1 = "exposure-stage1-export-v1"
EXPORT_SALT_S1 = b"exposure-stage1-export-integrity-v1"
EXPORT_FORMAT_S2 = "exposure-stage2-export-v1"
EXPORT_SALT_S2 = b"exposure-stage2-export-integrity-v1"
EXPORT_FORMAT_S3 = "exposure-stage3-export-v1"
EXPORT_SALT_S3 = b"exposure-stage3-export-integrity-v1"


def is_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _crane_weight(char: str) -> int:
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _crane_part(text: str) -> tuple:
    runs = [
        ((*map(_crane_weight, letters), 0), int(digits or 0))
        for letters, digits in _CRANE_RUN_RE.findall(text)
        if letters or digits
    ]
    return (*runs, _CRANE_END)


def _order_wren(text: str) -> tuple:
    found = _WREN_RE.fullmatch(text)
    if not found:
        raise ValueError("invalid wren version")
    core = tuple(int(n) for n in found.groups()[:3])
    pre = found.group(4)
    if pre is None:
        return core, 1, ()
    ids: list[tuple[int, object]] = []
    for identifier in pre.split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError("invalid wren pre-release")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _order_heron(text: str) -> tuple:
    found = _HERON_RE.fullmatch(text)
    if not found:
        raise ValueError("invalid heron version")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _HERON_RANK[kind], int(number or 0)


def _order_crane(text: str) -> tuple:
    found = _CRANE_RE.fullmatch(text)
    if not found or _CRANE_DIGITS_RE.search(text):
        raise ValueError("invalid crane version")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_ORDER_FUNCS = {
    "plain": lambda text: tuple(int(n) for n in _PLAIN_RE.fullmatch(text).groups()),
    "wren": _order_wren,
    "heron": _order_heron,
    "crane": _order_crane,
}


@functools.lru_cache(maxsize=None)
def version_order(ecosystem: str, text: str) -> tuple:
    if (
        ecosystem not in _ORDER_FUNCS
        or not isinstance(text, str)
        or not text.isascii()
        or len(text) > _LONGEST_VERSION
    ):
        raise ValueError("invalid version")
    if ecosystem == "plain" and _PLAIN_RE.fullmatch(text) is None:
        raise ValueError("invalid plain version")
    if not text:
        raise ValueError("invalid version")
    return _ORDER_FUNCS[ecosystem](text)


def parse_version_for(ecosystem: str, val: object) -> tuple | None:
    if not isinstance(val, str) or ecosystem not in ECOSYSTEM_SET:
        return None
    try:
        return version_order(ecosystem, val)
    except (ValueError, TypeError, AttributeError):
        return None


def parse_pkg(val: object) -> str | None:
    if not isinstance(val, str) or not PKG_RE.fullmatch(val):
        return None
    return val


def parse_id(val: object) -> str | None:
    if not isinstance(val, str) or not ID_RE.fullmatch(val):
        return None
    return val


def parse_ecosystem(val: object) -> str | None:
    if isinstance(val, str) and val in ECOSYSTEM_SET:
        return val
    return None


def extract_ecosystem(obj: object, required: set[str]) -> str | None:
    """Validate an object's keys and its optional ecosystem; return the ecosystem."""
    if not isinstance(obj, dict):
        return None
    keys = set(obj.keys())
    if keys == required:
        return "plain"
    if keys == required | {"ecosystem"}:
        return parse_ecosystem(obj["ecosystem"])
    return None


def parse_ranges(val: object, ecosystem: str) -> list[dict] | None:
    if not isinstance(val, list) or not (1 <= len(val) <= 10):
        return None
    out: list[dict] = []
    for item in val:
        if not isinstance(item, dict) or set(item.keys()) != {"introduced", "fixed"}:
            return None
        intro = item["introduced"]
        fixed = item["fixed"]
        intro_o = None
        fixed_o = None
        if intro is not None:
            intro_o = parse_version_for(ecosystem, intro)
            if intro_o is None:
                return None
        if fixed is not None:
            fixed_o = parse_version_for(ecosystem, fixed)
            if fixed_o is None:
                return None
        if intro_o is not None and fixed_o is not None and intro_o >= fixed_o:
            return None
        out.append({"introduced": intro, "fixed": fixed})
    return out


def parse_requires(val: object, ecosystem: str, self_pkg: str) -> list[dict] | None:
    if not isinstance(val, list) or len(val) > 10:
        return None
    out: list[dict] = []
    seen: set[str] = set()
    for item in val:
        if not isinstance(item, dict) or set(item.keys()) != {"package", "range"}:
            return None
        pkg = parse_pkg(item["package"])
        if pkg is None or pkg == self_pkg or pkg in seen:
            return None
        rng = item["range"]
        if not isinstance(rng, dict) or set(rng.keys()) != {"introduced", "fixed"}:
            return None
        parsed = parse_ranges([rng], ecosystem)
        if parsed is None:
            return None
        out.append({"package": pkg, "range": parsed[0]})
        seen.add(pkg)
    return out


def compile_requires(requires: list[dict], ecosystem: str) -> list[dict]:
    out = []
    for req in requires:
        r = req["range"]
        intro = version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None
        fixed = version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None
        out.append({"package": req["package"], "range": (intro, fixed)})
    return out


def compile_ranges(
    ranges: list[dict], ecosystem: str
) -> list[tuple[tuple | None, tuple | None]]:
    out = []
    for r in ranges:
        intro = version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None
        fixed = version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None
        out.append((intro, fixed))
    return out


def parse_windows(val: object) -> list[int] | None:
    if not isinstance(val, list) or not val:
        return None
    seen: set[int] = set()
    for w in val:
        if not is_int(w) or w < 0 or w > 6 or w in seen:
            return None
        seen.add(w)
    return sorted(seen)


def fix_window(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_ranges(ver_order: tuple, compiled_ranges: list[tuple]) -> bool:
    for intro_o, fixed_o in compiled_ranges:
        if (intro_o is None or ver_order >= intro_o) and (
            fixed_o is None or ver_order < fixed_o
        ):
            return True
    return False


def canon_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def export_digest(state_obj: dict, salt: bytes) -> str:
    payload = canon_json(state_obj).encode("utf-8")
    return hashlib.sha256(salt + payload).hexdigest()


def reject_json_constant(val: str) -> None:
    raise ValueError(f"Invalid JSON constant: {val}")


def _pkg_key(eco: str, pkg: str) -> tuple[str, str]:
    return (eco, pkg)


def compute_via(packages: dict[tuple[str, str], str], releases: dict) -> dict[tuple[str, str], list[str]]:
    deps: dict[tuple[str, str], list[tuple[str, str]]] = {}
    required_by_someone: set[tuple[str, str]] = set()
    for (eco, pkg), ver_text in packages.items():
        key = (eco, pkg)
        try:
            vo = version_order(eco, ver_text)
        except Exception:
            deps[key] = []
            continue
        rel = releases.get((eco, pkg, vo))
        reqs = rel.get("compiled_requires", []) if rel else []
        out = []
        for req in reqs:
            dep_key = (eco, req["package"])
            if dep_key in packages:
                out.append(dep_key)
                required_by_someone.add(dep_key)
        deps[key] = out

    top_level = [k for k in packages.keys() if k not in required_by_someone]
    reach_from: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for tl in top_level:
        seen: set[tuple[str, str]] = set()
        stack = [tl]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for nxt in deps.get(cur, []):
                if nxt not in seen:
                    stack.append(nxt)
        reach_from[tl] = seen

    result: dict[tuple[str, str], list[str]] = {}
    ordered_top_level = sorted(top_level)
    for key in packages.keys():
        names: list[str] = []
        for tl in ordered_top_level:
            name = tl[1]
            if name not in names and key in reach_from.get(tl, set()):
                names.append(name)
        result[key] = names
    return result


def requirement_violations_for_upgrade(
    packages: dict[tuple[str, str], str],
    releases: dict,
    upgraded_keys: set[tuple[str, str]],
) -> bool:
    for key in upgraded_keys:
        eco, pkg = key
        ver_text = packages.get(key)
        if ver_text is None:
            return True
        try:
            vo = version_order(eco, ver_text)
        except Exception:
            return True
        rel = releases.get((eco, pkg, vo))
        if rel is None:
            return True
        for req in rel.get("compiled_requires", []):
            dep_key = (eco, req["package"])
            dep_ver_text = packages.get(dep_key)
            if dep_ver_text is None:
                return True
            try:
                dep_vo = version_order(eco, dep_ver_text)
            except Exception:
                return True
            intro, fixed = req["range"]
            if not ((intro is None or dep_vo >= intro) and (fixed is None or dep_vo < fixed)):
                return True
    for (eco, pkg), ver_text in packages.items():
        try:
            vo = version_order(eco, ver_text)
        except Exception:
            return True
        rel = releases.get((eco, pkg, vo))
        if rel is None:
            continue
        for req in rel.get("compiled_requires", []):
            dep_key = (eco, req["package"])
            if dep_key not in upgraded_keys:
                continue
            dep_ver_text = packages.get(dep_key)
            if dep_ver_text is None:
                return True
            try:
                dep_vo = version_order(eco, dep_ver_text)
            except Exception:
                return True
            intro, fixed = req["range"]
            if not ((intro is None or dep_vo >= intro) and (fixed is None or dep_vo < fixed)):
                return True
    return False


def requirement_conflict_keys(
    packages: dict[tuple[str, str], str],
    releases: dict,
    changed_keys: set[tuple[str, str]],
) -> set[tuple[str, str]]:
    conflicts: set[tuple[str, str]] = set()
    for key in changed_keys:
        eco, pkg = key
        ver_text = packages.get(key)
        if ver_text is None:
            continue
        vo = parse_version_for(eco, ver_text)
        rel = releases.get((eco, pkg, vo)) if vo is not None else None
        if rel is None:
            continue
        for req in rel.get("compiled_requires", []):
            dep_key = (eco, req["package"])
            dep_text = packages.get(dep_key)
            if dep_text is None:
                continue
            dep_vo = parse_version_for(eco, dep_text)
            intro, fixed = req["range"]
            if dep_vo is None or not (
                (intro is None or dep_vo >= intro) and (fixed is None or dep_vo < fixed)
            ):
                conflicts.add(dep_key)
    for (eco, pkg), ver_text in packages.items():
        vo = parse_version_for(eco, ver_text)
        rel = releases.get((eco, pkg, vo)) if vo is not None else None
        if rel is None:
            continue
        for req in rel.get("compiled_requires", []):
            dep_key = (eco, req["package"])
            if dep_key not in changed_keys:
                continue
            dep_text = packages.get(dep_key)
            if dep_text is None:
                continue
            dep_vo = parse_version_for(eco, dep_text)
            intro, fixed = req["range"]
            if dep_vo is None or not (
                (intro is None or dep_vo >= intro) and (fixed is None or dep_vo < fixed)
            ):
                conflicts.add(dep_key)
                conflicts.add((eco, pkg))
    return conflicts


class ExposureStore:
    """Thread-safe, SQLite-WAL-backed store for Exposure Stage 3."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        db_dir = os.path.dirname(os.path.abspath(db_path))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        self._init_schema()
        self._reset_memory()
        self._load_from_db()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                caller_id TEXT NOT NULL,
                active INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canon TEXT NOT NULL,
                status INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, idempotency_key)
            );
            CREATE TABLE IF NOT EXISTS yanks (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS freezes (
                deployment_id TEXT NOT NULL,
                from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL,
                day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment_scans (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                packages_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment_changes (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment_baseline (
                deployment_id TEXT PRIMARY KEY,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS exposure_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                day INTEGER NOT NULL,
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                exposure_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS exposure_baseline (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                exposure_json TEXT NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            """
        )
        # migrations for existing stage-2 DBs
        cols = [r["name"] for r in self.conn.execute("PRAGMA table_info(releases)").fetchall()]
        if "requires_json" not in cols:
            self.conn.execute("ALTER TABLE releases ADD COLUMN requires_json TEXT NOT NULL DEFAULT '[]'")

    def _reset_memory(self) -> None:
        self.highest_day: int = 0
        self.min_as_of_day: int = 0
        self.teams: set[str] = set()
        self.active_tokens: dict[str, str] = {}
        self.caller_token: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        self.deployments: dict[str, dict] = {}
        self.releases: dict[tuple[str, str, tuple], dict] = {}
        self.releases_by_pkg: dict[tuple[str, str], list[dict]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_pkg: dict[tuple[str, str], list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.plans: dict[int, dict] = {}
        self.idempotency: dict[tuple[str, str], dict] = {}
        self.yanks: dict[tuple[str, str, tuple], dict] = {}
        self.freezes: list[dict] = []
        self.scan_history: list[dict] = []
        self.change_history: list[dict] = []
        self.deployment_baseline: dict[str, dict] = {}
        self.exposure_events: list[dict] = []
        self.exposure_baseline: dict[tuple[str, str], dict] = {}

    def _load_from_db(self) -> None:
        with self.lock:
            self._reset_memory()
            row = self.conn.execute(
                "SELECT v FROM meta WHERE k = 'highest_day'"
            ).fetchone()
            if row is not None:
                self.highest_day = int(row["v"])
            row = self.conn.execute(
                "SELECT v FROM meta WHERE k = 'min_as_of_day'"
            ).fetchone()
            self.min_as_of_day = int(row["v"]) if row is not None else 0

            for r in self.conn.execute("SELECT team_id FROM teams"):
                self.teams.add(r["team_id"])

            for r in self.conn.execute("SELECT token, caller_id, active FROM tokens"):
                tok = r["token"]
                cid = r["caller_id"]
                self.used_tokens.add(tok)
                if r["active"]:
                    self.active_tokens[tok] = cid
                    self.caller_token[cid] = tok

            for r in self.conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
            ):
                pkgs_map: dict[tuple[str, str], str] = {}
                for p in json.loads(r["packages_json"]):
                    eco = p.get("ecosystem", "plain")
                    pkgs_map[(eco, p["package"])] = p["version"]
                wins = json.loads(r["windows_json"])
                self.deployments[r["deployment_id"]] = {
                    "deployment_id": r["deployment_id"],
                    "team_id": r["team_id"],
                    "criticality": int(r["criticality"]),
                    "windows": wins,
                    "windows_set": set(wins),
                    "packages": pkgs_map,
                    "last_scan_day": r["last_scan_day"],
                }

            for r in self.conn.execute(
                "SELECT ecosystem, package, version, day, requires_json FROM releases"
            ):
                eco, pkg, ver, day = r["ecosystem"], r["package"], r["version"], int(r["day"])
                reqs = json.loads(r["requires_json"] or "[]")
                vo = version_order(eco, ver)
                rec = {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "order": vo,
                    "day": day,
                    "requires": reqs,
                    "compiled_requires": compile_requires(reqs, eco),
                }
                self.releases[(eco, pkg, vo)] = rec
                self.releases_by_pkg.setdefault((eco, pkg), []).append(rec)
            for rels in self.releases_by_pkg.values():
                rels.sort(key=lambda x: x["order"])

            for r in self.conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
            ):
                ranges = json.loads(r["ranges_json"])
                eco = r["ecosystem"]
                adv = {
                    "advisory_id": r["advisory_id"],
                    "ecosystem": eco,
                    "package": r["package"],
                    "ranges": ranges,
                    "compiled_ranges": compile_ranges(ranges, eco),
                    "severity": int(r["severity"]),
                    "likelihood": int(r["likelihood"]),
                    "published_day": int(r["published_day"]),
                    "exploited_day": r["exploited_day"],
                }
                self.advisories[adv["advisory_id"]] = adv
                self.advisories_by_pkg.setdefault((eco, adv["package"]), []).append(
                    adv["advisory_id"]
                )

            for r in self.conn.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by FROM exposures"
            ):
                self.exposures[(r["deployment_id"], r["advisory_id"])] = {
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                    "opened_day": int(r["opened_day"]),
                    "fix_by": int(r["fix_by"]),
                }

            for r in self.conn.execute("SELECT day, slots, upgrades_json FROM plans"):
                day = int(r["day"])
                self.plans[day] = {
                    "day": day,
                    "slots": int(r["slots"]),
                    "upgrades": json.loads(r["upgrades_json"]),
                }

            for r in self.conn.execute(
                "SELECT caller_id, idempotency_key, path, body_canon, status, response_json FROM idempotency"
            ):
                self.idempotency[(r["caller_id"], r["idempotency_key"])] = {
                    "path": r["path"],
                    "body_canon": r["body_canon"],
                    "status": int(r["status"]),
                    "response": json.loads(r["response_json"]),
                }

            for r in self.conn.execute(
                "SELECT ecosystem, package, version, day FROM yanks"
            ):
                eco, pkg, ver, day = r["ecosystem"], r["package"], r["version"], int(r["day"])
                vo = version_order(eco, ver)
                self.yanks[(eco, pkg, vo)] = {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                }

            for r in self.conn.execute(
                "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY rowid"
            ):
                self.freezes.append(
                    {
                        "deployment_id": r["deployment_id"],
                        "from": int(r["from_day"]),
                        "until": int(r["until_day"]),
                        "day": int(r["day"]),
                    }
                )

            for r in self.conn.execute(
                "SELECT deployment_id, day, packages_json FROM deployment_scans ORDER BY rowid"
            ):
                self.scan_history.append({
                    "deployment_id": r["deployment_id"],
                    "day": int(r["day"]),
                    "packages": json.loads(r["packages_json"]),
                })
            for r in self.conn.execute(
                "SELECT deployment_id, day, criticality, windows_json FROM deployment_changes ORDER BY rowid"
            ):
                self.change_history.append({
                    "deployment_id": r["deployment_id"],
                    "day": int(r["day"]),
                    "criticality": int(r["criticality"]),
                    "windows": json.loads(r["windows_json"]),
                })
            for r in self.conn.execute(
                "SELECT deployment_id, criticality, windows_json FROM deployment_baseline"
            ):
                self.deployment_baseline[r["deployment_id"]] = {
                    "criticality": int(r["criticality"]),
                    "windows": json.loads(r["windows_json"]),
                }
            for r in self.conn.execute(
                "SELECT deployment_id, advisory_id, exposure_json FROM exposure_baseline"
            ):
                self.exposure_baseline[(r["deployment_id"], r["advisory_id"])] = json.loads(
                    r["exposure_json"]
                )
            for r in self.conn.execute(
                "SELECT day, deployment_id, advisory_id, kind, exposure_json FROM exposure_events ORDER BY seq"
            ):
                self.exposure_events.append({
                    "day": int(r["day"]),
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
                    "kind": r["kind"],
                    "exposure": json.loads(r["exposure_json"]),
                })

    def _state_at(self, as_of: int) -> dict:
        dep_states: dict[str, dict] = {}
        for did, dep in self.deployments.items():
            base = self.deployment_baseline.get(did, {
                "criticality": dep["criticality"], "windows": dep["windows"],
            })
            dep_states[did] = {
                "deployment_id": did,
                "team_id": dep["team_id"],
                "criticality": base["criticality"],
                "windows": list(base["windows"]),
                "windows_set": set(base["windows"]),
                "packages": {},
                "last_scan_day": None,
            }
        for c in self.change_history:
            if c["day"] > as_of:
                continue
            d = dep_states.get(c["deployment_id"])
            if d is not None:
                d["criticality"] = c["criticality"]
                d["windows"] = list(c["windows"])
                d["windows_set"] = set(c["windows"])
        for sc in self.scan_history:
            if sc["day"] > as_of:
                continue
            d = dep_states.get(sc["deployment_id"])
            if d is None:
                continue
            pkgs_map: dict[tuple[str, str], str] = {}
            for item in sc["packages"]:
                eco = item.get("ecosystem", "plain")
                pkgs_map[(eco, item["package"])] = item["version"]
            d["packages"] = pkgs_map
            d["last_scan_day"] = sc["day"]
        exposures: dict[tuple[str, str], dict] = {
            key: dict(value) for key, value in self.exposure_baseline.items()
        }
        for event in self.exposure_events:
            if event["day"] > as_of:
                continue
            key = (event["deployment_id"], event["advisory_id"])
            if event["kind"] == "delete":
                exposures.pop(key, None)
            else:
                exposures[key] = dict(event["exposure"])
        advisories = {
            aid: adv for aid, adv in self.advisories.items()
            if adv["published_day"] <= as_of
        }
        return {
            "deployments": dep_states,
            "exposures": exposures,
            "advisories": advisories,
            "releases": self.releases,
        }

    @staticmethod
    def _caller_role(caller_id: str) -> tuple[str, str | None]:
        if caller_id in ("feed", "scanner", "ops"):
            return caller_id, None
        assert caller_id.startswith("team:")
        return "team", caller_id[5:]

    def authenticate(self, auth_header_values: list[str]) -> tuple[str, str, str | None] | None:
        if len(auth_header_values) != 1:
            return None
        header = auth_header_values[0]
        parts = header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        tok = parts[1]
        if not tok:
            return None
        with self.lock:
            caller_id = self.active_tokens.get(tok)
            if caller_id is None:
                return None
            role, team_id = self._caller_role(caller_id)
            return caller_id, role, team_id

    @staticmethod
    def _deployment_dto(dep: dict) -> dict:
        pkgs = [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), ver in sorted(dep["packages"].items())
        ]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": pkgs,
            "last_scan_day": dep["last_scan_day"],
        }

    def _advisory_dto(self, adv: dict) -> dict:
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": adv["ranges"],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def _release_dto(self, rel: dict) -> dict:
        return {
            "ecosystem": rel["ecosystem"],
            "package": rel["package"],
            "version": rel["version"],
            "day": rel["day"],
            "requires": rel.get("requires", []),
        }

    def _exposure_dto(self, exp: dict, as_of: int | None = None, via: list[str] | None = None) -> dict:
        adv = self.advisories[exp["advisory_id"]]
        d = self.highest_day if as_of is None else as_of
        if via is None:
            dep = self.deployments.get(exp["deployment_id"])
            if dep is None:
                via = []
            else:
                via_map = compute_via(dep["packages"], self.releases)
                via = via_map.get((exp["ecosystem"], exp["package"]), [])
        exploited_day = adv["exploited_day"]
        return {
            "deployment_id": exp["deployment_id"],
            "advisory_id": exp["advisory_id"],
            "ecosystem": exp["ecosystem"],
            "package": exp["package"],
            "version": exp["version"],
            "via": via,
            "opened_day": exp["opened_day"],
            "fix_by": exp["fix_by"],
            "overdue": d > exp["fix_by"],
            "exploited": exploited_day is not None and exploited_day <= d,
        }

    def _exposure_weight(self, exp: dict, day: int) -> int:
        dep = self.deployments[exp["deployment_id"]]
        adv = self.advisories[exp["advisory_id"]]
        exploited_mult = (
            10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1
        )
        overdue_mult = 5 if day > exp["fix_by"] else 1
        return dep["criticality"] * adv["severity"] * exploited_mult * overdue_mult

    def _record_idempotency_sql(
        self, caller_id: str, idem_key: str, path: str, body_canon: str,
        status: int, response: dict,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO idempotency (caller_id, idempotency_key, path, body_canon, status, response_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (caller_id, idem_key, path, body_canon, status, json.dumps(response)),
        )

    def _save_idempotency(
        self, caller_id: str, idem_key: str, path: str, body_canon: str,
        status: int, response: dict,
    ) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self._record_idempotency_sql(caller_id, idem_key, path, body_canon, status, response)
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        self.idempotency[(caller_id, idem_key)] = {
            "path": path,
            "body_canon": body_canon,
            "status": status,
            "response": response,
        }

    def _check_idempotency(
        self, caller_id: str, idem_key: str, path: str, body_canon: str
    ) -> tuple[int, dict] | None:
        rec = self.idempotency.get((caller_id, idem_key))
        if rec is None:
            return None
        if rec["path"] != path or rec["body_canon"] != body_canon:
            return (
                409,
                self._error("idempotency_key_reuse", "Idempotency-Key reused with different path or body"),
            )
        return rec["status"], rec["response"]

    def _record_scan_sql(self, did: str, day: int, packages: list[dict]) -> None:
        self.conn.execute(
            "INSERT INTO deployment_scans (deployment_id, day, packages_json) VALUES (?, ?, ?)",
            (did, day, json.dumps(packages)),
        )

    def _record_change_sql(self, did: str, day: int, criticality: int, windows: list[int]) -> None:
        self.conn.execute(
            "INSERT INTO deployment_changes (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
            (did, day, criticality, json.dumps(windows)),
        )

    def _ensure_baseline_sql(self, did: str, criticality: int, windows: list[int]) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO deployment_baseline (deployment_id, criticality, windows_json) VALUES (?, ?, ?)",
            (did, criticality, json.dumps(windows)),
        )

    def _record_exposure_event_sql(self, day: int, event: dict) -> None:
        self.conn.execute(
            """
            INSERT INTO exposure_events
                (day, deployment_id, advisory_id, kind, exposure_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                day,
                event["deployment_id"],
                event["advisory_id"],
                event["kind"],
                json.dumps(event.get("exposure")),
            ),
        )

    @staticmethod
    def _error(code: str, message: str) -> dict:
        return {"error": {"code": code, "message": message}}

    def _save_and_return(
        self, caller_id: str, idem_key: str, path: str, body_canon: str,
        status: int, resp: dict,
    ) -> tuple[int, dict]:
        self._save_idempotency(caller_id, idem_key, path, body_canon, status, resp)
        return status, resp

    # ---- Test endpoints ----

    def reset(self, data: dict) -> tuple[int, dict | None]:
        if set(data.keys()) != {
            "teams", "deployments", "feed_token", "scanner_token", "ops_token",
        }:
            return 422, self._error("validation_failed", "Invalid reset fields")
        teams_raw = data["teams"]
        deps_raw = data["deployments"]
        feed_tok = data["feed_token"]
        scan_tok = data["scanner_token"]
        ops_tok = data["ops_token"]
        if not isinstance(teams_raw, list) or not isinstance(deps_raw, list):
            return 422, self._error("validation_failed", "teams and deployments must be lists")
        for tok in (feed_tok, scan_tok, ops_tok):
            if not isinstance(tok, str) or not tok:
                return 422, self._error("validation_failed", "Invalid service token")
        seen_tokens: set[str] = {feed_tok, scan_tok, ops_tok}
        if len(seen_tokens) != 3:
            return 422, self._error("validation_failed", "Duplicate service tokens")
        teams_set: set[str] = set()
        token_rows: list[tuple[str, str, int]] = [
            (feed_tok, "feed", 1),
            (scan_tok, "scanner", 1),
            (ops_tok, "ops", 1),
        ]
        for t in teams_raw:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                return 422, self._error("validation_failed", "Invalid team entry")
            tid = parse_id(t["team_id"])
            tok = t["token"]
            if tid is None or tid in teams_set:
                return 422, self._error("validation_failed", "Invalid or duplicate team_id")
            if not isinstance(tok, str) or not tok or tok in seen_tokens:
                return 422, self._error("validation_failed", "Invalid or duplicate team token")
            teams_set.add(tid)
            seen_tokens.add(tok)
            token_rows.append((tok, f"team:{tid}", 1))
        dep_rows: list[tuple] = []
        baseline_rows: list[tuple] = []
        deps_mem: dict[str, dict] = {}
        for d in deps_raw:
            if not isinstance(d, dict) or set(d.keys()) != {
                "deployment_id", "team_id", "criticality", "windows",
            }:
                return 422, self._error("validation_failed", "Invalid deployment entry")
            did = parse_id(d["deployment_id"])
            tid = parse_id(d["team_id"])
            crit = d["criticality"]
            wins = parse_windows(d["windows"])
            if (
                did is None or did in deps_mem or tid is None or tid not in teams_set
                or not is_int(crit) or not (1 <= crit <= 5) or wins is None
            ):
                return 422, self._error("validation_failed", "Invalid deployment fields")
            deps_mem[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
                "windows_set": set(wins),
                "packages": {},
                "last_scan_day": None,
            }
            dep_rows.append((did, tid, crit, json.dumps(wins), "[]", None))
            baseline_rows.append((did, crit, json.dumps(wins)))
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta", "teams", "tokens", "deployments", "releases",
                    "advisories", "exposures", "plans", "idempotency",
                    "yanks", "freezes", "deployment_scans",
                    "deployment_changes", "deployment_baseline",
                    "exposure_events", "exposure_baseline",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")
                self.conn.executemany(
                    "INSERT INTO meta (k, v) VALUES (?, ?)",
                    [("highest_day", "0"), ("min_as_of_day", "0")],
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)", [(tid,) for tid in teams_set]
                )
                self.conn.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?)", token_rows
                )
                self.conn.executemany(
                    """
                    INSERT INTO deployments
                        (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    dep_rows,
                )
                self.conn.executemany(
                    "INSERT INTO deployment_baseline (deployment_id, criticality, windows_json) VALUES (?, ?, ?)",
                    baseline_rows,
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self._reset_memory()
            self.highest_day = 0
            self.teams = teams_set
            for tok, cid, _ in token_rows:
                self.active_tokens[tok] = cid
                self.caller_token[cid] = tok
                self.used_tokens.add(tok)
            self.deployments = deps_mem
            self.deployment_baseline = {
                did: {"criticality": dep["criticality"], "windows": dep["windows"]}
                for did, dep in deps_mem.items()
            }
            return 204, None

    def export_state(self) -> tuple[int, dict]:
        with self.lock:
            tokens_list = []
            for r in self.conn.execute(
                "SELECT token, caller_id, active FROM tokens ORDER BY token"
            ):
                tokens_list.append(
                    {
                        "token": r["token"],
                        "caller_id": r["caller_id"],
                        "active": bool(r["active"]),
                    }
                )
            deployments_list = [
                self._deployment_dto(self.deployments[did])
                for did in sorted(self.deployments.keys())
            ]
            releases_list = [
                {
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                    "day": r["day"],
                    "requires": r.get("requires", []),
                }
                for r in sorted(
                    self.releases.values(),
                    key=lambda x: (x["ecosystem"], x["package"], x["order"]),
                )
            ]
            advisories_list = [
                self._advisory_dto(self.advisories[aid])
                for aid in sorted(self.advisories.keys())
            ]
            exposures_list = [
                dict(self.exposures[k]) for k in sorted(self.exposures.keys())
            ]
            plans_list = [
                {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for _, p in sorted(self.plans.items())
            ]
            idem_list = [
                {
                    "caller_id": cid,
                    "idempotency_key": ikey,
                    "path": rec["path"],
                    "body_canon": rec["body_canon"],
                    "status": rec["status"],
                    "response": rec["response"],
                }
                for (cid, ikey), rec in sorted(self.idempotency.items())
            ]
            yanks_list = [
                {
                    "ecosystem": y["ecosystem"],
                    "package": y["package"],
                    "version": y["version"],
                    "day": y["day"],
                }
                for y in sorted(
                    self.yanks.values(),
                    key=lambda x: (
                        x["ecosystem"], x["package"],
                        version_order(x["ecosystem"], x["version"]),
                    ),
                )
            ]
            freezes_list = [
                {
                    "deployment_id": f["deployment_id"],
                    "from": f["from"],
                    "until": f["until"],
                    "day": f["day"],
                }
                for f in sorted(
                    self.freezes,
                    key=lambda x: (x["deployment_id"], x["from"], x["until"], x["day"]),
                )
            ]
            deployment_baseline_list = [
                {
                    "deployment_id": did,
                    "criticality": base["criticality"],
                    "windows": list(base["windows"]),
                }
                for did, base in sorted(self.deployment_baseline.items())
            ]
            scan_history_list = [dict(s) for s in self.scan_history]
            change_history_list = [
                {
                    "deployment_id": c["deployment_id"],
                    "day": c["day"],
                    "criticality": c["criticality"],
                    "windows": list(c["windows"]),
                }
                for c in self.change_history
            ]
            exposure_baseline_list = [
                dict(e) for _, e in sorted(self.exposure_baseline.items())
            ]
            exposure_events_list = [
                {
                    "day": e["day"],
                    "deployment_id": e["deployment_id"],
                    "advisory_id": e["advisory_id"],
                    "kind": e["kind"],
                    "exposure": dict(e["exposure"]) if e.get("exposure") is not None else None,
                }
                for e in self.exposure_events
            ]
            state_obj = {
                "highest_day": self.highest_day,
                "min_as_of_day": self.min_as_of_day,
                "teams": sorted(self.teams),
                "tokens": tokens_list,
                "deployments": deployments_list,
                "releases": releases_list,
                "advisories": advisories_list,
                "exposures": exposures_list,
                "plans": plans_list,
                "idempotency": idem_list,
                "yanks": yanks_list,
                "freezes": freezes_list,
                "deployment_baseline": deployment_baseline_list,
                "scan_history": scan_history_list,
                "change_history": change_history_list,
                "exposure_baseline": exposure_baseline_list,
                "exposure_events": exposure_events_list,
            }
            doc = {
                "format": EXPORT_FORMAT_S3,
                "state": state_obj,
                "digest": export_digest(state_obj, EXPORT_SALT_S3),
            }
            return 200, doc

    def _validate_import(self, st: dict, stage: int) -> tuple[dict | None, dict | None]:
        err = self._error("validation_failed", "Invalid export state")
        expected_keys = {
            "highest_day", "teams", "tokens", "deployments", "releases",
            "advisories", "exposures", "plans", "idempotency",
        }
        if stage in (2, 3):
            expected_keys |= {"yanks", "freezes"}
        if stage == 3:
            expected_keys |= {
                "min_as_of_day", "deployment_baseline", "scan_history",
                "change_history", "exposure_baseline", "exposure_events",
            }
        if set(st.keys()) != expected_keys:
            return self._error("validation_failed", "Invalid export state keys"), None

        highest_day = st["highest_day"]
        if not is_int(highest_day) or highest_day < 0:
            return self._error("validation_failed", "Invalid highest_day"), None
        min_as_of_day = st.get("min_as_of_day", 0 if stage == 1 else highest_day)
        if not is_int(min_as_of_day) or not (0 <= min_as_of_day <= highest_day):
            return self._error("validation_failed", "Invalid min_as_of_day"), None

        if not isinstance(st["teams"], list):
            return err, None
        teams_set: set[str] = set()
        for tid in st["teams"]:
            if parse_id(tid) is None or tid in teams_set:
                return self._error("validation_failed", "Invalid team in import"), None
            teams_set.add(tid)

        expected_callers = {"feed", "scanner", "ops"} | {f"team:{t}" for t in teams_set}
        if not isinstance(st["tokens"], list):
            return err, None
        active_tokens: dict[str, str] = {}
        caller_token: dict[str, str] = {}
        used_tokens: set[str] = set()
        token_rows: list[tuple[str, str, int]] = []
        for t in st["tokens"]:
            if not isinstance(t, dict) or set(t.keys()) != {"token", "caller_id", "active"}:
                return self._error("validation_failed", "Invalid token entry"), None
            tok, cid, act = t["token"], t["caller_id"], t["active"]
            if (
                not isinstance(tok, str) or not tok or tok in used_tokens
                or cid not in expected_callers or not isinstance(act, bool)
            ):
                return self._error("validation_failed", "Invalid token fields"), None
            used_tokens.add(tok)
            token_rows.append((tok, cid, 1 if act else 0))
            if act:
                if cid in caller_token:
                    return self._error("validation_failed", "Multiple active tokens for caller"), None
                active_tokens[tok] = cid
                caller_token[cid] = tok
        if set(caller_token.keys()) != expected_callers:
            return self._error("validation_failed", "Missing active caller token"), None

        if not isinstance(st["releases"], list):
            return err, None
        releases: dict[tuple[str, str, tuple], dict] = {}
        releases_by_pkg: dict[tuple[str, str], list[dict]] = {}
        release_rows: list[tuple[str, str, str, int]] = []
        for r in st["releases"]:
            if not isinstance(r, dict):
                return self._error("validation_failed", "Invalid release entry"), None
            if stage == 1:
                if set(r.keys()) != {"package", "version", "day"}:
                    return self._error("validation_failed", "Invalid release entry"), None
                eco = "plain"
            elif stage == 3:
                if set(r.keys()) != {"ecosystem", "package", "version", "day", "requires"}:
                    return self._error("validation_failed", "Invalid release entry"), None
                eco = parse_ecosystem(r["ecosystem"])
                if eco is None:
                    return self._error("validation_failed", "Invalid release ecosystem"), None
            else:
                if set(r.keys()) != {"ecosystem", "package", "version", "day"}:
                    return self._error("validation_failed", "Invalid release entry"), None
                eco = parse_ecosystem(r["ecosystem"])
                if eco is None:
                    return self._error("validation_failed", "Invalid release ecosystem"), None
            pkg = parse_pkg(r["package"])
            vo = parse_version_for(eco, r["version"])
            rday = r["day"]
            if pkg is None or vo is None or not is_int(rday) or rday < 0 or rday > highest_day:
                return self._error("validation_failed", "Invalid release fields"), None
            key = (eco, pkg, vo)
            if key in releases:
                return self._error("validation_failed", "Duplicate release"), None
            reqs = r.get("requires", [])
            if stage == 3:
                if parse_requires(reqs, eco, pkg) is None:
                    return self._error("validation_failed", "Invalid release requires"), None
            else:
                reqs = []
            rec = {
                "ecosystem": eco, "package": pkg, "version": r["version"],
                "order": vo, "day": rday,
                "requires": reqs,
                "compiled_requires": compile_requires(reqs, eco),
            }
            releases[key] = rec
            releases_by_pkg.setdefault((eco, pkg), []).append(rec)
            release_rows.append((eco, pkg, r["version"], rday, json.dumps(reqs)))
        for rels in releases_by_pkg.values():
            rels.sort(key=lambda x: x["order"])

        if not isinstance(st["deployments"], list):
            return err, None
        deployments: dict[str, dict] = {}
        dep_rows: list[tuple] = []
        for d in st["deployments"]:
            if not isinstance(d, dict) or set(d.keys()) != {
                "deployment_id", "team_id", "criticality", "windows",
                "packages", "last_scan_day",
            }:
                return self._error("validation_failed", "Invalid deployment entry"), None
            did = parse_id(d["deployment_id"])
            tid = parse_id(d["team_id"])
            crit = d["criticality"]
            wins = parse_windows(d["windows"])
            lsd = d["last_scan_day"]
            pkgs_raw = d["packages"]
            if (
                did is None or did in deployments or tid is None or tid not in teams_set
                or not is_int(crit) or not (1 <= crit <= 5) or wins is None
                or not isinstance(pkgs_raw, list)
            ):
                return self._error("validation_failed", "Invalid deployment fields"), None
            if lsd is not None and (not is_int(lsd) or lsd < 0 or lsd > highest_day):
                return self._error("validation_failed", "Invalid last_scan_day"), None
            pkgs_map: dict[tuple[str, str], str] = {}
            for pitem in pkgs_raw:
                if not isinstance(pitem, dict):
                    return self._error("validation_failed", "Invalid deployment package"), None
                if stage == 1:
                    if set(pitem.keys()) != {"package", "version"}:
                        return self._error("validation_failed", "Invalid deployment package"), None
                    eco = "plain"
                else:
                    if set(pitem.keys()) != {"ecosystem", "package", "version"}:
                        return self._error("validation_failed", "Invalid deployment package"), None
                    eco = parse_ecosystem(pitem["ecosystem"])
                    if eco is None:
                        return self._error("validation_failed", "Invalid deployment package"), None
                pkg = parse_pkg(pitem["package"])
                ver = pitem["version"]
                vo = parse_version_for(eco, ver)
                if (
                    pkg is None or vo is None or (eco, pkg) in pkgs_map
                    or (eco, pkg, vo) not in releases
                ):
                    return self._error("validation_failed", "Invalid deployment package release"), None
                pkgs_map[(eco, pkg)] = ver
            deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
                "windows_set": set(wins),
                "packages": pkgs_map,
                "last_scan_day": lsd,
            }
            dep_dto = self._deployment_dto(deployments[did])
            dep_rows.append(
                (did, tid, crit, json.dumps(wins), json.dumps(dep_dto["packages"]), lsd)
            )

        if not isinstance(st["advisories"], list):
            return err, None
        advisories: dict[str, dict] = {}
        advisories_by_pkg: dict[tuple[str, str], list[str]] = {}
        adv_rows: list[tuple] = []
        for a in st["advisories"]:
            if not isinstance(a, dict):
                return self._error("validation_failed", "Invalid advisory entry"), None
            if stage == 1:
                base = {
                    "advisory_id", "package", "ranges", "severity",
                    "likelihood", "published_day", "exploited_day",
                }
                if set(a.keys()) != base:
                    return self._error("validation_failed", "Invalid advisory entry"), None
                eco = "plain"
            else:
                base = {
                    "advisory_id", "ecosystem", "package", "ranges", "severity",
                    "likelihood", "published_day", "exploited_day",
                }
                if set(a.keys()) != base:
                    return self._error("validation_failed", "Invalid advisory entry"), None
                eco = parse_ecosystem(a["ecosystem"])
                if eco is None:
                    return self._error("validation_failed", "Invalid advisory entry"), None
            aid = parse_id(a["advisory_id"])
            pkg = parse_pkg(a["package"])
            ranges = parse_ranges(a["ranges"], eco)
            sev, lik = a["severity"], a["likelihood"]
            pday, eday = a["published_day"], a["exploited_day"]
            if (
                aid is None or aid in advisories or pkg is None or ranges is None
                or not is_int(sev) or not (0 <= sev <= 100)
                or not is_int(lik) or not (0 <= lik <= 1000)
                or not is_int(pday) or pday < 0 or pday > highest_day
            ):
                return self._error("validation_failed", "Invalid advisory fields"), None
            if eday is not None and (not is_int(eday) or eday < 0 or eday > highest_day):
                return self._error("validation_failed", "Invalid exploited_day"), None
            advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "compiled_ranges": compile_ranges(ranges, eco),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "exploited_day": eday,
            }
            advisories_by_pkg.setdefault((eco, pkg), []).append(aid)
            adv_rows.append((aid, eco, pkg, json.dumps(ranges), sev, lik, pday, eday))

        if not isinstance(st["exposures"], list):
            return err, None
        exposures: dict[tuple[str, str], dict] = {}
        exp_rows: list[tuple] = []
        for e in st["exposures"]:
            if not isinstance(e, dict):
                return self._error("validation_failed", "Invalid exposure entry"), None
            if stage == 1:
                if set(e.keys()) != {
                    "deployment_id", "advisory_id", "package",
                    "version", "opened_day", "fix_by",
                }:
                    return self._error("validation_failed", "Invalid exposure entry"), None
                eco = "plain"
            else:
                if set(e.keys()) != {
                    "deployment_id", "advisory_id", "ecosystem", "package",
                    "version", "opened_day", "fix_by",
                }:
                    return self._error("validation_failed", "Invalid exposure entry"), None
                eco = parse_ecosystem(e["ecosystem"])
                if eco is None:
                    return self._error("validation_failed", "Invalid exposure entry"), None
            did, aid, pkg, ver = (
                e["deployment_id"], e["advisory_id"], e["package"], e["version"]
            )
            oday, fby = e["opened_day"], e["fix_by"]
            if (
                not isinstance(did, str) or did not in deployments
                or not isinstance(aid, str) or aid not in advisories
                or (did, aid) in exposures
                or not is_int(oday) or oday < 0 or oday > highest_day
                or not is_int(fby)
            ):
                return self._error("validation_failed", "Invalid exposure fields"), None
            adv = advisories[aid]
            dep = deployments[did]
            if (
                eco != adv["ecosystem"] or pkg != adv["package"]
                or dep["packages"].get((eco, pkg)) != ver
            ):
                return self._error("validation_failed", "Inconsistent exposure"), None
            vo = parse_version_for(eco, ver)
            if vo is None or not version_in_ranges(vo, adv["compiled_ranges"]):
                return self._error("validation_failed", "Exposure version not in advisory ranges"), None
            exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "opened_day": oday,
                "fix_by": fby,
            }
            exp_rows.append((did, aid, eco, pkg, ver, oday, fby))

        if not isinstance(st["plans"], list):
            return err, None
        plans: dict[int, dict] = {}
        plan_rows: list[tuple] = []
        for p in st["plans"]:
            if not isinstance(p, dict) or set(p.keys()) != {"day", "slots", "upgrades"}:
                return self._error("validation_failed", "Invalid plan entry"), None
            pday, slots, ups = p["day"], p["slots"], p["upgrades"]
            if (
                not is_int(pday) or pday < 0 or pday > highest_day
                or pday in plans or not is_int(slots) or not (0 <= slots <= 1000)
                or not isinstance(ups, list)
            ):
                return self._error("validation_failed", "Invalid plan fields"), None
            groups: set[tuple[str, str, tuple]] = set()
            cost = 0
            checked_ups: list[dict] = []
            for u in ups:
                if not isinstance(u, dict):
                    return self._error("validation_failed", "Invalid plan upgrade"), None
                if stage == 1:
                    if set(u.keys()) != {"deployment_id", "package", "version"}:
                        return self._error("validation_failed", "Invalid plan upgrade"), None
                    eco = "plain"
                else:
                    if set(u.keys()) != {"deployment_id", "ecosystem", "package", "version"}:
                        return self._error("validation_failed", "Invalid plan upgrade"), None
                    eco = parse_ecosystem(u["ecosystem"])
                    if eco is None:
                        return self._error("validation_failed", "Invalid plan upgrade"), None
                did = parse_id(u["deployment_id"])
                pkg = parse_pkg(u["package"])
                vo = parse_version_for(eco, u["version"])
                if did is None or pkg is None or vo is None:
                    return self._error("validation_failed", "Invalid plan upgrade fields"), None
                if eco != "plain":
                    key = (eco, pkg, vo)
                    if key not in groups:
                        groups.add(key)
                        cost += 1
                else:
                    cost += 1
                checked_ups.append(
                    {
                        "deployment_id": u["deployment_id"],
                        "ecosystem": eco,
                        "package": u["package"],
                        "version": u["version"],
                    }
                )
            if cost > slots:
                return self._error("validation_failed", "Invalid plan fields"), None
            plans[pday] = {"day": pday, "slots": slots, "upgrades": checked_ups}
            plan_rows.append((pday, slots, json.dumps(checked_ups)))

        if not isinstance(st["idempotency"], list):
            return err, None
        idem: dict[tuple[str, str], dict] = {}
        idem_rows: list[tuple] = []
        for rec in st["idempotency"]:
            if not isinstance(rec, dict) or set(rec.keys()) != {
                "caller_id", "idempotency_key", "path", "body_canon", "status", "response",
            }:
                return self._error("validation_failed", "Invalid idempotency entry"), None
            cid, ikey = rec["caller_id"], rec["idempotency_key"]
            rpath, bcan = rec["path"], rec["body_canon"]
            status, resp = rec["status"], rec["response"]
            if (
                cid not in expected_callers
                or not isinstance(ikey, str) or not (1 <= len(ikey) <= 200)
                or (cid, ikey) in idem
                or not isinstance(rpath, str) or not isinstance(bcan, str)
                or not is_int(status) or not isinstance(resp, dict)
            ):
                return self._error("validation_failed", "Invalid idempotency fields"), None
            idem[(cid, ikey)] = {
                "path": rpath, "body_canon": bcan, "status": status, "response": resp,
            }
            idem_rows.append((cid, ikey, rpath, bcan, status, json.dumps(resp)))

        yanks: dict[tuple[str, str, tuple], dict] = {}
        yank_rows: list[tuple[str, str, str, int]] = []
        freezes: list[dict] = []
        freeze_rows: list[tuple[str, int, int, int]] = []
        if stage in (2, 3):
            if not isinstance(st["yanks"], list):
                return err, None
            for y in st["yanks"]:
                if not isinstance(y, dict) or set(y.keys()) != {
                    "ecosystem", "package", "version", "day",
                }:
                    return self._error("validation_failed", "Invalid yank entry"), None
                eco = parse_ecosystem(y["ecosystem"])
                pkg = parse_pkg(y["package"])
                vo = parse_version_for(eco, y["version"]) if eco else None
                yday = y["day"]
                if (
                    eco is None or pkg is None or vo is None
                    or not is_int(yday) or yday < 0 or yday > highest_day
                ):
                    return self._error("validation_failed", "Invalid yank fields"), None
                key = (eco, pkg, vo)
                rel = releases.get(key)
                if rel is None or key in yanks:
                    return self._error("validation_failed", "Invalid yank release"), None
                rec = {
                    "ecosystem": eco, "package": pkg,
                    "version": rel["version"], "day": yday,
                }
                yanks[key] = rec
                yank_rows.append((eco, pkg, rel["version"], yday))

            if not isinstance(st["freezes"], list):
                return err, None
            for f in st["freezes"]:
                if not isinstance(f, dict) or set(f.keys()) != {
                    "deployment_id", "from", "until", "day",
                }:
                    return self._error("validation_failed", "Invalid freeze entry"), None
                did = parse_id(f["deployment_id"])
                frm, until, fday = f["from"], f["until"], f["day"]
                if (
                    did is None or did not in deployments
                    or not is_int(fday) or fday < 0 or fday > highest_day
                    or not is_int(frm) or frm < fday
                    or not is_int(until) or until < frm
                ):
                    return self._error("validation_failed", "Invalid freeze fields"), None
                rec = {"deployment_id": did, "from": frm, "until": until, "day": fday}
                freezes.append(rec)
                freeze_rows.append((did, frm, until, fday))

        deployment_baseline: dict[str, dict] = {}
        deployment_baseline_rows: list[tuple] = []
        scan_history: list[dict] = []
        scan_history_rows: list[tuple] = []
        change_history: list[dict] = []
        change_history_rows: list[tuple] = []
        exposure_baseline: dict[tuple[str, str], dict] = {}
        exposure_baseline_rows: list[tuple] = []
        exposure_events: list[dict] = []
        exposure_event_rows: list[tuple] = []
        if stage == 3:
            if not isinstance(st["deployment_baseline"], list):
                return err, None
            for item in st["deployment_baseline"]:
                if not isinstance(item, dict) or set(item.keys()) != {
                    "deployment_id", "criticality", "windows",
                }:
                    return err, None
                did = parse_id(item["deployment_id"])
                wins = parse_windows(item["windows"])
                crit = item["criticality"]
                if (
                    did is None or did not in deployments or did in deployment_baseline
                    or wins is None or not is_int(crit) or not (1 <= crit <= 5)
                ):
                    return err, None
                rec = {"criticality": crit, "windows": wins}
                deployment_baseline[did] = rec
                deployment_baseline_rows.append((did, crit, json.dumps(wins)))
            if set(deployment_baseline.keys()) != set(deployments.keys()):
                return err, None

            if not isinstance(st["scan_history"], list):
                return err, None
            for item in st["scan_history"]:
                if not isinstance(item, dict) or set(item.keys()) != {
                    "deployment_id", "day", "packages",
                }:
                    return err, None
                did = parse_id(item["deployment_id"])
                sday = item["day"]
                pkgs_raw = item["packages"]
                if (
                    did is None or did not in deployments or not is_int(sday)
                    or not (0 <= sday <= highest_day) or not isinstance(pkgs_raw, list)
                ):
                    return err, None
                pkgs_list: list[dict] = []
                seen_pkgs: set[tuple[str, str]] = set()
                for pitem in pkgs_raw:
                    if not isinstance(pitem, dict) or set(pitem.keys()) != {
                        "ecosystem", "package", "version",
                    }:
                        return err, None
                    eco = parse_ecosystem(pitem["ecosystem"])
                    pkg = parse_pkg(pitem["package"])
                    vo = parse_version_for(eco, pitem["version"]) if eco else None
                    if (
                        eco is None or pkg is None or vo is None
                        or (eco, pkg) in seen_pkgs or (eco, pkg, vo) not in releases
                    ):
                        return err, None
                    seen_pkgs.add((eco, pkg))
                    pkgs_list.append({"ecosystem": eco, "package": pkg, "version": pitem["version"]})
                rec = {"deployment_id": did, "day": sday, "packages": pkgs_list}
                scan_history.append(rec)
                scan_history_rows.append((did, sday, json.dumps(pkgs_list)))

            if not isinstance(st["change_history"], list):
                return err, None
            for item in st["change_history"]:
                if not isinstance(item, dict) or set(item.keys()) != {
                    "deployment_id", "day", "criticality", "windows",
                }:
                    return err, None
                did = parse_id(item["deployment_id"])
                cday = item["day"]
                crit = item["criticality"]
                wins = parse_windows(item["windows"])
                if (
                    did is None or did not in deployments or not is_int(cday)
                    or not (0 <= cday <= highest_day) or not is_int(crit)
                    or not (1 <= crit <= 5) or wins is None
                ):
                    return err, None
                rec = {
                    "deployment_id": did, "day": cday,
                    "criticality": crit, "windows": wins,
                }
                change_history.append(rec)
                change_history_rows.append((did, cday, crit, json.dumps(wins)))

            def packages_at(did: str, day: int) -> dict[tuple[str, str], str]:
                result: dict[tuple[str, str], str] = {}
                for sc in scan_history:
                    if sc["deployment_id"] != did or sc["day"] > day:
                        continue
                    result = {
                        (item["ecosystem"], item["package"]): item["version"]
                        for item in sc["packages"]
                    }
                return result

            def check_exposure_record(value: object, day: int) -> dict | None:
                if not isinstance(value, dict) or set(value.keys()) != {
                    "deployment_id", "advisory_id", "ecosystem", "package",
                    "version", "opened_day", "fix_by",
                }:
                    return None
                did = parse_id(value["deployment_id"])
                aid = parse_id(value["advisory_id"])
                eco = parse_ecosystem(value["ecosystem"])
                pkg = parse_pkg(value["package"])
                oday = value["opened_day"]
                fby = value["fix_by"]
                if (
                    did is None or did not in deployments or aid is None
                    or aid not in advisories or eco is None or pkg is None
                    or not is_int(oday) or not (0 <= oday <= highest_day)
                    or not is_int(fby)
                ):
                    return None
                adv = advisories[aid]
                packages = packages_at(did, day)
                if (
                    eco != adv["ecosystem"] or pkg != adv["package"]
                    or packages.get((eco, pkg)) != value["version"]
                ):
                    return None
                vo = parse_version_for(eco, value["version"])
                if vo is None or not version_in_ranges(vo, adv["compiled_ranges"]):
                    return None
                return {
                    "deployment_id": did, "advisory_id": aid, "ecosystem": eco,
                    "package": pkg, "version": value["version"],
                    "opened_day": oday, "fix_by": fby,
                }

            if not isinstance(st["exposure_baseline"], list):
                return err, None
            for value in st["exposure_baseline"]:
                rec = check_exposure_record(value, min_as_of_day)
                if rec is None:
                    return err, None
                key = (rec["deployment_id"], rec["advisory_id"])
                if key in exposure_baseline:
                    return err, None
                exposure_baseline[key] = rec
                exposure_baseline_rows.append((
                    key[0], key[1],
                    json.dumps(rec),
                ))
            if not isinstance(st["exposure_events"], list):
                return err, None
            for item in st["exposure_events"]:
                if not isinstance(item, dict) or set(item.keys()) != {
                    "day", "deployment_id", "advisory_id", "kind", "exposure",
                }:
                    return err, None
                eday = item["day"]
                did = parse_id(item["deployment_id"])
                aid = parse_id(item["advisory_id"])
                kind = item["kind"]
                if (
                    not is_int(eday) or not (0 <= eday <= highest_day)
                    or did is None or did not in deployments or aid is None
                    or aid not in advisories or kind not in ("delete", "upsert")
                ):
                    return err, None
                event_exposure = None
                if kind == "upsert":
                    event_exposure = check_exposure_record(item["exposure"], eday)
                    if event_exposure is None:
                        return err, None
                elif item["exposure"] is not None:
                    return err, None
                rec = {
                    "day": eday, "deployment_id": did,
                    "advisory_id": aid, "kind": kind,
                    "exposure": event_exposure,
                }
                exposure_events.append(rec)
                exposure_event_rows.append((
                    eday, did, aid, kind, json.dumps(event_exposure),
                ))

        built = {
            "highest_day": highest_day,
            "min_as_of_day": min_as_of_day,
            "teams": teams_set,
            "active_tokens": active_tokens,
            "caller_token": caller_token,
            "used_tokens": used_tokens,
            "token_rows": token_rows,
            "deployments": deployments,
            "dep_rows": dep_rows,
            "releases": releases,
            "releases_by_pkg": releases_by_pkg,
            "release_rows": release_rows,
            "advisories": advisories,
            "advisories_by_pkg": advisories_by_pkg,
            "adv_rows": adv_rows,
            "exposures": exposures,
            "exp_rows": exp_rows,
            "plans": plans,
            "plan_rows": plan_rows,
            "idempotency": idem,
            "idem_rows": idem_rows,
            "yanks": yanks,
            "yank_rows": yank_rows,
            "freezes": freezes,
            "freeze_rows": freeze_rows,
            "deployment_baseline": deployment_baseline,
            "deployment_baseline_rows": deployment_baseline_rows,
            "scan_history": scan_history,
            "scan_history_rows": scan_history_rows,
            "change_history": change_history,
            "change_history_rows": change_history_rows,
            "exposure_baseline": exposure_baseline,
            "exposure_baseline_rows": exposure_baseline_rows,
            "exposure_events": exposure_events,
            "exposure_event_rows": exposure_event_rows,
        }
        return None, built

    def import_state(self, doc: dict) -> tuple[int, dict | None]:
        if set(doc.keys()) != {"format", "state", "digest"}:
            return 422, self._error("validation_failed", "Invalid export format")
        if not isinstance(doc["state"], dict):
            return 422, self._error("validation_failed", "Unsupported export format")
        st = doc["state"]
        if doc["format"] == EXPORT_FORMAT_S1:
            stage = 1
            salt = EXPORT_SALT_S1
        elif doc["format"] == EXPORT_FORMAT_S2:
            stage = 2
            salt = EXPORT_SALT_S2
        elif doc["format"] == EXPORT_FORMAT_S3:
            stage = 3
            salt = EXPORT_SALT_S3
        else:
            return 422, self._error("validation_failed", "Unsupported export format")
        if not isinstance(doc["digest"], str) or doc["digest"] != export_digest(st, salt):
            return 422, self._error("validation_failed", "Invalid export digest")
        err, b = self._validate_import(st, stage)
        if err is not None or b is None:
            return 422, err
        if stage != 3:
            for did, dep in b["deployments"].items():
                base = {"criticality": dep["criticality"], "windows": dep["windows"]}
                b["deployment_baseline"][did] = base
                b["deployment_baseline_rows"].append((
                    did, base["criticality"], json.dumps(base["windows"]),
                ))
                if dep["last_scan_day"] is not None:
                    packages = self._deployment_dto(dep)["packages"]
                    b["scan_history"].append({
                        "deployment_id": did,
                        "day": dep["last_scan_day"],
                        "packages": packages,
                    })
                    b["scan_history_rows"].append((
                        did, dep["last_scan_day"], json.dumps(packages),
                    ))
            for key, exp in b["exposures"].items():
                b["exposure_baseline"][key] = dict(exp)
                b["exposure_baseline_rows"].append((key[0], key[1], json.dumps(exp)))
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta", "teams", "tokens", "deployments", "releases",
                    "advisories", "exposures", "plans", "idempotency",
                    "yanks", "freezes", "deployment_scans",
                    "deployment_changes", "deployment_baseline",
                    "exposure_events", "exposure_baseline",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")
                self.conn.executemany(
                    "INSERT INTO meta (k, v) VALUES (?, ?)",
                    [
                        ("highest_day", str(b["highest_day"])),
                        ("min_as_of_day", str(b["min_as_of_day"])),
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(tid,) for tid in b["teams"]],
                )
                self.conn.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?)",
                    b["token_rows"],
                )
                self.conn.executemany(
                    """
                    INSERT INTO deployments
                        (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    b["dep_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO releases (ecosystem, package, version, day, requires_json) VALUES (?, ?, ?, ?, ?)",
                    b["release_rows"],
                )
                self.conn.executemany(
                    """
                    INSERT INTO advisories
                        (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    b["adv_rows"],
                )
                self.conn.executemany(
                    """
                    INSERT INTO exposures
                        (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    b["exp_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    b["plan_rows"],
                )
                self.conn.executemany(
                    """
                    INSERT INTO idempotency
                        (caller_id, idempotency_key, path, body_canon, status, response_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    b["idem_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO yanks (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
                    b["yank_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                    b["freeze_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO deployment_baseline (deployment_id, criticality, windows_json) VALUES (?, ?, ?)",
                    b["deployment_baseline_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO deployment_scans (deployment_id, day, packages_json) VALUES (?, ?, ?)",
                    b["scan_history_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO deployment_changes (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
                    b["change_history_rows"],
                )
                self.conn.executemany(
                    "INSERT INTO exposure_baseline (deployment_id, advisory_id, exposure_json) VALUES (?, ?, ?)",
                    b["exposure_baseline_rows"],
                )
                self.conn.executemany(
                    """
                    INSERT INTO exposure_events
                        (day, deployment_id, advisory_id, kind, exposure_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    b["exposure_event_rows"],
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.highest_day = b["highest_day"]
            self.min_as_of_day = b["min_as_of_day"]
            self.teams = b["teams"]
            self.active_tokens = b["active_tokens"]
            self.caller_token = b["caller_token"]
            self.used_tokens = b["used_tokens"]
            self.deployments = b["deployments"]
            self.releases = b["releases"]
            self.releases_by_pkg = b["releases_by_pkg"]
            self.advisories = b["advisories"]
            self.advisories_by_pkg = b["advisories_by_pkg"]
            self.exposures = b["exposures"]
            self.plans = b["plans"]
            self.idempotency = b["idempotency"]
            self.yanks = b["yanks"]
            self.freezes = b["freezes"]
            if stage == 3:
                self.deployment_baseline = b["deployment_baseline"]
                self.scan_history = b["scan_history"]
                self.change_history = b["change_history"]
                self.exposure_baseline = b["exposure_baseline"]
                self.exposure_events = b["exposure_events"]
            else:
                self.scan_history = []
                self.change_history = []
                self.deployment_baseline = {
                    did: {"criticality": dep["criticality"], "windows": dep["windows"]}
                    for did, dep in self.deployments.items()
                }
                self.exposure_events = []
                self.exposure_baseline = {
                    key: dict(exp) for key, exp in self.exposures.items()
                }
                for did, dep in self.deployments.items():
                    if dep["last_scan_day"] is not None:
                        self.scan_history.append({
                            "deployment_id": did, "day": dep["last_scan_day"],
                            "packages": self._deployment_dto(dep)["packages"],
                        })
            return 204, None

    # ---- Mutating API endpoints ----

    def post_tokens(
        self, caller_id: str, idem_key: str, path: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            if "team_id" in body:
                tid = body["team_id"]
                if tid not in self.teams:
                    return self._save_and_return(
                        caller_id, idem_key, path, body_canon, 404,
                        self._error("not_found", "Unknown team_id"),
                    )
                target_caller = f"team:{tid}"
                dto = {"team_id": tid, "day": day}
            else:
                role = body["role"]
                target_caller = role
                dto = {"role": role, "day": day}
            new_tok = body["token"]
            if new_tok in self.used_tokens:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("token_taken", "Token is already in use or was previously used"),
                )
            old_tok = self.caller_token.get(target_caller)
            new_highest = max(self.highest_day, day)
            resp = {"token": dto}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                if old_tok is not None:
                    self.conn.execute(
                        "UPDATE tokens SET active = 0 WHERE token = ?", (old_tok,)
                    )
                self.conn.execute(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, 1)",
                    (new_tok, target_caller),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            if old_tok is not None:
                self.active_tokens.pop(old_tok, None)
            self.active_tokens[new_tok] = target_caller
            self.caller_token[target_caller] = new_tok
            self.used_tokens.add(new_tok)
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 200, "response": resp,
            }
            return 200, resp

    def post_releases(
        self, caller_id: str, idem_key: str, path: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver = body["version"]
            vo = parse_version_for(eco, ver)
            assert vo is not None
            requires = parse_requires(body.get("requires", []), eco, pkg) or []
            key = (eco, pkg, vo)
            if key in self.releases:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("already_released", "Package version already released"),
                )
            new_highest = max(self.highest_day, day)
            rec = {
                "ecosystem": eco, "package": pkg, "version": ver, "order": vo, "day": day,
                "requires": requires,
                "compiled_requires": compile_requires(requires, eco),
            }
            resp = {"release": self._release_dto(rec)}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "INSERT INTO releases (ecosystem, package, version, day, requires_json) VALUES (?, ?, ?, ?, ?)",
                    (eco, pkg, ver, day, json.dumps(requires)),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 201, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.releases[key] = rec
            rels = self.releases_by_pkg.setdefault((eco, pkg), [])
            rels.append(rec)
            rels.sort(key=lambda x: x["order"])
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 201, "response": resp,
            }
            return 201, resp

    def post_advisories(
        self, caller_id: str, idem_key: str, path: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            aid = body["advisory_id"]
            if aid in self.advisories:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("already_exists", "Advisory already exists"),
                )
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ranges = body["ranges"]
            compiled = compile_ranges(ranges, eco)
            sev, lik = body["severity"], body["likelihood"]
            fix_by = day + fix_window(sev)
            new_exposures: list[dict] = []
            for did, dep in self.deployments.items():
                cur_ver = dep["packages"].get((eco, pkg))
                if cur_ver is not None:
                    vo = parse_version_for(eco, cur_ver)
                    assert vo is not None
                    if version_in_ranges(vo, compiled):
                        new_exposures.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": cur_ver,
                            "opened_day": day,
                            "fix_by": fix_by,
                        })
            new_highest = max(self.highest_day, day)
            adv_obj = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": [dict(r) for r in ranges],
                "compiled_ranges": compiled,
                "severity": sev,
                "likelihood": lik,
                "published_day": day,
                "exploited_day": None,
            }
            resp = {"advisory": self._advisory_dto(adv_obj)}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    """
                    INSERT INTO advisories
                        (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day)
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (aid, eco, pkg, json.dumps(ranges), sev, lik, day),
                )
                if new_exposures:
                    self.conn.executemany(
                        """
                        INSERT INTO exposures
                            (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                e["deployment_id"], e["advisory_id"], e["ecosystem"],
                                e["package"], e["version"], e["opened_day"], e["fix_by"],
                            )
                            for e in new_exposures
                        ],
                    )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                for e in new_exposures:
                    self._record_exposure_event_sql(day, {
                        "deployment_id": e["deployment_id"],
                        "advisory_id": aid,
                        "kind": "upsert",
                        "exposure": e,
                    })
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 201, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.advisories[aid] = adv_obj
            self.advisories_by_pkg.setdefault((eco, pkg), []).append(aid)
            for e in new_exposures:
                self.exposures[(e["deployment_id"], aid)] = e
                self.exposure_events.append({
                    "day": day,
                    "deployment_id": e["deployment_id"],
                    "advisory_id": aid,
                    "kind": "upsert",
                    "exposure": dict(e),
                })
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 201, "response": resp,
            }
            return 201, resp

    def post_advisory_exploited(
        self, caller_id: str, idem_key: str, path: str, aid: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            if aid not in self.advisories:
                return 404, self._error("not_found", "Unknown advisory_id")
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            adv = self.advisories[aid]
            if adv["exploited_day"] is not None:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("already_exploited", "Advisory already flagged exploited"),
                )
            new_highest = max(self.highest_day, day)
            updated_adv = dict(adv)
            updated_adv["exploited_day"] = day
            resp = {"advisory": self._advisory_dto(updated_adv)}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                    (day, aid),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            adv["exploited_day"] = day
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 200, "response": resp,
            }
            return 200, resp

    def post_scan(
        self, caller_id: str, idem_key: str, path: str, did: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            if did not in self.deployments:
                return 404, self._error("not_found", "Unknown deployment_id")
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            new_pkgs_map: dict[tuple[str, str], str] = {}
            for item in body["packages"]:
                eco = item.get("ecosystem", "plain")
                pkg = item["package"]
                ver = item["version"]
                vo = parse_version_for(eco, ver)
                assert vo is not None
                if (eco, pkg, vo) not in self.releases:
                    return self._save_and_return(
                        caller_id, idem_key, path, body_canon, 409,
                        self._error("unknown_release", f"Unreleased package version: {eco} {pkg} {ver}"),
                    )
                new_pkgs_map[(eco, pkg)] = ver

            dep = self.deployments[did]
            existing_aids = [aid for (d, aid) in self.exposures.keys() if d == did]
            existing_set = set(existing_aids)
            holding_aids: set[str] = set()
            to_upsert: list[dict] = []
            for (eco, pkg), ver in new_pkgs_map.items():
                vo = parse_version_for(eco, ver)
                assert vo is not None
                for aid in self.advisories_by_pkg.get((eco, pkg), []):
                    adv = self.advisories[aid]
                    if version_in_ranges(vo, adv["compiled_ranges"]):
                        holding_aids.add(aid)
                        if (did, aid) in self.exposures:
                            old_exp = self.exposures[(did, aid)]
                            to_upsert.append({
                                "deployment_id": did,
                                "advisory_id": aid,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": old_exp["opened_day"],
                                "fix_by": old_exp["fix_by"],
                            })
                        else:
                            to_upsert.append({
                                "deployment_id": did,
                                "advisory_id": aid,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": day + fix_window(adv["severity"]),
                            })
            to_delete = [aid for aid in existing_set if aid not in holding_aids]
            new_highest = max(self.highest_day, day)
            updated_dep = dict(dep)
            updated_dep["packages"] = new_pkgs_map
            updated_dep["last_scan_day"] = day
            dep_dto = self._deployment_dto(updated_dep)
            resp = {"deployment": dep_dto}

            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                    (json.dumps(dep_dto["packages"]), day, did),
                )
                if to_delete:
                    self.conn.executemany(
                        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        [(did, aid) for aid in to_delete],
                    )
                if to_upsert:
                    self.conn.executemany(
                        """
                        INSERT OR REPLACE INTO exposures
                            (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                e["deployment_id"], e["advisory_id"], e["ecosystem"],
                                e["package"], e["version"], e["opened_day"], e["fix_by"],
                            )
                            for e in to_upsert
                        ],
                    )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                for aid in to_delete:
                    self._record_exposure_event_sql(day, {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "kind": "delete",
                    })
                for e in to_upsert:
                    self._record_exposure_event_sql(day, {
                        "deployment_id": did,
                        "advisory_id": e["advisory_id"],
                        "kind": "upsert",
                        "exposure": e,
                    })
                self._record_scan_sql(did, day, dep_dto["packages"])
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            dep["packages"] = new_pkgs_map
            dep["last_scan_day"] = day
            self.scan_history.append({
                "deployment_id": did, "day": day, "packages": dep_dto["packages"],
            })
            for aid in to_delete:
                self.exposures.pop((did, aid), None)
                self.exposure_events.append({
                    "day": day,
                    "deployment_id": did,
                    "advisory_id": aid,
                    "kind": "delete",
                })
            for e in to_upsert:
                self.exposures[(did, e["advisory_id"])] = e
                self.exposure_events.append({
                    "day": day,
                    "deployment_id": did,
                    "advisory_id": e["advisory_id"],
                    "kind": "upsert",
                    "exposure": dict(e),
                })
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 200, "response": resp,
            }
            return 200, resp

    def post_change(
        self, caller_id: str, idem_key: str, path: str, did: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            if did not in self.deployments:
                return 404, self._error("not_found", "Unknown deployment_id")
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            dep = self.deployments[did]
            new_crit = body.get("criticality", dep["criticality"])
            if "windows" in body:
                new_wins = parse_windows(body["windows"])
                assert new_wins is not None
            else:
                new_wins = dep["windows"]
            new_highest = max(self.highest_day, day)
            updated_dep = dict(dep)
            updated_dep["criticality"] = new_crit
            updated_dep["windows"] = new_wins
            resp = {"deployment": self._deployment_dto(updated_dep)}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                    (new_crit, json.dumps(new_wins), did),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_change_sql(did, day, new_crit, new_wins)
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            dep["criticality"] = new_crit
            dep["windows"] = new_wins
            dep["windows_set"] = set(new_wins)
            self.change_history.append({
                "deployment_id": did, "day": day,
                "criticality": new_crit, "windows": new_wins,
            })
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 200, "response": resp,
            }
            return 200, resp

    def post_plan(
        self, caller_id: str, idem_key: str, path: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            if day in self.plans:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("already_planned", "Plan already exists for day"),
                )
            slots = body["slots"]
            upgrades = self._compute_plan(day, slots)
            new_highest = max(self.highest_day, day)
            plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
            resp = {"plan": plan_obj}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    (day, slots, json.dumps(upgrades)),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 201, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.plans[day] = plan_obj
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 201, "response": resp,
            }
            return 201, resp

    def post_yank(
        self, caller_id: str, idem_key: str, path: str, body: dict
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver = body["version"]
            vo = parse_version_for(eco, ver)
            assert vo is not None
            key = (eco, pkg, vo)
            rel = self.releases.get(key)
            if rel is None:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("unknown_release", f"Unreleased package version: {eco} {pkg} {ver}"),
                )
            if key in self.yanks:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("already_yanked", "Release already yanked"),
                )
            new_highest = max(self.highest_day, day)
            resp = {"yank": {
                "ecosystem": eco, "package": pkg, "version": rel["version"], "day": day,
            }}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "INSERT INTO yanks (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
                    (eco, pkg, rel["version"], day),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.yanks[key] = {
                "ecosystem": eco, "package": pkg,
                "version": rel["version"], "day": day,
            }
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 200, "response": resp,
            }
            return 200, resp

    def post_freeze(
        self, caller_id: str, role: str, team_id: str | None,
        idem_key: str, path: str, body: dict,
    ) -> tuple[int, dict]:
        body_canon = canon_json(body)
        with self.lock:
            replay = self._check_idempotency(caller_id, idem_key, path, body_canon)
            if replay is not None:
                return replay
            day = body["day"]
            if day < self.highest_day:
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 409,
                    self._error("stale_time", "day is earlier than highest accepted day"),
                )
            did = body["deployment_id"]
            dep = self.deployments.get(did)
            if dep is None or (role == "team" and dep["team_id"] != team_id):
                return self._save_and_return(
                    caller_id, idem_key, path, body_canon, 404,
                    self._error("not_found", "Unknown deployment_id"),
                )
            frm, until = body["from"], body["until"]
            new_highest = max(self.highest_day, day)
            freeze_obj = {
                "deployment_id": did, "from": frm, "until": until, "day": day,
            }
            resp = {"freeze": freeze_obj}
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                    (did, frm, until, day),
                )
                if new_highest != self.highest_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 201, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
            self.freezes.append(dict(freeze_obj))
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path, "body_canon": body_canon,
                "status": 201, "response": resp,
            }
            return 201, resp

    def _compute_plan(self, day: int, slots: int) -> list[dict]:
        if slots == 0:
            return []
        dow = day % 7
        frozen = {
            f["deployment_id"] for f in self.freezes
            if f["from"] <= day <= f["until"]
        }
        ranked: list[tuple[int, str, str, dict]] = []
        for exp in self.exposures.values():
            did = exp["deployment_id"]
            dep = self.deployments[did]
            if dow not in dep["windows_set"] or did in frozen:
                continue
            ranked.append((-self._exposure_weight(exp, day), did, exp["advisory_id"], exp))
        ranked.sort(key=lambda x: (x[0], x[1], x[2]))
        seen_candidates: set[tuple[str, str, str]] = set()
        ranked = [
            item for item in ranked
            if (item[1], item[3]["ecosystem"], item[3]["package"])
            not in seen_candidates
            and not seen_candidates.add(
                (item[1], item[3]["ecosystem"], item[3]["package"])
            )
        ]

        upgrades: list[dict] = []
        groups: set[tuple[str, str, tuple]] = set()
        cost = 0
        packages_by_did: dict[str, dict[tuple[str, str], str]] = {
            did: dict(dep["packages"]) for did, dep in self.deployments.items()
        }
        changed_by_did: dict[str, set[tuple[str, str]]] = {
            did: set() for did in self.deployments
        }

        def slot_cost(eco: str, pkg: str, vo: tuple) -> int:
            if eco == "plain":
                return 1
            return 0 if (eco, pkg, vo) in groups else 1

        def actions_cost(actions: list[tuple[tuple[str, str], dict]]) -> int:
            seen = set(groups)
            total = 0
            for (eco, pkg), rel in actions:
                group = (eco, pkg, rel["order"])
                if eco == "plain" or group not in seen:
                    total += 1
                    seen.add(group)
            return total

        def release_options(
            packages: dict[tuple[str, str], str], key: tuple[str, str]
        ) -> list[dict]:
            eco, pkg = key
            current_text = packages.get(key)
            if current_text is None:
                return []
            current = parse_version_for(eco, current_text)
            if current is None:
                return []
            out = []
            for rel in self.releases_by_pkg.get(key, ()):
                if rel["order"] <= current:
                    continue
                if (eco, pkg, rel["order"]) in self.yanks:
                    continue
                out.append(rel)
            return out

        def is_closed(exp: dict, packages: dict[tuple[str, str], str]) -> bool:
            eco, pkg = exp["ecosystem"], exp["package"]
            ver_text = packages.get((eco, pkg))
            if ver_text is None:
                return True
            vo = parse_version_for(eco, ver_text)
            if vo is None:
                return True
            adv = self.advisories[exp["advisory_id"]]
            return not version_in_ranges(vo, adv["compiled_ranges"])

        def can_add(
            did: str, key: tuple[str, str], rel: dict,
            packages: dict[tuple[str, str], str], changed: set[tuple[str, str]],
        ) -> bool:
            if key in changed:
                return False
            eco, pkg = key
            if cost + slot_cost(eco, pkg, rel["order"]) > slots:
                return False
            trial = dict(packages)
            trial[key] = rel["version"]
            return not requirement_violations_for_upgrade(
                trial, self.releases, changed | {key}
            )

        def add(did: str, key: tuple[str, str], rel: dict) -> None:
            nonlocal cost
            eco, pkg = key
            upgrades.append({
                "deployment_id": did, "ecosystem": eco,
                "package": pkg, "version": rel["version"],
            })
            cost += slot_cost(eco, pkg, rel["order"])
            groups.add((eco, pkg, rel["order"]))
            packages_by_did[did][key] = rel["version"]
            changed_by_did[did].add(key)

        def find_set(did: str, exp: dict) -> list[tuple[tuple[str, str], dict]] | None:
            target = (exp["ecosystem"], exp["package"])
            base_packages = dict(packages_by_did[did])
            base_changed = set(changed_by_did[did])
            if target not in base_packages or target in base_changed:
                return None
            queue: list[tuple[dict, set, list]] = [(base_packages, base_changed, [])]
            seen: set[tuple] = set()
            max_depth = len(base_packages)
            for _ in range(max_depth):
                next_queue: list[tuple[dict, set, list]] = []
                for packages, changed, actions in queue:
                    if not actions:
                        relevant = [target]
                    else:
                        conflicts = requirement_conflict_keys(
                            packages, self.releases, changed
                        )
                        relevant = sorted(
                            key for key in conflicts
                            if key in packages and key not in changed
                        )
                    for key in relevant:
                        for rel in release_options(packages, key):
                            trial_actions = actions + [(key, rel)]
                            if cost + actions_cost(trial_actions) > slots:
                                continue
                            state_key = tuple(sorted(
                                (k[0], k[1], r["version"]) for k, r in trial_actions
                            ))
                            if state_key in seen:
                                continue
                            seen.add(state_key)
                            trial = dict(packages)
                            trial[key] = rel["version"]
                            trial_changed = changed | {key}
                            if (
                                is_closed(exp, trial)
                                and not requirement_violations_for_upgrade(
                                    trial, self.releases, trial_changed
                                )
                            ):
                                return trial_actions
                            next_queue.append((trial, trial_changed, trial_actions))
                    if len(next_queue) >= 400:
                        break
                if not next_queue:
                    break
                queue = next_queue
            return None

        for _ in range(1000):
            added = False
            for _, did, _, exp in ranked:
                packages = packages_by_did[did]
                changed = changed_by_did[did]
                key = (exp["ecosystem"], exp["package"])
                if key in changed or is_closed(exp, packages):
                    continue
                adv = self.advisories[exp["advisory_id"]]
                for rel in release_options(packages, key):
                    if version_in_ranges(rel["order"], adv["compiled_ranges"]):
                        continue
                    if can_add(did, key, rel, packages, changed):
                        add(did, key, rel)
                        added = True
                        break
                if added:
                    break
            if added:
                continue
            set_added = False
            for _, did, _, exp in ranked:
                if is_closed(exp, packages_by_did[did]):
                    continue
                actions = find_set(did, exp)
                if not actions:
                    continue
                for key, rel in actions:
                    add(did, key, rel)
                set_added = True
                break
            if not set_added:
                break
        return upgrades

    # ---- Read endpoints ----

    def get_advisory(self, aid: str) -> tuple[int, dict]:
        with self.lock:
            adv = self.advisories.get(aid)
            if adv is None:
                return 404, self._error("not_found", "Unknown advisory_id")
            return 200, {"advisory": self._advisory_dto(adv)}

    def get_deployment(
        self, role: str, team_id: str | None, did: str, as_of: int | None = None
    ) -> tuple[int, dict]:
        with self.lock:
            if as_of is None:
                dep = self.deployments.get(did)
            else:
                if as_of < self.min_as_of_day or as_of > self.highest_day:
                    return 422, self._error("validation_failed", "as_of out of range")
                dep = self._state_at(as_of)["deployments"].get(did)
            if dep is None or (role == "team" and dep["team_id"] != team_id):
                return 404, self._error("not_found", "Unknown deployment_id")
            return 200, {"deployment": self._deployment_dto(dep)}

    def get_exposures(
        self, role: str, team_id: str | None, filter_did: str | None,
        filter_eco: str | None, limit: int, after: tuple[str, str] | None,
        as_of: int | None = None,
    ) -> tuple[int, dict]:
        with self.lock:
            if as_of is not None and (as_of < self.min_as_of_day or as_of > self.highest_day):
                return 422, self._error("validation_failed", "as_of out of range")
            state = None if as_of is None else self._state_at(as_of)
            if filter_did is not None:
                dep_map = self.deployments if state is None else state["deployments"]
                dep = dep_map.get(filter_did)
                if dep is None or (role == "team" and dep["team_id"] != team_id):
                    return 404, self._error("not_found", "Unknown deployment_id")
            exp_map = self.exposures if state is None else state["exposures"]
            dep_map = self.deployments if state is None else state["deployments"]
            via_cache: dict[str, dict[tuple[str, str], list[str]]] = {}
            items: list[dict] = []
            has_more = False
            for key in sorted(exp_map.keys()):
                did, _ = key
                exp = exp_map[key]
                if filter_did is not None and did != filter_did:
                    continue
                if role == "team" and dep_map[did]["team_id"] != team_id:
                    continue
                if filter_eco is not None and exp["ecosystem"] != filter_eco:
                    continue
                if after is not None and key <= after:
                    continue
                if len(items) == limit:
                    has_more = True
                    break
                if as_of is None:
                    items.append(self._exposure_dto(exp))
                else:
                    if did not in via_cache:
                        via_cache[did] = compute_via(dep_map[did]["packages"], self.releases)
                    via = via_cache[did].get((exp["ecosystem"], exp["package"]), [])
                    items.append(self._exposure_dto(exp, as_of=as_of, via=via))
            return 200, {"exposures": items, "has_more": has_more}

    def get_summary(self, as_of: int | None = None) -> tuple[int, dict]:
        with self.lock:
            if as_of is not None and (as_of < self.min_as_of_day or as_of > self.highest_day):
                return 422, self._error("validation_failed", "as_of out of range")
            d = self.highest_day if as_of is None else as_of
            state = None if as_of is None else self._state_at(as_of)
            exp_map = self.exposures if state is None else state["exposures"]
            dep_map = self.deployments if state is None else state["deployments"]
            open_count = len(exp_map)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for exp in exp_map.values():
                adv = self.advisories[exp["advisory_id"]]
                if d > exp["fix_by"]:
                    overdue_count += 1
                if adv["exploited_day"] is not None and adv["exploited_day"] <= d:
                    exploited_count += 1
                dep = dep_map.get(exp["deployment_id"])
                if dep is None:
                    continue
                crit = dep["criticality"]
                exploited_mult = (
                    10 if adv["exploited_day"] is not None and adv["exploited_day"] <= d else 1
                )
                overdue_mult = 5 if d > exp["fix_by"] else 1
                risk += crit * adv["severity"] * exploited_mult * overdue_mult
            return 200, {
                "day": d,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }


def make_handler(store: ExposureStore):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

        def send_json(self, status: int, payload: dict | None) -> None:
            body = b"" if payload is None else json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                if self.close_connection:
                    self.send_header("Connection", "close")
                if status != 204:
                    if body:
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body and status != 204:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def send_html(self, status: int, html: str) -> None:
            body = html.encode("utf-8")
            try:
                self.send_response(status)
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def fail(self, status: int, code: str, message: str | None = None) -> None:
            self.send_json(status, {"error": {"code": code, "message": message or code}})

        def _read_body_bytes(self) -> bytes | None:
            te = self.headers.get("Transfer-Encoding")
            if te and "chunked" in te.lower():
                chunks: list[bytes] = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return None
                    size_str = line.split(b";", 1)[0].strip()
                    try:
                        size = int(size_str, 16)
                    except ValueError:
                        return None
                    if size < 0:
                        return None
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if not trailer or trailer in (b"\r\n", b"\n"):
                                break
                        return b"".join(chunks)
                    chunk = self.rfile.read(size)
                    if len(chunk) != size:
                        return None
                    chunks.append(chunk)
                    crlf = self.rfile.readline()
                    if crlf not in (b"\r\n", b"\n"):
                        return None
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                return None
            if not cl_vals:
                return b""
            try:
                length = int(cl_vals[0])
            except ValueError:
                return None
            if length < 0:
                return None
            if length == 0:
                return b""
            data = self.rfile.read(length)
            if len(data) != length:
                return None
            return data

        def _read_json_object(self) -> dict | None:
            raw = getattr(self, "_raw_body", None)
            if raw is None or not raw:
                return None
            try:
                text = raw.decode("utf-8")
                parsed = json.loads(text, parse_constant=reject_json_constant)
            except (UnicodeDecodeError, ValueError):
                return None
            return parsed if isinstance(parsed, dict) else None

        def _get_idempotency_key(self) -> str | None:
            vals = self.headers.get_all("Idempotency-Key") or []
            if len(vals) != 1:
                return None
            key = vals[0]
            if not isinstance(key, str) or not (1 <= len(key) <= 200):
                return None
            return key

        def _auth(self) -> tuple[str, str, str | None] | None:
            auth_vals = self.headers.get_all("Authorization") or []
            res = store.authenticate(auth_vals)
            if res is None:
                self.fail(401, "unauthenticated", "Missing or invalid bearer token")
                return None
            return res

        def _as_of_param(self, qs: dict) -> tuple[int | None, bool]:
            if "as_of" not in qs:
                return None, True
            val = qs["as_of"][0]
            if not INT_STR_RE.fullmatch(val):
                return None, False
            return int(val), True

        def do_GET(self) -> None:  # noqa: N802
            self._route("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._route("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._route("PUT")

        def do_PATCH(self) -> None:  # noqa: N802
            self._route("PATCH")

        def do_DELETE(self) -> None:  # noqa: N802
            self._route("DELETE")

        def _route(self, method: str) -> None:
            parsed_url = urlparse(self.path)
            raw_path = parsed_url.path
            if raw_path != "/" and raw_path.endswith("/"):
                norm_path = raw_path[:-1]
            else:
                norm_path = raw_path

            # Consume the request body up front so an early refusal (auth, role,
            # path, key) never leaves unread bytes on a keep-alive connection.
            self._raw_body = self._read_body_bytes()
            if self._raw_body is None:
                self.close_connection = True

            if method == "GET" and norm_path == "/health":
                return self.send_json(200, {"status": "ok"})
            if method == "GET" and norm_path == "/dashboard":
                return self.send_html(200, DASHBOARD_HTML)
            if method == "POST" and norm_path == "/_test/reset":
                body = self._read_json_object()
                if body is None:
                    return self.fail(422, "validation_failed", "Invalid JSON body")
                status, payload = store.reset(body)
                return self.send_json(status, payload)
            if method == "GET" and norm_path == "/_test/export":
                status, payload = store.export_state()
                return self.send_json(status, payload)
            if method == "POST" and norm_path == "/_test/import":
                body = self._read_json_object()
                if body is None:
                    return self.fail(422, "validation_failed", "Invalid JSON body")
                status, payload = store.import_state(body)
                return self.send_json(status, payload)

            segs = [unquote(s) for s in norm_path.lstrip("/").split("/")] if norm_path != "/" else []
            route_kind = None
            path_id = None
            if method == "POST" and segs == ["tokens"]:
                route_kind = "post_tokens"
            elif method == "POST" and segs == ["releases"]:
                route_kind = "post_releases"
            elif method == "POST" and segs == ["advisories"]:
                route_kind = "post_advisories"
            elif method == "POST" and len(segs) == 3 and segs[0] == "advisories" and segs[2] == "exploited":
                route_kind = "post_advisory_exploited"
                path_id = segs[1]
            elif method == "GET" and len(segs) == 2 and segs[0] == "advisories":
                route_kind = "get_advisory"
                path_id = segs[1]
            elif method == "POST" and len(segs) == 3 and segs[0] == "deployments" and segs[2] == "scans":
                route_kind = "post_scan"
                path_id = segs[1]
            elif method == "POST" and len(segs) == 3 and segs[0] == "deployments" and segs[2] == "changes":
                route_kind = "post_change"
                path_id = segs[1]
            elif method == "GET" and len(segs) == 2 and segs[0] == "deployments":
                route_kind = "get_deployment"
                path_id = segs[1]
            elif method == "GET" and segs == ["exposures"]:
                route_kind = "get_exposures"
            elif method == "POST" and segs == ["plans"]:
                route_kind = "post_plan"
            elif method == "POST" and segs == ["yanks"]:
                route_kind = "post_yank"
            elif method == "POST" and segs == ["freezes"]:
                route_kind = "post_freeze"
            elif method == "GET" and segs == ["summary"]:
                route_kind = "get_summary"

            if route_kind is None:
                return self.fail(404, "not_found", "Unknown endpoint")

            auth = self._auth()
            if auth is None:
                return
            caller_id, role, team_id = auth

            allowed_roles = {
                "post_tokens": {"ops"},
                "post_releases": {"feed"},
                "post_advisories": {"feed"},
                "post_advisory_exploited": {"feed"},
                "get_advisory": {"ops"},
                "post_scan": {"scanner"},
                "post_change": {"ops"},
                "get_deployment": {"team", "ops"},
                "get_exposures": {"team", "ops"},
                "post_plan": {"ops"},
                "post_yank": {"feed"},
                "post_freeze": {"team", "ops"},
                "get_summary": {"ops"},
            }[route_kind]

            if role not in allowed_roles:
                return self.fail(403, "forbidden", "Caller not allowed for this endpoint")

            if route_kind == "get_advisory":
                status, payload = store.get_advisory(path_id)
                return self.send_json(status, payload)
            if route_kind == "get_deployment":
                try:
                    qs = parse_qs(parsed_url.query, keep_blank_values=True, strict_parsing=False)
                except ValueError:
                    return self.fail(422, "validation_failed", "Invalid query string")
                for k, vals in qs.items():
                    if k != "as_of" or len(vals) != 1:
                        return self.fail(422, "validation_failed", "Invalid query parameters")
                as_of, ok = self._as_of_param(qs)
                if not ok:
                    return self.fail(422, "validation_failed", "Invalid as_of")
                status, payload = store.get_deployment(role, team_id, path_id, as_of)
                return self.send_json(status, payload)
            if route_kind == "get_summary":
                try:
                    qs = parse_qs(parsed_url.query, keep_blank_values=True, strict_parsing=False)
                except ValueError:
                    return self.fail(422, "validation_failed", "Invalid query string")
                for k, vals in qs.items():
                    if k != "as_of" or len(vals) != 1:
                        return self.fail(422, "validation_failed", "Invalid query parameters")
                as_of, ok = self._as_of_param(qs)
                if not ok:
                    return self.fail(422, "validation_failed", "Invalid as_of")
                status, payload = store.get_summary(as_of)
                return self.send_json(status, payload)
            if route_kind == "get_exposures":
                try:
                    qs = parse_qs(parsed_url.query, keep_blank_values=True, strict_parsing=False)
                except ValueError:
                    return self.fail(422, "validation_failed", "Invalid query string")
                for k, vals in qs.items():
                    if k not in ("deployment_id", "ecosystem", "limit", "after", "as_of") or len(vals) != 1:
                        return self.fail(422, "validation_failed", "Invalid query parameters")
                limit = 100
                if "limit" in qs:
                    lval = qs["limit"][0]
                    if not INT_STR_RE.fullmatch(lval):
                        return self.fail(422, "validation_failed", "Invalid limit")
                    limit = int(lval)
                    if not (1 <= limit <= 500):
                        return self.fail(422, "validation_failed", "limit out of range")
                after_pair: tuple[str, str] | None = None
                if "after" in qs:
                    aval = qs["after"][0]
                    if aval.count("/") != 1:
                        return self.fail(422, "validation_failed", "Invalid after cursor")
                    p1, p2 = aval.split("/", 1)
                    if parse_id(p1) is None or parse_id(p2) is None:
                        return self.fail(422, "validation_failed", "Invalid after cursor ids")
                    after_pair = (p1, p2)
                filter_eco = None
                if "ecosystem" in qs:
                    eco_val = qs["ecosystem"][0]
                    if eco_val not in ECOSYSTEM_SET:
                        return self.fail(422, "validation_failed", "Invalid ecosystem filter")
                    filter_eco = eco_val
                as_of, as_of_ok = self._as_of_param(qs)
                if not as_of_ok:
                    return self.fail(422, "validation_failed", "Invalid as_of")
                filter_did = qs["deployment_id"][0] if "deployment_id" in qs else None
                status, payload = store.get_exposures(
                    role, team_id, filter_did, filter_eco, limit, after_pair, as_of
                )
                return self.send_json(status, payload)

            if route_kind == "post_advisory_exploited":
                with store.lock:
                    if path_id not in store.advisories:
                        return self.fail(404, "not_found", "Unknown advisory_id")
            elif route_kind in ("post_scan", "post_change"):
                with store.lock:
                    if path_id not in store.deployments:
                        return self.fail(404, "not_found", "Unknown deployment_id")

            idem_key = self._get_idempotency_key()
            if idem_key is None:
                return self.fail(422, "validation_failed", "Missing or invalid Idempotency-Key")
            body = self._read_json_object()
            if body is None:
                return self.fail(422, "validation_failed", "Invalid JSON body")

            canon_path = "/" + "/".join(segs)

            if route_kind == "post_tokens":
                if not self._validate_post_tokens(body):
                    return self.fail(422, "validation_failed", "Invalid token request body")
                status, payload = store.post_tokens(caller_id, idem_key, canon_path, body)
                return self.send_json(status, payload)
            if route_kind == "post_releases":
                if not self._validate_post_releases(body):
                    return self.fail(422, "validation_failed", "Invalid release body")
                status, payload = store.post_releases(caller_id, idem_key, canon_path, body)
                return self.send_json(status, payload)
            if route_kind == "post_advisories":
                if not self._validate_post_advisories(body):
                    return self.fail(422, "validation_failed", "Invalid advisory body")
                status, payload = store.post_advisories(caller_id, idem_key, canon_path, body)
                return self.send_json(status, payload)
            if route_kind == "post_advisory_exploited":
                if set(body.keys()) != {"day"} or not is_int(body["day"]) or body["day"] < 0:
                    return self.fail(422, "validation_failed", "Invalid exploited body")
                status, payload = store.post_advisory_exploited(
                    caller_id, idem_key, canon_path, path_id, body
                )
                return self.send_json(status, payload)
            if route_kind == "post_scan":
                if not self._validate_post_scan(body):
                    return self.fail(422, "validation_failed", "Invalid scan body")
                status, payload = store.post_scan(
                    caller_id, idem_key, canon_path, path_id, body
                )
                return self.send_json(status, payload)
            if route_kind == "post_change":
                if not self._validate_post_change(body):
                    return self.fail(422, "validation_failed", "Invalid change body")
                status, payload = store.post_change(
                    caller_id, idem_key, canon_path, path_id, body
                )
                return self.send_json(status, payload)
            if route_kind == "post_plan":
                if (
                    set(body.keys()) != {"day", "slots"}
                    or not is_int(body["day"]) or body["day"] < 0
                    or not is_int(body["slots"]) or not (0 <= body["slots"] <= 1000)
                ):
                    return self.fail(422, "validation_failed", "Invalid plan body")
                status, payload = store.post_plan(caller_id, idem_key, canon_path, body)
                return self.send_json(status, payload)
            if route_kind == "post_yank":
                if not self._validate_post_yank(body):
                    return self.fail(422, "validation_failed", "Invalid yank body")
                status, payload = store.post_yank(caller_id, idem_key, canon_path, body)
                return self.send_json(status, payload)
            if route_kind == "post_freeze":
                if not self._validate_post_freeze(body):
                    return self.fail(422, "validation_failed", "Invalid freeze body")
                status, payload = store.post_freeze(
                    caller_id, role, team_id, idem_key, canon_path, body
                )
                return self.send_json(status, payload)

        @staticmethod
        def _validate_post_tokens(body: dict) -> bool:
            keys = set(body.keys())
            if keys == {"team_id", "token", "day"}:
                if parse_id(body["team_id"]) is None:
                    return False
            elif keys == {"role", "token", "day"}:
                if body["role"] not in ("feed", "scanner"):
                    return False
            else:
                return False
            tok = body["token"]
            day = body["day"]
            return isinstance(tok, str) and len(tok) >= 1 and is_int(day) and day >= 0

        @staticmethod
        def _validate_post_releases(body: dict) -> bool:
            keys = set(body.keys())
            if not keys.issubset({"ecosystem", "package", "version", "day", "requires"}):
                return False
            if not {"package", "version", "day"}.issubset(keys):
                return False
            eco = parse_ecosystem(body.get("ecosystem", "plain"))
            if eco is None:
                return False
            pkg = parse_pkg(body["package"])
            if pkg is None or parse_version_for(eco, body["version"]) is None:
                return False
            if not is_int(body["day"]) or body["day"] < 0:
                return False
            if "requires" in body:
                if parse_requires(body["requires"], eco, pkg) is None:
                    return False
            return True

        @staticmethod
        def _validate_post_advisories(body: dict) -> bool:
            eco = extract_ecosystem(
                body,
                {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            )
            if eco is None:
                return False
            return (
                parse_id(body["advisory_id"]) is not None
                and parse_pkg(body["package"]) is not None
                and parse_ranges(body["ranges"], eco) is not None
                and is_int(body["severity"]) and 0 <= body["severity"] <= 100
                and is_int(body["likelihood"]) and 0 <= body["likelihood"] <= 1000
                and is_int(body["day"]) and body["day"] >= 0
            )

        @staticmethod
        def _validate_post_scan(body: dict) -> bool:
            if set(body.keys()) != {"day", "packages"}:
                return False
            if not is_int(body["day"]) or body["day"] < 0:
                return False
            pkgs = body["packages"]
            if not isinstance(pkgs, list):
                return False
            seen: set[tuple[str, str]] = set()
            for item in pkgs:
                eco = extract_ecosystem(item, {"package", "version"})
                if eco is None:
                    return False
                p = parse_pkg(item["package"])
                v = parse_version_for(eco, item["version"])
                if p is None or v is None or (eco, p) in seen:
                    return False
                seen.add((eco, p))
            return True

        @staticmethod
        def _validate_post_change(body: dict) -> dict | None:
            keys = set(body.keys())
            if not keys.issubset({"day", "criticality", "windows"}) or "day" not in keys:
                return None
            if "criticality" not in keys and "windows" not in keys:
                return None
            if not is_int(body["day"]) or body["day"] < 0:
                return None
            out: dict = {"day": body["day"]}
            if "criticality" in keys:
                crit = body["criticality"]
                if not is_int(crit) or not (1 <= crit <= 5):
                    return None
                out["criticality"] = crit
            if "windows" in keys:
                wins = parse_windows(body["windows"])
                if wins is None:
                    return None
                out["windows"] = wins
            return out

        @staticmethod
        def _validate_post_yank(body: dict) -> bool:
            eco = extract_ecosystem(body, {"package", "version", "day"})
            if eco is None:
                return False
            return (
                parse_pkg(body["package"]) is not None
                and parse_version_for(eco, body["version"]) is not None
                and is_int(body["day"]) and body["day"] >= 0
            )

        @staticmethod
        def _validate_post_freeze(body: dict) -> bool:
            if set(body.keys()) != {"deployment_id", "from", "until", "day"}:
                return False
            did = parse_id(body["deployment_id"])
            fday, frm, until = body["day"], body["from"], body["until"]
            return (
                did is not None
                and is_int(fday) and fday >= 0
                and is_int(frm) and frm >= fday
                and is_int(until) and until >= frm
            )

    return Handler


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
:root { color-scheme: light dark; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
body { margin: 0; padding: 1.5rem; background: #111827; color: #f3f4f6; }
main { max-width: 1100px; margin: 0 auto; }
h1 { font-size: 1.35rem; margin: 0 0 1rem; }
.bar { display: flex; flex-wrap: wrap; gap: .6rem; align-items: end; margin-bottom: 1rem; }
.field { display: flex; flex-direction: column; gap: .25rem; font-size: .8rem; color: #9ca3af; }
input, select, button { font: inherit; padding: .45rem .6rem; border-radius: .4rem; border: 1px solid #4b5563; background: #1f2937; color: #f9fafb; }
button { cursor: pointer; background: #2563eb; border-color: #2563eb; }
button.secondary { background: #374151; border-color: #4b5563; }
.error { margin: 1rem 0; padding: .75rem 1rem; border-radius: .4rem; background: #7f1d1d; border: 1px solid #ef4444; color: #fee2e2; }
.summary { display: flex; flex-wrap: wrap; gap: .75rem; margin: 1rem 0; }
.metric { flex: 1 1 150px; padding: .75rem; background: #1f2937; border: 1px solid #374151; border-radius: .5rem; }
.metric .label { display: block; font-size: .75rem; color: #9ca3af; margin-bottom: .25rem; }
.metric .value { font-size: 1.35rem; font-variant-numeric: tabular-nums; }
.exposures { display: grid; gap: .5rem; }
.exposure { display: grid; grid-template-columns: 1.4fr 1.2fr 1fr .7fr .8fr; gap: .6rem; padding: .55rem .75rem; background: #1f2937; border: 1px solid #374151; border-radius: .4rem; font-size: .9rem; }
@media (max-width: 700px) { .exposure { grid-template-columns: 1fr 1fr; } }
</style>
</head>
<body>
<main>
  <h1>Exposure dashboard</h1>
  <div class="bar">
    <label class="field" for="dashboard-token">Ops token
      <input data-testid="dashboard-token" id="dashboard-token" type="text" autocomplete="off" spellcheck="false">
    </label>
    <button data-testid="dashboard-open" id="dashboard-open" type="button">Open</button>
    <button data-testid="dashboard-refresh" id="dashboard-refresh" class="secondary" type="button">Refresh</button>
  </div>
  <div data-testid="dashboard-error" id="dashboard-error" class="error" role="alert" style="display:none"></div>
  <div class="bar">
    <label class="field" for="exposures-ecosystem">Ecosystem
      <select data-testid="exposures-ecosystem" id="exposures-ecosystem">
        <option value="">all ecosystems</option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
      </select>
    </label>
  </div>
  <section id="fleet" style="display:none">
    <div class="summary">
      <div class="metric"><span class="label">Day</span><span class="value" data-testid="summary-day" id="summary-day"></span></div>
      <div class="metric"><span class="label">Open exposures</span><span class="value" data-testid="summary-open-exposures" id="summary-open-exposures"></span></div>
      <div class="metric"><span class="label">Overdue</span><span class="value" data-testid="summary-overdue" id="summary-overdue"></span></div>
      <div class="metric"><span class="label">Exploited open</span><span class="value" data-testid="summary-exploited-open" id="summary-exploited-open"></span></div>
      <div class="metric"><span class="label">Risk</span><span class="value" data-testid="summary-risk" id="summary-risk"></span></div>
    </div>
    <div data-testid="exposures" id="exposures" class="exposures"></div>
  </section>
</main>
<script>
(function () {
  "use strict";
  var tokenInput = document.getElementById("dashboard-token");
  var openBtn = document.getElementById("dashboard-open");
  var refreshBtn = document.getElementById("dashboard-refresh");
  var errorEl = document.getElementById("dashboard-error");
  var fleetEl = document.getElementById("fleet");
  var selectEl = document.getElementById("exposures-ecosystem");
  var exposuresEl = document.getElementById("exposures");
  var summaryFields = ["day", "open_exposures", "overdue", "exploited_open", "risk"];
  var loadSeq = 0;
  var opened = false;

  function clearFleet() {
    exposuresEl.replaceChildren();
    for (var i = 0; i < summaryFields.length; i += 1) {
      var el = document.getElementById("summary-" + summaryFields[i].replace(/_/g, "-"));
      if (el) { el.textContent = ""; }
    }
    fleetEl.style.display = "none";
  }

  function showError(message) {
    clearFleet();
    errorEl.textContent = message || "Unable to load the fleet";
    errorEl.style.display = "block";
  }

  function getJson(path, token) {
    return fetch(path, {
      method: "GET",
      cache: "no-store",
      headers: { "Authorization": "Bearer " + token }
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
        if (!res.ok) {
          var msg = data && data.error && data.error.message
            ? data.error.message : ("Request failed (" + res.status + ")");
          throw new Error(msg);
        }
        return data;
      });
    });
  }

  function exposuresPath(ecosystem) {
    var params = new URLSearchParams();
    params.set("limit", "50");
    if (ecosystem) { params.set("ecosystem", ecosystem); }
    return "/exposures?" + params.toString();
  }

  function renderExposures(rows) {
    exposuresEl.replaceChildren();
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var base = "exposure-" + row.deployment_id + "/" + row.advisory_id;
      var rowEl = document.createElement("div");
      rowEl.className = "exposure";
      rowEl.setAttribute("data-testid", base);

      var pkgEl = document.createElement("span");
      pkgEl.setAttribute("data-testid", base + "-package");
      pkgEl.textContent = row.ecosystem + " " + row.package;

      var verEl = document.createElement("span");
      verEl.setAttribute("data-testid", base + "-version");
      verEl.textContent = String(row.version);

      var dueEl = document.createElement("span");
      dueEl.setAttribute("data-testid", base + "-due");
      dueEl.textContent = String(row.fix_by);

      var stateEl = document.createElement("span");
      stateEl.setAttribute("data-testid", base + "-state");
      stateEl.textContent = row.exploited ? "exploited" : (row.overdue ? "overdue" : "open");

      rowEl.appendChild(pkgEl);
      rowEl.appendChild(verEl);
      rowEl.appendChild(dueEl);
      rowEl.appendChild(stateEl);
      exposuresEl.appendChild(rowEl);
    }
  }

  function load() {
    var seq = ++loadSeq;
    var token = tokenInput.value;
    var ecosystem = selectEl.value;
    Promise.all([
      getJson("/summary", token),
      getJson(exposuresPath(ecosystem), token)
    ]).then(function (results) {
      if (seq !== loadSeq) { return; }
      var summary = results[0];
      var page = results[1];
      errorEl.textContent = "";
      errorEl.style.display = "none";
      for (var i = 0; i < summaryFields.length; i += 1) {
        var field = summaryFields[i];
        var el = document.getElementById("summary-" + field.replace(/_/g, "-"));
        el.textContent = String(summary[field]);
      }
      renderExposures(page.exposures || []);
      fleetEl.style.display = "block";
      opened = true;
    }).catch(function (err) {
      if (seq !== loadSeq) { return; }
      opened = false;
      showError(err && err.message ? err.message : "Unable to load the fleet");
    });
  }

  openBtn.addEventListener("click", load);
  refreshBtn.addEventListener("click", load);
  selectEl.addEventListener("change", function () {
    if (opened) { load(); }
  });
})();
</script>
</body>
</html>
"""


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 256
    daemon_threads = True


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get(
        "EXPOSURE_DATA_DIR",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
    )
    db_path = os.path.join(data_dir, "exposure.db")
    store = ExposureStore(db_path)
    print(f"exposure listening on 0.0.0.0:{port} (db={db_path})", flush=True)
    Server(("0.0.0.0", port), make_handler(store)).serve_forever()


if __name__ == "__main__":
    main()
