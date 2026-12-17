"""Exposure Stage 1 HTTP service."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

PKG_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
VER_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z"
)
INT_STR_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")

EXPORT_FORMAT = "exposure-stage1-export-v1"
EXPORT_SALT = b"exposure-stage1-export-integrity-v1"

IDEMPOTENT_ROUTES = {
    "/tokens",
    "/releases",
    "/advisories",
    "/plans",
}


def is_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def parse_version(val: object) -> tuple[int, int, int] | None:
    if not isinstance(val, str):
        return None
    m = VER_RE.fullmatch(val)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_pkg(val: object) -> str | None:
    if not isinstance(val, str) or not PKG_RE.fullmatch(val):
        return None
    return val


def parse_id(val: object) -> str | None:
    if not isinstance(val, str) or not ID_RE.fullmatch(val):
        return None
    return val


def parse_ranges(val: object) -> list[dict] | None:
    if not isinstance(val, list) or not (1 <= len(val) <= 10):
        return None
    out: list[dict] = []
    for item in val:
        if not isinstance(item, dict) or set(item.keys()) != {"introduced", "fixed"}:
            return None
        intro = item["introduced"]
        fixed = item["fixed"]
        intro_v = None
        fixed_v = None
        if intro is not None:
            intro_v = parse_version(intro)
            if intro_v is None:
                return None
        if fixed is not None:
            fixed_v = parse_version(fixed)
            if fixed_v is None:
                return None
        if intro_v is not None and fixed_v is not None and intro_v >= fixed_v:
            return None
        out.append({"introduced": intro, "fixed": fixed})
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


def version_in_ranges(
    ver_t: tuple[int, int, int], parsed_ranges: list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]]
) -> bool:
    for intro_t, fixed_t in parsed_ranges:
        if (intro_t is None or ver_t >= intro_t) and (fixed_t is None or ver_t < fixed_t):
            return True
    return False


def compile_ranges(
    ranges: list[dict],
) -> list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]]:
    out = []
    for r in ranges:
        intro_t = parse_version(r["introduced"]) if r["introduced"] is not None else None
        fixed_t = parse_version(r["fixed"]) if r["fixed"] is not None else None
        out.append((intro_t, fixed_t))
    return out


def canon_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def export_digest(state_obj: dict) -> str:
    payload = canon_json(state_obj).encode("utf-8")
    return hashlib.sha256(EXPORT_SALT + payload).hexdigest()


def reject_json_constant(val: str) -> None:
    raise ValueError(f"Invalid JSON constant: {val}")


class ExposureStore:
    """Thread-safe, SQLite-WAL-backed store for Exposure Stage 1."""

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
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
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
            """
        )

    def _reset_memory(self) -> None:
        self.highest_day: int = 0
        self.teams: set[str] = set()
        self.active_tokens: dict[str, str] = {}  # token -> caller_id
        self.caller_token: dict[str, str] = {}  # caller_id -> token
        self.used_tokens: set[str] = set()
        self.deployments: dict[str, dict] = {}  # deployment_id -> dict
        self.releases: dict[tuple[str, str], int] = {}  # (pkg, ver) -> day
        self.releases_by_pkg: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.advisories: dict[str, dict] = {}  # advisory_id -> dict
        self.advisories_by_pkg: dict[str, list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}  # (dep_id, adv_id) -> dict
        self.plans: dict[int, dict] = {}  # day -> dict
        self.idempotency: dict[tuple[str, str], dict] = {}  # (caller_id, key) -> dict

    def _load_from_db(self) -> None:
        with self.lock:
            self._reset_memory()
            row = self.conn.execute(
                "SELECT v FROM meta WHERE k = 'highest_day'"
            ).fetchone()
            if row is not None:
                self.highest_day = int(row["v"])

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
                pkgs_list = json.loads(r["packages_json"])
                pkgs_map = {p["package"]: p["version"] for p in pkgs_list}
                self.deployments[r["deployment_id"]] = {
                    "deployment_id": r["deployment_id"],
                    "team_id": r["team_id"],
                    "criticality": int(r["criticality"]),
                    "windows": json.loads(r["windows_json"]),
                    "windows_set": set(json.loads(r["windows_json"])),
                    "packages": pkgs_map,
                    "last_scan_day": r["last_scan_day"],
                }

            for r in self.conn.execute("SELECT package, version, day FROM releases"):
                pkg = r["package"]
                ver = r["version"]
                vt = parse_version(ver)
                assert vt is not None
                self.releases[(pkg, ver)] = int(r["day"])
                self.releases_by_pkg.setdefault(pkg, []).append((vt, ver))
            for pkg in self.releases_by_pkg:
                self.releases_by_pkg[pkg].sort(key=lambda x: x[0])

            for r in self.conn.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
            ):
                ranges = json.loads(r["ranges_json"])
                adv = {
                    "advisory_id": r["advisory_id"],
                    "package": r["package"],
                    "ranges": ranges,
                    "compiled_ranges": compile_ranges(ranges),
                    "severity": int(r["severity"]),
                    "likelihood": int(r["likelihood"]),
                    "published_day": int(r["published_day"]),
                    "exploited_day": r["exploited_day"],
                }
                self.advisories[adv["advisory_id"]] = adv
                self.advisories_by_pkg.setdefault(adv["package"], []).append(
                    adv["advisory_id"]
                )

            for r in self.conn.execute(
                "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
            ):
                self.exposures[(r["deployment_id"], r["advisory_id"])] = {
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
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
            {"package": p, "version": dep["packages"][p]}
            for p in sorted(dep["packages"].keys())
        ]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": pkgs,
            "last_scan_day": dep["last_scan_day"],
        }

    @staticmethod
    def _advisory_dto(adv: dict) -> dict:
        return {
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "ranges": [dict(r) for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def _exposure_dto(self, exp: dict) -> dict:
        adv = self.advisories[exp["advisory_id"]]
        return {
            "deployment_id": exp["deployment_id"],
            "advisory_id": exp["advisory_id"],
            "package": exp["package"],
            "version": exp["version"],
            "opened_day": exp["opened_day"],
            "fix_by": exp["fix_by"],
            "exploited": adv["exploited_day"] is not None,
            "overdue": self.highest_day > exp["fix_by"],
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
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canon: str,
        status: int,
        response: dict,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO idempotency (caller_id, idempotency_key, path, body_canon, status, response_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (caller_id, idem_key, path, body_canon, status, json.dumps(response)),
        )

    def _save_idempotency(
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canon: str,
        status: int,
        response: dict,
    ) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self._record_idempotency_sql(
                caller_id, idem_key, path, body_canon, status, response
            )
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
                {
                    "error": {
                        "code": "idempotency_key_reuse",
                        "message": "Idempotency-Key reused with different path or body",
                    }
                },
            )
        return rec["status"], rec["response"]

    @staticmethod
    def _error(code: str, message: str) -> dict:
        return {"error": {"code": code, "message": message}}

    # ---- Test endpoints ----

    def reset(self, data: dict) -> tuple[int, dict | None]:
        if set(data.keys()) != {
            "teams",
            "deployments",
            "feed_token",
            "scanner_token",
            "ops_token",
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

        dep_rows: list[tuple[str, str, int, str, str, None]] = []
        deps_mem: dict[str, dict] = {}
        for d in deps_raw:
            if not isinstance(d, dict) or set(d.keys()) != {
                "deployment_id",
                "team_id",
                "criticality",
                "windows",
            }:
                return 422, self._error("validation_failed", "Invalid deployment entry")
            did = parse_id(d["deployment_id"])
            tid = parse_id(d["team_id"])
            crit = d["criticality"]
            wins = parse_windows(d["windows"])
            if (
                did is None
                or did in deps_mem
                or tid is None
                or tid not in teams_set
                or not is_int(crit)
                or not (1 <= crit <= 5)
                or wins is None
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

        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta",
                    "teams",
                    "tokens",
                    "deployments",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")
                self.conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('highest_day', '0')"
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(tid,) for tid in teams_set],
                )
                self.conn.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?)",
                    token_rows,
                )
                self.conn.executemany(
                    """
                    INSERT INTO deployments
                        (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    dep_rows,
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
                {"package": p, "version": v, "day": d}
                for (p, v), d in sorted(self.releases.items())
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
                    "upgrades": list(p["upgrades"]),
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
            state_obj = {
                "highest_day": self.highest_day,
                "teams": sorted(self.teams),
                "tokens": tokens_list,
                "deployments": deployments_list,
                "releases": releases_list,
                "advisories": advisories_list,
                "exposures": exposures_list,
                "plans": plans_list,
                "idempotency": idem_list,
            }
            doc = {
                "format": EXPORT_FORMAT,
                "state": state_obj,
                "digest": export_digest(state_obj),
            }
            return 200, doc

    def import_state(self, doc: dict) -> tuple[int, dict | None]:
        if set(doc.keys()) != {"format", "state", "digest"}:
            return 422, self._error("validation_failed", "Invalid export format")
        if doc["format"] != EXPORT_FORMAT or not isinstance(doc["state"], dict):
            return 422, self._error("validation_failed", "Unsupported export format")
        if not isinstance(doc["digest"], str) or doc["digest"] != export_digest(
            doc["state"]
        ):
            return 422, self._error("validation_failed", "Invalid export digest")

        st = doc["state"]
        expected_state_keys = {
            "highest_day",
            "teams",
            "tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        }
        if set(st.keys()) != expected_state_keys:
            return 422, self._error("validation_failed", "Invalid export state keys")

        highest_day = st["highest_day"]
        if not is_int(highest_day) or highest_day < 0:
            return 422, self._error("validation_failed", "Invalid highest_day")

        if not isinstance(st["teams"], list):
            return 422, self._error("validation_failed", "Invalid teams")
        teams_set: set[str] = set()
        for tid in st["teams"]:
            if parse_id(tid) is None or tid in teams_set:
                return 422, self._error("validation_failed", "Invalid team in import")
            teams_set.add(tid)

        expected_callers = {"feed", "scanner", "ops"} | {f"team:{t}" for t in teams_set}
        if not isinstance(st["tokens"], list):
            return 422, self._error("validation_failed", "Invalid tokens")
        active_tokens: dict[str, str] = {}
        caller_token: dict[str, str] = {}
        used_tokens: set[str] = set()
        token_rows: list[tuple[str, str, int]] = []
        for t in st["tokens"]:
            if not isinstance(t, dict) or set(t.keys()) != {"token", "caller_id", "active"}:
                return 422, self._error("validation_failed", "Invalid token entry")
            tok = t["token"]
            cid = t["caller_id"]
            act = t["active"]
            if (
                not isinstance(tok, str)
                or not tok
                or tok in used_tokens
                or cid not in expected_callers
                or not isinstance(act, bool)
            ):
                return 422, self._error("validation_failed", "Invalid token fields")
            used_tokens.add(tok)
            token_rows.append((tok, cid, 1 if act else 0))
            if act:
                if cid in caller_token:
                    return 422, self._error("validation_failed", "Multiple active tokens for caller")
                active_tokens[tok] = cid
                caller_token[cid] = tok
        if set(caller_token.keys()) != expected_callers:
            return 422, self._error("validation_failed", "Missing active caller token")

        if not isinstance(st["releases"], list):
            return 422, self._error("validation_failed", "Invalid releases")
        releases: dict[tuple[str, str], int] = {}
        releases_by_pkg: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        release_rows: list[tuple[str, str, int]] = []
        for r in st["releases"]:
            if not isinstance(r, dict) or set(r.keys()) != {"package", "version", "day"}:
                return 422, self._error("validation_failed", "Invalid release entry")
            pkg = parse_pkg(r["package"])
            vt = parse_version(r["version"])
            rday = r["day"]
            if pkg is None or vt is None or not is_int(rday) or rday < 0 or rday > highest_day:
                return 422, self._error("validation_failed", "Invalid release fields")
            key = (pkg, r["version"])
            if key in releases:
                return 422, self._error("validation_failed", "Duplicate release")
            releases[key] = rday
            releases_by_pkg.setdefault(pkg, []).append((vt, r["version"]))
            release_rows.append((pkg, r["version"], rday))
        for pkg in releases_by_pkg:
            releases_by_pkg[pkg].sort(key=lambda x: x[0])

        if not isinstance(st["deployments"], list):
            return 422, self._error("validation_failed", "Invalid deployments")
        deployments: dict[str, dict] = {}
        dep_rows: list[tuple[str, str, int, str, str, int | None]] = []
        for d in st["deployments"]:
            if not isinstance(d, dict) or set(d.keys()) != {
                "deployment_id",
                "team_id",
                "criticality",
                "windows",
                "packages",
                "last_scan_day",
            }:
                return 422, self._error("validation_failed", "Invalid deployment entry")
            did = parse_id(d["deployment_id"])
            tid = parse_id(d["team_id"])
            crit = d["criticality"]
            wins = parse_windows(d["windows"])
            lsd = d["last_scan_day"]
            pkgs_raw = d["packages"]
            if (
                did is None
                or did in deployments
                or tid is None
                or tid not in teams_set
                or not is_int(crit)
                or not (1 <= crit <= 5)
                or wins is None
                or not isinstance(pkgs_raw, list)
            ):
                return 422, self._error("validation_failed", "Invalid deployment fields")
            if lsd is not None and (not is_int(lsd) or lsd < 0 or lsd > highest_day):
                return 422, self._error("validation_failed", "Invalid last_scan_day")
            pkgs_map: dict[str, str] = {}
            for pitem in pkgs_raw:
                if not isinstance(pitem, dict) or set(pitem.keys()) != {"package", "version"}:
                    return 422, self._error("validation_failed", "Invalid deployment package")
                pkg = parse_pkg(pitem["package"])
                ver = pitem["version"]
                if pkg is None or pkg in pkgs_map or parse_version(ver) is None or (pkg, ver) not in releases:
                    return 422, self._error("validation_failed", "Invalid deployment package release")
                pkgs_map[pkg] = ver
            deployments[did] = {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
                "windows_set": set(wins),
                "packages": pkgs_map,
                "last_scan_day": lsd,
            }
            pkgs_dto = [{"package": p, "version": pkgs_map[p]} for p in sorted(pkgs_map.keys())]
            dep_rows.append((did, tid, crit, json.dumps(wins), json.dumps(pkgs_dto), lsd))

        if not isinstance(st["advisories"], list):
            return 422, self._error("validation_failed", "Invalid advisories")
        advisories: dict[str, dict] = {}
        advisories_by_pkg: dict[str, list[str]] = {}
        adv_rows: list[tuple] = []
        for a in st["advisories"]:
            if not isinstance(a, dict) or set(a.keys()) != {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            }:
                return 422, self._error("validation_failed", "Invalid advisory entry")
            aid = parse_id(a["advisory_id"])
            pkg = parse_pkg(a["package"])
            ranges = parse_ranges(a["ranges"])
            sev = a["severity"]
            lik = a["likelihood"]
            pday = a["published_day"]
            eday = a["exploited_day"]
            if (
                aid is None
                or aid in advisories
                or pkg is None
                or ranges is None
                or not is_int(sev)
                or not (0 <= sev <= 100)
                or not is_int(lik)
                or not (0 <= lik <= 1000)
                or not is_int(pday)
                or pday < 0
                or pday > highest_day
            ):
                return 422, self._error("validation_failed", "Invalid advisory fields")
            if eday is not None and (not is_int(eday) or eday < 0 or eday > highest_day):
                return 422, self._error("validation_failed", "Invalid exploited_day")
            advisories[aid] = {
                "advisory_id": aid,
                "package": pkg,
                "ranges": ranges,
                "compiled_ranges": compile_ranges(ranges),
                "severity": sev,
                "likelihood": lik,
                "published_day": pday,
                "exploited_day": eday,
            }
            advisories_by_pkg.setdefault(pkg, []).append(aid)
            adv_rows.append((aid, pkg, json.dumps(ranges), sev, lik, pday, eday))

        if not isinstance(st["exposures"], list):
            return 422, self._error("validation_failed", "Invalid exposures")
        exposures: dict[tuple[str, str], dict] = {}
        exp_rows: list[tuple] = []
        for e in st["exposures"]:
            if not isinstance(e, dict) or set(e.keys()) != {
                "deployment_id",
                "advisory_id",
                "package",
                "version",
                "opened_day",
                "fix_by",
            }:
                return 422, self._error("validation_failed", "Invalid exposure entry")
            did = e["deployment_id"]
            aid = e["advisory_id"]
            pkg = e["package"]
            ver = e["version"]
            oday = e["opened_day"]
            fby = e["fix_by"]
            if (
                not isinstance(did, str)
                or did not in deployments
                or not isinstance(aid, str)
                or aid not in advisories
                or (did, aid) in exposures
                or not is_int(oday)
                or oday < 0
                or oday > highest_day
                or not is_int(fby)
            ):
                return 422, self._error("validation_failed", "Invalid exposure fields")
            adv = advisories[aid]
            dep = deployments[did]
            if pkg != adv["package"] or dep["packages"].get(pkg) != ver:
                return 422, self._error("validation_failed", "Inconsistent exposure")
            vt = parse_version(ver)
            if vt is None or not version_in_ranges(vt, adv["compiled_ranges"]):
                return 422, self._error("validation_failed", "Exposure version not in advisory ranges")
            exposures[(did, aid)] = {
                "deployment_id": did,
                "advisory_id": aid,
                "package": pkg,
                "version": ver,
                "opened_day": oday,
                "fix_by": fby,
            }
            exp_rows.append((did, aid, pkg, ver, oday, fby))

        if not isinstance(st["plans"], list):
            return 422, self._error("validation_failed", "Invalid plans")
        plans: dict[int, dict] = {}
        plan_rows: list[tuple] = []
        for p in st["plans"]:
            if not isinstance(p, dict) or set(p.keys()) != {"day", "slots", "upgrades"}:
                return 422, self._error("validation_failed", "Invalid plan entry")
            pday = p["day"]
            slots = p["slots"]
            ups = p["upgrades"]
            if (
                not is_int(pday)
                or pday < 0
                or pday > highest_day
                or pday in plans
                or not is_int(slots)
                or not (0 <= slots <= 1000)
                or not isinstance(ups, list)
                or len(ups) > slots
            ):
                return 422, self._error("validation_failed", "Invalid plan fields")
            for u in ups:
                if not isinstance(u, dict) or set(u.keys()) != {
                    "deployment_id",
                    "package",
                    "version",
                }:
                    return 422, self._error("validation_failed", "Invalid plan upgrade")
                if (
                    parse_id(u["deployment_id"]) is None
                    or parse_pkg(u["package"]) is None
                    or parse_version(u["version"]) is None
                ):
                    return 422, self._error("validation_failed", "Invalid plan upgrade fields")
            plans[pday] = {"day": pday, "slots": slots, "upgrades": ups}
            plan_rows.append((pday, slots, json.dumps(ups)))

        if not isinstance(st["idempotency"], list):
            return 422, self._error("validation_failed", "Invalid idempotency")
        idem: dict[tuple[str, str], dict] = {}
        idem_rows: list[tuple] = []
        for rec in st["idempotency"]:
            if not isinstance(rec, dict) or set(rec.keys()) != {
                "caller_id",
                "idempotency_key",
                "path",
                "body_canon",
                "status",
                "response",
            }:
                return 422, self._error("validation_failed", "Invalid idempotency entry")
            cid = rec["caller_id"]
            ikey = rec["idempotency_key"]
            rpath = rec["path"]
            bcan = rec["body_canon"]
            status = rec["status"]
            resp = rec["response"]
            if (
                cid not in expected_callers
                or not isinstance(ikey, str)
                or not (1 <= len(ikey) <= 200)
                or (cid, ikey) in idem
                or not isinstance(rpath, str)
                or not isinstance(bcan, str)
                or not is_int(status)
                or not isinstance(resp, dict)
            ):
                return 422, self._error("validation_failed", "Invalid idempotency fields")
            idem[(cid, ikey)] = {
                "path": rpath,
                "body_canon": bcan,
                "status": status,
                "response": resp,
            }
            idem_rows.append((cid, ikey, rpath, bcan, status, json.dumps(resp)))

        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta",
                    "teams",
                    "tokens",
                    "deployments",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")
                self.conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('highest_day', ?)",
                    (str(highest_day),),
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(tid,) for tid in teams_set],
                )
                self.conn.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?)",
                    token_rows,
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
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    release_rows,
                )
                self.conn.executemany(
                    """
                    INSERT INTO advisories
                        (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    adv_rows,
                )
                self.conn.executemany(
                    """
                    INSERT INTO exposures
                        (deployment_id, advisory_id, package, version, opened_day, fix_by)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    exp_rows,
                )
                self.conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    plan_rows,
                )
                self.conn.executemany(
                    """
                    INSERT INTO idempotency
                        (caller_id, idempotency_key, path, body_canon, status, response_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    idem_rows,
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            self.highest_day = highest_day
            self.teams = teams_set
            self.active_tokens = active_tokens
            self.caller_token = caller_token
            self.used_tokens = used_tokens
            self.deployments = deployments
            self.releases = releases
            self.releases_by_pkg = releases_by_pkg
            self.advisories = advisories
            self.advisories_by_pkg = advisories_by_pkg
            self.exposures = exposures
            self.plans = plans
            self.idempotency = idem
            return 204, None

    # ---- Mutating API endpoints (called after token, role, path, body+idem validation) ----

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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            if "team_id" in body:
                tid = body["team_id"]
                if tid not in self.teams:
                    resp = self._error("not_found", "Unknown team_id")
                    self._save_idempotency(caller_id, idem_key, path, body_canon, 404, resp)
                    return 404, resp
                target_caller = f"team:{tid}"
                dto = {"team_id": tid, "day": day}
            else:
                role = body["role"]
                target_caller = role
                dto = {"role": role, "day": day}

            new_tok = body["token"]
            if new_tok in self.used_tokens:
                resp = self._error("token_taken", "Token is already in use or was previously used")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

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
                "path": path,
                "body_canon": body_canon,
                "status": 200,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            pkg = body["package"]
            ver = body["version"]
            if (pkg, ver) in self.releases:
                resp = self._error("already_released", "Package version already released")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            vt = parse_version(ver)
            assert vt is not None
            new_highest = max(self.highest_day, day)
            resp = {"release": {"package": pkg, "version": ver, "day": day}}

            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    (pkg, ver, day),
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

            self.releases[(pkg, ver)] = day
            lst = self.releases_by_pkg.setdefault(pkg, [])
            lst.append((vt, ver))
            lst.sort(key=lambda x: x[0])
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path,
                "body_canon": body_canon,
                "status": 201,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            aid = body["advisory_id"]
            if aid in self.advisories:
                resp = self._error("already_exists", "Advisory already exists")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            pkg = body["package"]
            ranges = body["ranges"]
            compiled = compile_ranges(ranges)
            sev = body["severity"]
            lik = body["likelihood"]
            fix_by = day + fix_window(sev)

            new_exposures: list[dict] = []
            for did, dep in self.deployments.items():
                cur_ver = dep["packages"].get(pkg)
                if cur_ver is not None:
                    vt = parse_version(cur_ver)
                    assert vt is not None
                    if version_in_ranges(vt, compiled):
                        new_exposures.append(
                            {
                                "deployment_id": did,
                                "advisory_id": aid,
                                "package": pkg,
                                "version": cur_ver,
                                "opened_day": day,
                                "fix_by": fix_by,
                            }
                        )

            new_highest = max(self.highest_day, day)
            adv_obj = {
                "advisory_id": aid,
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
                        (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day)
                    VALUES (?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (aid, pkg, json.dumps(ranges), sev, lik, day),
                )
                if new_exposures:
                    self.conn.executemany(
                        """
                        INSERT INTO exposures
                            (deployment_id, advisory_id, package, version, opened_day, fix_by)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in new_exposures
                        ],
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

            self.advisories[aid] = adv_obj
            self.advisories_by_pkg.setdefault(pkg, []).append(aid)
            for e in new_exposures:
                self.exposures[(e["deployment_id"], aid)] = e
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path,
                "body_canon": body_canon,
                "status": 201,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            adv = self.advisories[aid]
            if adv["exploited_day"] is not None:
                resp = self._error("already_exploited", "Advisory already flagged exploited")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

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
                "path": path,
                "body_canon": body_canon,
                "status": 200,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            new_pkgs_map: dict[str, str] = {}
            for item in body["packages"]:
                pkg = item["package"]
                ver = item["version"]
                if (pkg, ver) not in self.releases:
                    resp = self._error("unknown_release", f"Unreleased package version: {pkg} {ver}")
                    self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                    return 409, resp
                new_pkgs_map[pkg] = ver

            dep = self.deployments[did]
            # Determine exposure updates for this deployment
            to_delete: list[str] = []
            to_upsert: list[dict] = []

            existing_aids = [
                aid for (d, aid) in self.exposures.keys() if d == did
            ]
            existing_set = set(existing_aids)

            holding_aids: set[str] = set()
            for pkg, ver in new_pkgs_map.items():
                vt = parse_version(ver)
                assert vt is not None
                for aid in self.advisories_by_pkg.get(pkg, []):
                    adv = self.advisories[aid]
                    if version_in_ranges(vt, adv["compiled_ranges"]):
                        holding_aids.add(aid)
                        if (did, aid) in self.exposures:
                            old_exp = self.exposures[(did, aid)]
                            to_upsert.append(
                                {
                                    "deployment_id": did,
                                    "advisory_id": aid,
                                    "package": pkg,
                                    "version": ver,
                                    "opened_day": old_exp["opened_day"],
                                    "fix_by": old_exp["fix_by"],
                                }
                            )
                        else:
                            to_upsert.append(
                                {
                                    "deployment_id": did,
                                    "advisory_id": aid,
                                    "package": pkg,
                                    "version": ver,
                                    "opened_day": day,
                                    "fix_by": day + fix_window(adv["severity"]),
                                }
                            )

            for aid in existing_set:
                if aid not in holding_aids:
                    to_delete.append(aid)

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
                            (deployment_id, advisory_id, package, version, opened_day, fix_by)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in to_upsert
                        ],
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

            dep["packages"] = new_pkgs_map
            dep["last_scan_day"] = day
            for aid in to_delete:
                self.exposures.pop((did, aid), None)
            for e in to_upsert:
                self.exposures[(did, e["advisory_id"])] = e
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path,
                "body_canon": body_canon,
                "status": 200,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            dep = self.deployments[did]
            new_crit = body.get("criticality", dep["criticality"])
            if "windows" in body:
                parsed_wins = parse_windows(body["windows"])
                assert parsed_wins is not None
                new_wins = parsed_wins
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
                self._record_idempotency_sql(caller_id, idem_key, path, body_canon, 200, resp)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            dep["criticality"] = new_crit
            dep["windows"] = new_wins
            dep["windows_set"] = set(new_wins)
            self.highest_day = new_highest
            self.idempotency[(caller_id, idem_key)] = {
                "path": path,
                "body_canon": body_canon,
                "status": 200,
                "response": resp,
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
                resp = self._error("stale_time", "day is earlier than highest accepted day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

            if day in self.plans:
                resp = self._error("already_planned", "Plan already exists for day")
                self._save_idempotency(caller_id, idem_key, path, body_canon, 409, resp)
                return 409, resp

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
                "path": path,
                "body_canon": body_canon,
                "status": 201,
                "response": resp,
            }
            return 201, resp

    def _compute_plan(self, day: int, slots: int) -> list[dict]:
        if slots == 0:
            return []

        dow = day % 7
        # Group open exposures by (deployment_id, package) for deployments in window today
        grouped: dict[tuple[str, str], list[dict]] = {}
        for exp in self.exposures.values():
            did = exp["deployment_id"]
            dep = self.deployments[did]
            if dow not in dep["windows_set"]:
                continue
            grouped.setdefault((did, exp["package"]), []).append(exp)

        if not grouped:
            return []

        # Cache whether a given (advisory_id, version_tuple) closes the advisory
        closes_cache: dict[tuple[str, tuple[int, int, int]], bool] = {}

        def adv_closed_by(aid: str, vt: tuple[int, int, int]) -> bool:
            key = (aid, vt)
            res = closes_cache.get(key)
            if res is None:
                res = not version_in_ranges(vt, self.advisories[aid]["compiled_ranges"])
                closes_cache[key] = res
            return res

        candidates: list[tuple[int, int, int, int, str, str, str]] = []
        for (did, pkg), exps in grouped.items():
            rels = self.releases_by_pkg.get(pkg)
            if not rels:
                continue
            dep = self.deployments[did]
            cur_ver_str = dep["packages"].get(pkg)
            if cur_ver_str is None:
                continue
            cur_vt = parse_version(cur_ver_str)
            assert cur_vt is not None

            exp_weights = [
                (exp["advisory_id"], self._exposure_weight(exp, day), exp["fix_by"])
                for exp in exps
            ]

            best_score: tuple[int, int] | None = None
            best_ver_str: str | None = None
            best_min_fix_by: int = 0

            for vt, v_str in rels:
                if vt <= cur_vt:
                    continue
                c_weight = 0
                c_count = 0
                min_fby = None
                for aid, w, fby in exp_weights:
                    if adv_closed_by(aid, vt):
                        c_weight += w
                        c_count += 1
                        if min_fby is None or fby < min_fby:
                            min_fby = fby
                if c_count > 0:
                    score = (c_weight, c_count)
                    if best_score is None or score > best_score:
                        best_score = score
                        best_ver_str = v_str
                        best_min_fix_by = min_fby if min_fby is not None else 0

            if best_score is not None and best_ver_str is not None:
                candidates.append(
                    (
                        -best_score[0],
                        -best_score[1],
                        best_min_fix_by,
                        len(dep["windows"]),
                        did,
                        pkg,
                        best_ver_str,
                    )
                )

        candidates.sort()
        return [
            {"deployment_id": did, "package": pkg, "version": v_str}
            for _, _, _, _, did, pkg, v_str in candidates[:slots]
        ]

    # ---- Read endpoints ----

    def get_advisory(self, aid: str) -> tuple[int, dict]:
        with self.lock:
            adv = self.advisories.get(aid)
            if adv is None:
                return 404, self._error("not_found", "Unknown advisory_id")
            return 200, {"advisory": self._advisory_dto(adv)}

    def get_deployment(
        self, role: str, team_id: str | None, did: str
    ) -> tuple[int, dict]:
        with self.lock:
            dep = self.deployments.get(did)
            if dep is None or (role == "team" and dep["team_id"] != team_id):
                return 404, self._error("not_found", "Unknown deployment_id")
            return 200, {"deployment": self._deployment_dto(dep)}

    def get_exposures(
        self,
        role: str,
        team_id: str | None,
        filter_did: str | None,
        limit: int,
        after: tuple[str, str] | None,
    ) -> tuple[int, dict]:
        with self.lock:
            if filter_did is not None:
                dep = self.deployments.get(filter_did)
                if dep is None or (role == "team" and dep["team_id"] != team_id):
                    return 404, self._error("not_found", "Unknown deployment_id")

            keys = sorted(self.exposures.keys())
            items: list[dict] = []
            has_more = False
            for key in keys:
                did, _ = key
                if filter_did is not None and did != filter_did:
                    continue
                if role == "team" and self.deployments[did]["team_id"] != team_id:
                    continue
                if after is not None and key <= after:
                    continue
                if len(items) == limit:
                    has_more = True
                    break
                items.append(self._exposure_dto(self.exposures[key]))
            return 200, {"exposures": items, "has_more": has_more}

    def get_summary(self) -> tuple[int, dict]:
        with self.lock:
            d = self.highest_day
            open_count = len(self.exposures)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for exp in self.exposures.values():
                adv = self.advisories[exp["advisory_id"]]
                if d > exp["fix_by"]:
                    overdue_count += 1
                if adv["exploited_day"] is not None:
                    exploited_count += 1
                risk += self._exposure_weight(exp, d)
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
                if status != 204:
                    if body:
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body and status != 204:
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
            raw = self._read_body_bytes()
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

            # Unauthenticated operational/test routes
            if method == "GET" and norm_path == "/health":
                return self.send_json(200, {"status": "ok"})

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

            # Match known authenticated routes
            segs = [unquote(s) for s in norm_path.lstrip("/").split("/")] if norm_path != "/" else []

            # Route classification: (handler_name, path_param)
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
            elif method == "GET" and segs == ["summary"]:
                route_kind = "get_summary"

            if route_kind is None:
                return self.fail(404, "not_found", "Unknown endpoint")

            # Step 1: Token
            auth = self._auth()
            if auth is None:
                return
            caller_id, role, team_id = auth

            # Step 2: Role / permission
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
                "get_summary": {"ops"},
            }[route_kind]

            if role not in allowed_roles:
                return self.fail(403, "forbidden", "Caller not allowed for this endpoint")

            # Step 3: Path IDs (and GET read dispatch)
            if route_kind == "get_advisory":
                status, payload = store.get_advisory(path_id)
                return self.send_json(status, payload)

            if route_kind == "get_deployment":
                status, payload = store.get_deployment(role, team_id, path_id)
                return self.send_json(status, payload)

            if route_kind == "get_summary":
                status, payload = store.get_summary()
                return self.send_json(status, payload)

            if route_kind == "get_exposures":
                try:
                    qs = parse_qs(parsed_url.query, keep_blank_values=True, strict_parsing=False)
                except ValueError:
                    return self.fail(422, "validation_failed", "Invalid query string")
                for k, vals in qs.items():
                    if k not in ("deployment_id", "limit", "after") or len(vals) != 1:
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

                filter_did = qs["deployment_id"][0] if "deployment_id" in qs else None
                status, payload = store.get_exposures(
                    role, team_id, filter_did, limit, after_pair
                )
                return self.send_json(status, payload)

            # Check path id existence for mutating routes with path ids BEFORE reading/validating body
            if route_kind == "post_advisory_exploited":
                with store.lock:
                    if path_id not in store.advisories:
                        return self.fail(404, "not_found", "Unknown advisory_id")
            elif route_kind in ("post_scan", "post_change"):
                with store.lock:
                    if path_id not in store.deployments:
                        return self.fail(404, "not_found", "Unknown deployment_id")

            # Step 4: Idempotency-Key header & JSON body validation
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
                    or not is_int(body["day"])
                    or body["day"] < 0
                    or not is_int(body["slots"])
                    or not (0 <= body["slots"] <= 1000)
                ):
                    return self.fail(422, "validation_failed", "Invalid plan body")
                status, payload = store.post_plan(caller_id, idem_key, canon_path, body)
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
            if set(body.keys()) != {"package", "version", "day"}:
                return False
            return (
                parse_pkg(body["package"]) is not None
                and parse_version(body["version"]) is not None
                and is_int(body["day"])
                and body["day"] >= 0
            )

        @staticmethod
        def _validate_post_advisories(body: dict) -> bool:
            if set(body.keys()) != {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "day",
            }:
                return False
            return (
                parse_id(body["advisory_id"]) is not None
                and parse_pkg(body["package"]) is not None
                and parse_ranges(body["ranges"]) is not None
                and is_int(body["severity"])
                and 0 <= body["severity"] <= 100
                and is_int(body["likelihood"])
                and 0 <= body["likelihood"] <= 1000
                and is_int(body["day"])
                and body["day"] >= 0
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
            seen: set[str] = set()
            for item in pkgs:
                if not isinstance(item, dict) or set(item.keys()) != {"package", "version"}:
                    return False
                p = parse_pkg(item["package"])
                v = parse_version(item["version"])
                if p is None or v is None or p in seen:
                    return False
                seen.add(p)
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

    return Handler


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
