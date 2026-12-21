"""Comprehensive automated test suite for Exposure Stage 3."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import requests

try:
    import httpx  # type: ignore
except ImportError:  # pragma: no cover
    httpx = None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerProc:
    def __init__(self, data_dir: str, port: int | None = None, app_path: str | None = None) -> None:
        self.data_dir = data_dir
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.app_path = app_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        env["EXPOSURE_DATA_DIR"] = self.data_dir
        app_path = self.app_path
        self.proc = subprocess.Popen(
            [sys.executable, "-u", app_path],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"Server exited early: {out!r} {err!r}")
            try:
                r = requests.get(f"{self.base}/health", timeout=0.5)
                if r.status_code == 200:
                    return
            except requests.RequestException:
                time.sleep(0.05)
        raise RuntimeError("Server did not become healthy in time")

    def kill_ungraceful(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()
        self.proc = None

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()
        self.proc = None


class ExposureStage2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.mkdtemp(prefix="exposure_test_")
        cls.srv = ServerProc(os.path.join(cls.tmpdir, "db1"))
        cls.srv.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.stop()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self) -> None:
        self.base = self.srv.base
        self.fixture = {
            "teams": [
                {"team_id": "t1", "token": "tok-t1"},
                {"team_id": "t2", "token": "tok-t2"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1, 4]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 2, 4]},
            ],
            "feed_token": "tok-feed",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
        }
        r = requests.post(f"{self.base}/_test/reset", json=self.fixture, timeout=5)
        self.assertEqual(r.status_code, 204)

    @staticmethod
    def h(tok: str, idem: str | None = None) -> dict[str, str]:
        out = {"Authorization": f"Bearer {tok}"}
        if idem is not None:
            out["Idempotency-Key"] = idem
        return out

    def post_api(
        self, path: str, tok: str, key: str | None, body: dict, base: str | None = None
    ) -> requests.Response:
        return requests.post(
            f"{base or self.base}{path}", json=body, headers=self.h(tok, key), timeout=5
        )

    def test_health_and_reset_validation(self) -> None:
        r = requests.get(f"{self.base}/health", timeout=2)
        self.assertEqual(r.status_code, 200)

        bad_bodies = [
            "not-json",
            b"[]",
            b'{"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c", "extra": 1}',
            b'{"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "a", "ops_token": "c"}',
            b'{"teams": [{"team_id": "t1", "token": "tok"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": true, "windows": [0]}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}',
            b'{"teams": [{"team_id": "t1", "token": "tok"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}',
            b'{"teams": [{"team_id": "t1", "token": "tok"}], "deployments": [{"deployment_id": "d1", "team_id": "t2", "criticality": 3, "windows": [0]}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}',
            b'{"teams": [{"team_id": "t1", "token": "tok"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}',
        ]
        for raw in bad_bodies:
            res = requests.post(
                f"{self.base}/_test/reset",
                data=raw,
                headers={"Content-Type": "application/json"},
                timeout=2,
            )
            self.assertEqual(res.status_code, 422)
            self.assertEqual(res.json()["error"]["code"], "validation_failed")

        # Confirm previous reset state is intact
        res = requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-t1"), timeout=2)
        self.assertEqual(res.status_code, 200)

    def test_auth_roles_and_check_order(self) -> None:
        # Step 1: Token (401) beats role, path id, body, idem
        r = requests.post(
            f"{self.base}/deployments/unknown/scans",
            data="not-json",
            headers={"Authorization": "Bearer wrong"},
            timeout=2,
        )
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"]["code"], "unauthenticated")

        # Step 2: Role (403) beats path id, body, idem
        r = requests.post(
            f"{self.base}/deployments/unknown/scans",
            data="not-json",
            headers=self.h("tok-feed"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"]["code"], "forbidden")

        # Step 3: Path id (404) beats body, idem
        r = requests.post(
            f"{self.base}/deployments/unknown/scans",
            data="not-json",
            headers=self.h("tok-scanner"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json()["error"]["code"], "not_found")

        # Team cannot see another team's deployment -> 404 (not 403)
        r = requests.get(f"{self.base}/deployments/d3", headers=self.h("tok-t1"), timeout=2)
        self.assertEqual(r.status_code, 404)

        # Step 4: Body / Idempotency-Key validation (422) does NOT consume idem key
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "01.0.0", "day": 1},
            headers=self.h("tok-feed", "k-rel-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 422)

        # Now valid request with the SAME key k-rel-1 succeeds!
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.0.0", "day": 5},
            headers=self.h("tok-feed", "k-rel-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)

        # Advance day to 10
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.2.0", "day": 10},
            headers=self.h("tok-feed", "k-rel-2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)

        # Step 5 (repeated key) beats Step 6 (stale_time)
        r = requests.post(
            f"{self.base}/releases",
            json={"day": 5, "version": "1.0.0", "package": "libz"},
            headers=self.h("tok-feed", "k-rel-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json(), {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 5, "requires": []}})

        # Same key different body -> 409 idempotency_key_reuse
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.3.0", "day": 10},
            headers=self.h("tok-feed", "k-rel-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "idempotency_key_reuse")

        # Same key different path -> 409 idempotency_key_reuse
        r = requests.post(
            f"{self.base}/advisories",
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 10,
            },
            headers=self.h("tok-feed", "k-rel-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "idempotency_key_reuse")

        # New key with stale_time -> 409 stale_time, and repeating returns 409 stale_time
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.4.0", "day": 9},
            headers=self.h("tok-feed", "k-stale"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "stale_time")

        # Repeating k-stale even if day is still stale replays 409 stale_time
        r2 = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.4.0", "day": 9},
            headers=self.h("tok-feed", "k-stale"),
            timeout=2,
        )
        self.assertEqual(r2.status_code, 409)
        self.assertEqual(r2.json(), r.json())

        # NaN rejected as 422
        r = requests.post(
            f"{self.base}/releases",
            data=b'{"package":"libz","version":"1.4.0","day":NaN}',
            headers={**self.h("tok-feed", "k-nan"), "Content-Type": "application/json"},
            timeout=2,
        )
        self.assertEqual(r.status_code, 422)

    def test_tokens_rotation_and_idempotency_scope(self) -> None:
        # Use an idempotency key as feed
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.0.0", "day": 1},
            headers=self.h("tok-feed", "feed-k1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)

        # Rotate feed token
        r = requests.post(
            f"{self.base}/tokens",
            json={"role": "feed", "token": "tok-feed-2", "day": 2},
            headers=self.h("tok-ops", "tok-k1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"token": {"role": "feed", "day": 2}})

        # Old feed token is 401
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.1.0", "day": 2},
            headers=self.h("tok-feed", "feed-k2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 401)

        # New feed token keeps old idempotency keys!
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.0.0", "day": 1},
            headers=self.h("tok-feed-2", "feed-k1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json(), {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1, "requires": []}})

        # Reusing old revoked token -> 409 token_taken
        r = requests.post(
            f"{self.base}/tokens",
            json={"role": "scanner", "token": "tok-feed", "day": 2},
            headers=self.h("tok-ops", "tok-k2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "token_taken")

        # Unknown team_id -> 404, replayed on retry
        r = requests.post(
            f"{self.base}/tokens",
            json={"team_id": "no-such-team", "token": "tok-new-x", "day": 2},
            headers=self.h("tok-ops", "tok-k3"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 404)
        r2 = requests.post(
            f"{self.base}/tokens",
            json={"team_id": "no-such-team", "token": "tok-new-x", "day": 2},
            headers=self.h("tok-ops", "tok-k3"),
            timeout=2,
        )
        self.assertEqual(r2.status_code, 404)

        # Rotate team token
        r = requests.post(
            f"{self.base}/tokens",
            json={"team_id": "t1", "token": "tok-t1-new", "day": 3},
            headers=self.h("tok-ops", "tok-k4"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"token": {"team_id": "t1", "day": 3}})
        self.assertEqual(
            requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-t1"), timeout=2).status_code,
            401,
        )
        self.assertEqual(
            requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-t1-new"), timeout=2).status_code,
            200,
        )

        # Invalid token bodies
        for bad in [
            {"role": "ops", "token": "x", "day": 3},
            {"role": "feed", "team_id": "t1", "token": "x", "day": 3},
            {"token": "x", "day": 3},
            {"team_id": "t1", "token": "", "day": 3},
        ]:
            r = requests.post(
                f"{self.base}/tokens",
                json=bad,
                headers=self.h("tok-ops", "tok-bad"),
                timeout=2,
            )
            self.assertEqual(r.status_code, 422)

    def test_versions_ranges_exposures_lifecycle_and_pagination(self) -> None:
        # Release versions 1.0.0, 1.1.0, 1.9.0, 1.10.0
        for idx, ver in enumerate(["1.0.0", "1.1.0", "1.9.0", "1.10.0"]):
            r = requests.post(
                f"{self.base}/releases",
                json={"package": "libz", "version": ver, "day": 0},
                headers=self.h("tok-feed", f"rel-{idx}"),
                timeout=2,
            )
            self.assertEqual(r.status_code, 201)

        # Duplicate release -> 409
        r = requests.post(
            f"{self.base}/releases",
            json={"package": "libz", "version": "1.0.0", "day": 0},
            headers=self.h("tok-feed", "rel-dup"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "already_released")

        # Scan d1 with 1.0.0 on day 2
        r = requests.post(
            f"{self.base}/deployments/d1/scans",
            json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            headers=self.h("tok-scanner", "scan-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["deployment"]["last_scan_day"], 2)

        # Scan d3 with unreleased version -> 409 unknown_release
        r = requests.post(
            f"{self.base}/deployments/d3/scans",
            json={"day": 2, "packages": [{"package": "libz", "version": "2.0.0"}]},
            headers=self.h("tok-scanner", "scan-bad"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "unknown_release")

        # Publish advisory A1 (sev 90 -> +7), A2 (sev 75 -> +30) on day 3
        r = requests.post(
            f"{self.base}/advisories",
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 3,
            },
            headers=self.h("tok-feed", "adv-1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)

        r = requests.post(
            f"{self.base}/advisories",
            json={
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.9.0"}],
                "severity": 75,
                "likelihood": 50,
                "day": 3,
            },
            headers=self.h("tok-feed", "adv-2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 201)

        # Scan d2 with 1.9.0 on day 4 -> exposed to A1 (1.9.0 < 1.10.0) but NOT A2!
        r = requests.post(
            f"{self.base}/deployments/d2/scans",
            json={"day": 4, "packages": [{"package": "libz", "version": "1.9.0"}]},
            headers=self.h("tok-scanner", "scan-2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)

        # Check exposures pagination for ops with limit=2
        r = requests.get(f"{self.base}/exposures?limit=2", headers=self.h("tok-ops"), timeout=2)
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertTrue(data["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in data["exposures"]], [("d1", "A1"), ("d1", "A2")])

        # Page 2 using after=d1/A2
        r2 = requests.get(f"{self.base}/exposures?limit=2&after=d1/A2", headers=self.h("tok-ops"), timeout=2)
        self.assertEqual(r2.status_code, 200)
        self.assertFalse(r2.json()["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in r2.json()["exposures"]], [("d2", "A1")])

        # Team t2 sees 0 exposures, team t1 sees all 3 (d1, d2)
        rt2 = requests.get(f"{self.base}/exposures", headers=self.h("tok-t2"), timeout=2)
        self.assertEqual(rt2.json()["exposures"], [])
        self.assertEqual(
            requests.get(f"{self.base}/exposures?deployment_id=d3", headers=self.h("tok-t1"), timeout=2).status_code,
            404,
        )

        # Scan d1 with 1.1.0 on day 5 -> A1 and A2 BOTH STILL HOLD!
        # opened_day and fix_by MUST NOT change; version updates to 1.1.0!
        r = requests.post(
            f"{self.base}/deployments/d1/scans",
            json={"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]},
            headers=self.h("tok-scanner", "scan-3"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        exps = requests.get(f"{self.base}/exposures?deployment_id=d1", headers=self.h("tok-t1"), timeout=2).json()["exposures"]
        self.assertEqual(exps[0]["version"], "1.1.0")
        self.assertEqual(exps[0]["opened_day"], 3)
        self.assertEqual(exps[0]["fix_by"], 10)
        self.assertEqual(exps[1]["opened_day"], 3)
        self.assertEqual(exps[1]["fix_by"], 33)

        # Scan d1 with empty packages on day 6 -> closes A1 and A2
        r = requests.post(
            f"{self.base}/deployments/d1/scans",
            json={"day": 6, "packages": []},
            headers=self.h("tok-scanner", "scan-4"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        exps = requests.get(f"{self.base}/exposures?deployment_id=d1", headers=self.h("tok-t1"), timeout=2).json()["exposures"]
        self.assertEqual(exps, [])

        # Re-scan d1 with 1.0.0 on day 7 -> NEW exposures with opened_day=7!
        r = requests.post(
            f"{self.base}/deployments/d1/scans",
            json={"day": 7, "packages": [{"package": "libz", "version": "1.0.0"}]},
            headers=self.h("tok-scanner", "scan-5"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        exps = requests.get(f"{self.base}/exposures?deployment_id=d1", headers=self.h("tok-t1"), timeout=2).json()["exposures"]
        self.assertEqual(exps[0]["opened_day"], 7)
        self.assertEqual(exps[0]["fix_by"], 14)

    def test_changes_summary_and_planner(self) -> None:
        # Release pkg-a 1.0.0, 1.1.0, 1.2.0 and pkg-b 1.0.0, 2.0.0
        for i, (p, v) in enumerate([
            ("pkg-a", "1.0.0"), ("pkg-a", "1.1.0"), ("pkg-a", "1.2.0"),
            ("pkg-b", "1.0.0"), ("pkg-b", "2.0.0"),
        ]):
            self.assertEqual(
                requests.post(
                    f"{self.base}/releases",
                    json={"package": p, "version": v, "day": 0},
                    headers=self.h("tok-feed", f"r-{i}"),
                    timeout=2,
                ).status_code,
                201,
            )

        # Two advisories on pkg-a: A1 fixed in 1.1.0, A2 fixed in 1.2.0 (both affect 1.0.0)
        # Also a severity-0 advisory on pkg-b
        self.assertEqual(
            requests.post(
                f"{self.base}/advisories",
                json={"advisory_id": "A1", "package": "pkg-a", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 100, "day": 0},
                headers=self.h("tok-feed", "a1"),
                timeout=2,
            ).status_code,
            201,
        )
        self.assertEqual(
            requests.post(
                f"{self.base}/advisories",
                json={"advisory_id": "A2", "package": "pkg-a", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 100, "day": 0},
                headers=self.h("tok-feed", "a2"),
                timeout=2,
            ).status_code,
            201,
        )
        self.assertEqual(
            requests.post(
                f"{self.base}/advisories",
                json={"advisory_id": "A3", "package": "pkg-b", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 0, "likelihood": 0, "day": 0},
                headers=self.h("tok-feed", "a3"),
                timeout=2,
            ).status_code,
            201,
        )

        # d1 (windows [0, 3], crit 3) runs pkg-a 1.0.0 and pkg-b 1.0.0
        self.assertEqual(
            requests.post(
                f"{self.base}/deployments/d1/scans",
                json={"day": 0, "packages": [{"package": "pkg-b", "version": "1.0.0"}, {"package": "pkg-a", "version": "1.0.0"}]},
                headers=self.h("tok-scanner", "s1"),
                timeout=2,
            ).status_code,
            200,
        )
        # Check packages returned in sorted package order
        dep1 = requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-ops"), timeout=2).json()["deployment"]
        self.assertEqual(
            dep1["packages"],
            [
                {"ecosystem": "plain", "package": "pkg-a", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "pkg-b", "version": "1.0.0"},
            ],
        )

        # Flag A1 exploited on day 0
        self.assertEqual(
            requests.post(
                f"{self.base}/advisories/A1/exploited",
                json={"day": 0},
                headers=self.h("tok-feed", "ex1"),
                timeout=2,
            ).status_code,
            200,
        )

        # Summary on day 0:
        # A1 weight = 3 * 50 * 10 * 1 = 1500
        # A2 weight = 3 * 50 * 1 * 1 = 150
        # A3 weight = 0
        # total risk = 1650
        sum0 = requests.get(f"{self.base}/summary", headers=self.h("tok-ops"), timeout=2).json()
        self.assertEqual(sum0, {"day": 0, "open_exposures": 3, "overdue": 0, "exploited_open": 1, "risk": 1650})

        # Change d1 criticality to 5 and windows to [1, 4] on day 1
        r = requests.post(
            f"{self.base}/deployments/d1/changes",
            json={"day": 1, "criticality": 5, "windows": [4, 1]},
            headers=self.h("tok-ops", "ch1"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["deployment"]["windows"], [1, 4])

        # Request plan on day 1 (d1 window includes 1 % 7 == 1), slots=5.
        # Highest-weight exposure A1 walks to the oldest closing release, 1.1.0;
        # pkg-b's exposure (even though severity=0) closes at 2.0.0.
        plan1 = requests.post(
            f"{self.base}/plans",
            json={"day": 1, "slots": 5},
            headers=self.h("tok-ops", "pl1"),
            timeout=2,
        )
        self.assertEqual(plan1.status_code, 201)
        upgrades = plan1.json()["plan"]["upgrades"]
        self.assertEqual(
            upgrades,
            [
                {"deployment_id": "d1", "ecosystem": "plain", "package": "pkg-a", "version": "1.1.0"},
                {"deployment_id": "d1", "ecosystem": "plain", "package": "pkg-b", "version": "2.0.0"},
            ],
        )

        # Duplicate plan on day 1 -> 409 already_planned
        r = requests.post(
            f"{self.base}/plans",
            json={"day": 1, "slots": 1},
            headers=self.h("tok-ops", "pl2"),
            timeout=2,
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "already_planned")

        # Plan changed nothing running on d1!
        dep1_after = requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-ops"), timeout=2).json()["deployment"]
        self.assertEqual(dep1_after["packages"][0]["version"], "1.0.0")

        # Advance to day 91 (A1 & A2 opened day 0 with sev 50 -> fix_by = 90, so day 91 is overdue!)
        self.assertEqual(
            requests.post(
                f"{self.base}/plans",
                json={"day": 91, "slots": 0},
                headers=self.h("tok-ops", "pl91"),
                timeout=2,
            ).status_code,
            201,
        )
        sum91 = requests.get(f"{self.base}/summary", headers=self.h("tok-ops"), timeout=2).json()
        # crit=5, day 91 > 90 (x5 overdue) for A1 and A2 (A3 fix_by=180 not overdue)
        # A1: 5 * 50 * 10 * 5 = 12500; A2: 5 * 50 * 1 * 5 = 1250; A3: 0 -> 13750
        self.assertEqual(sum91, {"day": 91, "open_exposures": 3, "overdue": 2, "exploited_open": 1, "risk": 13750})

    def test_crash_persistence_and_export_import(self) -> None:
        db_dir = os.path.join(self.tmpdir, "db_crash")
        s1 = ServerProc(db_dir)
        s1.start()
        try:
            self.assertEqual(
                requests.post(f"{s1.base}/_test/reset", json=self.fixture, timeout=5).status_code,
                204,
            )
            self.assertEqual(
                requests.post(
                    f"{s1.base}/releases",
                    json={"package": "libz", "version": "1.0.0", "day": 3},
                    headers=self.h("tok-feed", "k1"),
                    timeout=2,
                ).status_code,
                201,
            )
            self.assertEqual(
                requests.post(
                    f"{s1.base}/tokens",
                    json={"role": "feed", "token": "tok-feed-rot", "day": 4},
                    headers=self.h("tok-ops", "k2"),
                    timeout=2,
                ).status_code,
                200,
            )
            self.assertEqual(
                requests.post(
                    f"{s1.base}/deployments/d1/scans",
                    json={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    headers=self.h("tok-scanner", "k3"),
                    timeout=2,
                ).status_code,
                200,
            )
            exp = requests.get(f"{s1.base}/_test/export", timeout=5)
            self.assertEqual(exp.status_code, 200)
            exported_doc = exp.json()

            # Ungraceful kill!
            s1.kill_ungraceful()

            # Restart on same db_dir
            s1.start()
            # Rotated token works, old token does not
            self.assertEqual(
                requests.post(
                    f"{s1.base}/releases",
                    json={"package": "libz", "version": "1.0.0", "day": 3},
                    headers=self.h("tok-feed", "k1"),
                    timeout=2,
                ).status_code,
                401,
            )
            # Idempotency key survived crash & token rotation!
            replay = requests.post(
                f"{s1.base}/releases",
                json={"package": "libz", "version": "1.0.0", "day": 3},
                headers=self.h("tok-feed-rot", "k1"),
                timeout=2,
            )
            self.assertEqual(replay.status_code, 201)
            self.assertEqual(
                requests.get(f"{s1.base}/summary", headers=self.h("tok-ops"), timeout=2).json()["day"],
                5,
            )

            # Import into primary server self.srv
            # First test invalid imports -> 422 and state unchanged
            for bad_imp in [{}, self.fixture, {"format": "wrong", "state": {}, "digest": "x"}]:
                r = requests.post(f"{self.base}/_test/import", json=bad_imp, timeout=5)
                self.assertEqual(r.status_code, 422)
            # Tampered export -> 422
            tampered = json.loads(json.dumps(exported_doc))
            tampered["state"]["highest_day"] = 999
            self.assertEqual(
                requests.post(f"{self.base}/_test/import", json=tampered, timeout=5).status_code,
                422,
            )

            # Valid import -> 204
            r = requests.post(f"{self.base}/_test/import", json=exported_doc, timeout=5)
            self.assertEqual(r.status_code, 204)
            self.assertEqual(
                requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-ops"), timeout=2).json()["deployment"]["last_scan_day"],
                5,
            )
            self.assertEqual(
                requests.post(
                    f"{self.base}/releases",
                    json={"package": "libz", "version": "1.0.0", "day": 3},
                    headers=self.h("tok-feed-rot", "k1"),
                    timeout=2,
                ).status_code,
                201,
            )
        finally:
            s1.stop()

    def test_concurrency_and_max_scale(self) -> None:
        # 50 concurrent releases
        def post_rel(i: int):
            return requests.post(
                f"{self.base}/releases",
                json={"package": f"pkg-{i // 10}", "version": f"1.{i % 10}.0", "day": 0},
                headers=self.h("tok-feed", f"conc-{i}"),
                timeout=5,
            ).status_code

        with ThreadPoolExecutor(max_workers=50) as pool:
            statuses = list(pool.map(post_rel, range(50)))
        self.assertTrue(all(s == 201 for s in statuses), statuses)

        # Max-scale check: 20 teams, 300 deployments, 100 packages, 3000 releases (30/pkg), 600 advisories
        teams = [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(20)]
        deps = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20}",
                "criticality": (i % 5) + 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
            for i in range(300)
        ]
        big_fix = {
            "teams": teams,
            "deployments": deps,
            "feed_token": "tok-feed",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
        }
        t0 = time.time()
        self.assertEqual(
            requests.post(f"{self.base}/_test/reset", json=big_fix, timeout=10).status_code,
            204,
        )
        self.assertLess(time.time() - t0, 5.0)

        # Load via export/import-like fast calls: test 100 releases, 100 advisories, 50 scans, 1 plan
        with ThreadPoolExecutor(max_workers=20) as pool:
            rels = [
                (f"pkg-{p:02d}", f"1.{v}.0", f"r-{p}-{v}")
                for p in range(20)
                for v in range(10)
            ]
            res = list(
                pool.map(
                    lambda x: requests.post(
                        f"{self.base}/releases",
                        json={"package": x[0], "version": x[1], "day": 0},
                        headers=self.h("tok-feed", x[2]),
                        timeout=5,
                    ).status_code,
                    rels,
                )
            )
            self.assertTrue(all(s == 201 for s in res))

            advs = [
                (f"A{i:03d}", f"pkg-{i % 20:02d}", f"a-{i}")
                for i in range(100)
            ]
            res = list(
                pool.map(
                    lambda x: requests.post(
                        f"{self.base}/advisories",
                        json={
                            "advisory_id": x[0],
                            "package": x[1],
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
                            "severity": 50 + (int(x[0][1:]) % 50),
                            "likelihood": 100,
                            "day": 1,
                        },
                        headers=self.h("tok-feed", x[2]),
                        timeout=5,
                    ).status_code,
                    advs,
                )
            )
            self.assertTrue(all(s == 201 for s in res))

            pkgs_payload = [{"package": f"pkg-{p:02d}", "version": "1.0.0"} for p in range(20)]
            res = list(
                pool.map(
                    lambda i: requests.post(
                        f"{self.base}/deployments/d{i:03d}/scans",
                        json={"day": 2, "packages": pkgs_payload},
                        headers=self.h("tok-scanner", f"sc-{i}"),
                        timeout=5,
                    ).status_code,
                    range(100),
                )
            )
            self.assertTrue(all(s == 200 for s in res))

        t_plan = time.time()
        pr = requests.post(
            f"{self.base}/plans",
            json={"day": 3, "slots": 500},
            headers=self.h("tok-ops", "big-plan"),
            timeout=2,
        )
        elapsed = time.time() - t_plan
        self.assertEqual(pr.status_code, 201)
        self.assertEqual(len(pr.json()["plan"]["upgrades"]), 500)
        self.assertLess(elapsed, 0.8)

    def test_edge_cases_and_validation_matrix(self) -> None:
        # 403 matrix on read endpoints
        self.assertEqual(requests.get(f"{self.base}/summary", headers=self.h("tok-t1"), timeout=2).status_code, 403)
        self.assertEqual(requests.get(f"{self.base}/summary", headers=self.h("tok-feed"), timeout=2).status_code, 403)
        self.assertEqual(requests.get(f"{self.base}/advisories/A1", headers=self.h("tok-t1"), timeout=2).status_code, 403)
        self.assertEqual(requests.get(f"{self.base}/advisories/A1", headers=self.h("tok-ops"), timeout=2).status_code, 404)
        self.assertEqual(requests.get(f"{self.base}/exposures", headers=self.h("tok-feed"), timeout=2).status_code, 403)
        self.assertEqual(requests.get(f"{self.base}/exposures", headers=self.h("tok-scanner"), timeout=2).status_code, 403)
        self.assertEqual(requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-scanner"), timeout=2).status_code, 403)

        # Query param validation on GET /exposures
        for bad_qs in ["foo=1", "limit=0", "limit=501", "limit=abc", "limit=1&limit=2", "after=bad", "after=a/b/c", "after=/b", "after=a/"]:
            r = requests.get(f"{self.base}/exposures?{bad_qs}", headers=self.h("tok-ops"), timeout=2)
            self.assertEqual(r.status_code, 422, bad_qs)
        self.assertEqual(requests.get(f"{self.base}/exposures?deployment_id=nope", headers=self.h("tok-ops"), timeout=2).status_code, 404)

        # Idempotency-Key header validation
        self.assertEqual(
            requests.post(f"{self.base}/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, headers=self.h("tok-feed"), timeout=2).status_code,
            422,
        )
        self.assertEqual(
            requests.post(f"{self.base}/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, headers=self.h("tok-feed", "x" * 201), timeout=2).status_code,
            422,
        )

        # Check order on path-id endpoints: unknown id beats missing Idempotency-Key
        self.assertEqual(
            requests.post(f"{self.base}/advisories/NOPE/exploited", json={"day": 0}, headers=self.h("tok-feed"), timeout=2).status_code,
            404,
        )
        self.assertEqual(
            requests.post(f"{self.base}/deployments/NOPE/changes", json={"day": 0, "criticality": 2}, headers=self.h("tok-ops"), timeout=2).status_code,
            404,
        )

        # Release & scan validation
        self.assertEqual(
            requests.post(f"{self.base}/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, headers=self.h("tok-feed", "er1"), timeout=2).status_code,
            201,
        )
        # Duplicate package in scan -> 422
        self.assertEqual(
            requests.post(
                f"{self.base}/deployments/d1/scans",
                json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]},
                headers=self.h("tok-scanner", "es1"),
                timeout=2,
            ).status_code,
            422,
        )
        self.assertEqual(
            requests.post(
                f"{self.base}/deployments/d1/scans",
                json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                headers=self.h("tok-scanner", "es2"),
                timeout=2,
            ).status_code,
            200,
        )

        # Advisory ranges validation + all 4 fix_by buckets (39->+180, 40->+90, 70->+30, 90->+7)
        for bad_adv in [
            {"advisory_id": "B1", "package": "libz", "ranges": [], "severity": 10, "likelihood": 10, "day": 0},
            {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}], "severity": 10, "likelihood": 10, "day": 0},
            {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}], "severity": 10, "likelihood": 10, "day": 0},
            {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}] * 11, "severity": 10, "likelihood": 10, "day": 0},
            {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 101, "likelihood": 10, "day": 0},
            {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 1001, "day": 0},
        ]:
            self.assertEqual(
                requests.post(f"{self.base}/advisories", json=bad_adv, headers=self.h("tok-feed", "ea-bad"), timeout=2).status_code,
                422,
            )

        for idx, (aid, sev) in enumerate([("S39", 39), ("S40", 40), ("S70", 70), ("S90", 90)]):
            r = requests.post(
                f"{self.base}/advisories",
                json={"advisory_id": aid, "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": sev, "likelihood": 1, "day": 1},
                headers=self.h("tok-feed", f"ea-{idx}"),
                timeout=2,
            )
            self.assertEqual(r.status_code, 201)

        # GET /advisories/{id} as ops
        self.assertEqual(requests.get(f"{self.base}/advisories/S90", headers=self.h("tok-ops"), timeout=2).status_code, 200)

        exps = {e["advisory_id"]: e for e in requests.get(f"{self.base}/exposures", headers=self.h("tok-ops"), timeout=2).json()["exposures"]}
        self.assertEqual(exps["S39"]["fix_by"], 1 + 180)
        self.assertEqual(exps["S40"]["fix_by"], 1 + 90)
        self.assertEqual(exps["S70"]["fix_by"], 1 + 30)
        self.assertEqual(exps["S90"]["fix_by"], 1 + 7)

        # Exploited replay + already_exploited replay
        self.assertEqual(requests.post(f"{self.base}/advisories/S90/exploited", json={"day": 2}, headers=self.h("tok-feed", "eex1"), timeout=2).status_code, 200)
        self.assertEqual(requests.post(f"{self.base}/advisories/S90/exploited", json={"day": 2}, headers=self.h("tok-feed", "eex2"), timeout=2).status_code, 409)
        self.assertEqual(requests.post(f"{self.base}/advisories/S90/exploited", json={"day": 2}, headers=self.h("tok-feed", "eex2"), timeout=2).status_code, 409)

        # Changes validation + windows order idempotency mismatch
        self.assertEqual(requests.post(f"{self.base}/deployments/d1/changes", json={"day": 2}, headers=self.h("tok-ops", "ech0"), timeout=2).status_code, 422)
        self.assertEqual(requests.post(f"{self.base}/deployments/d1/changes", json={"day": 2, "windows": [3, 0]}, headers=self.h("tok-ops", "ech1"), timeout=2).status_code, 200)
        self.assertEqual(requests.post(f"{self.base}/deployments/d1/changes", json={"day": 2, "windows": [0, 3]}, headers=self.h("tok-ops", "ech1"), timeout=2).status_code, 409)

        # Early refusals must still consume request bodies so keep-alive connections
        # remain usable for the next request.
        sess = requests.Session()
        try:
            r = sess.post(
                f"{self.base}/releases",
                json={"package": "libz", "version": "9.0.0", "day": 2},
                headers={"Authorization": "Bearer wrong", "Idempotency-Key": "ka"},
                timeout=2,
            )
            self.assertEqual(r.status_code, 401)
            self.assertEqual(sess.get(f"{self.base}/health", timeout=2).status_code, 200)
            r = sess.post(
                f"{self.base}/releases",
                json={"package": "libz", "version": "9.0.0", "day": 2},
                headers=self.h("tok-feed"),
                timeout=2,
            )
            self.assertEqual(r.status_code, 422)
            self.assertEqual(sess.get(f"{self.base}/health", timeout=2).status_code, 200)
        finally:
            sess.close()


    def test_ecosystems_versions_and_equivalence(self) -> None:
        base = self.base
        # Invalid ecosystems and ecosystem-specific versions are 422.
        bad = [
            ("/releases", "tok-feed", {"ecosystem": "rust", "package": "libz", "version": "1.0.0", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "", "package": "libz", "version": "1.0.0", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-01", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-" + "a" * 59, "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0.0.0", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "heron", "package": "libz", "version": "2.0-1", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "crane", "package": "libz", "version": "1.0-1234567890", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "crane", "package": "libz", "version": "01:1.0", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "plain", "package": "libz", "version": "01.0.0", "day": 0}),
            ("/releases", "tok-feed", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-\u00e9", "day": 0}),
            ("/advisories", "tok-feed", {
                "advisory_id": "BAD1", "ecosystem": "nope", "package": "libz",
                "ranges": [{"introduced": None, "fixed": None}],
                "severity": 10, "likelihood": 10, "day": 0,
            }),
            ("/advisories", "tok-feed", {
                "advisory_id": "BAD2", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0.0.0.0.0", "fixed": None}],
                "severity": 10, "likelihood": 10, "day": 0,
            }),
        ]
        for idx, (path, tok, body) in enumerate(bad):
            r = self.post_api(path, tok, f"bad-{idx}", body)
            self.assertEqual(r.status_code, 422, (path, body))

        # A 64-character wren version is accepted; 65 would not be.
        r = self.post_api(
            "/releases", "tok-feed", "r64",
            {"ecosystem": "wren", "package": "libq", "version": "1.0.0-" + "a" * 58, "day": 0},
        )
        self.assertEqual(r.status_code, 201)

        # Releases in all four ecosystems, same package name libz.
        for idx, (eco, ver) in enumerate([
            ("wren", "1.0.0-alpha"), ("wren", "1.0.0-alpha.1"),
            ("wren", "1.0.0-beta"), ("wren", "1.0.0"),
            ("heron", "2.0"), ("heron", "2.0.dev0"), ("heron", "2.0a1"),
            ("heron", "2.0.post1"), ("heron", "1!0.3"),
            ("crane", "1.2"), ("crane", "1.2-1"), ("crane", "1.2~rc1-1"),
            ("crane", "1.10+dfsg.1"), ("crane", "2:0.9~rc1-1"),
            ("plain", "1.0.0"),
        ]):
            r = self.post_api(
                "/releases", "tok-feed", f"rel-{idx}",
                {"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
            )
            self.assertEqual(r.status_code, 201, (eco, ver, r.text))
            self.assertEqual(r.json()["release"], {"ecosystem": eco, "package": "libz", "version": ver, "day": 0, "requires": []})

        # Equivalent versions are already released, not distinct releases.
        for idx, (eco, ver) in enumerate([
            ("wren", "1.0.0+build.5"),
            ("heron", "2.0.0"),
            ("crane", "1.2-0"),
            ("crane", "1.2-01"),
        ]):
            r = self.post_api(
                "/releases", "tok-feed", f"dup-{idx}",
                {"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
            )
            self.assertEqual(r.status_code, 409, (eco, ver))
            self.assertEqual(r.json()["error"]["code"], "already_released")

        # A scan may name an equivalent version; it is accepted and its text kept.
        r = self.post_api(
            "/deployments/d1/scans", "tok-scanner", "scan-multi",
            {"day": 0, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+build.9"},
                {"ecosystem": "heron", "package": "libz", "version": "1!0.3.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.2-00"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ]},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(
            r.json()["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "libz", "version": "1.2-00"},
                {"ecosystem": "heron", "package": "libz", "version": "1!0.3.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+build.9"},
            ],
        )

        # Duplicate (ecosystem, package) in a scan is invalid; same name in another
        # ecosystem is a different package.
        r = self.post_api(
            "/deployments/d1/scans", "tok-scanner", "scan-dup",
            {"day": 0, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ]},
        )
        self.assertEqual(r.status_code, 422)

        # Advisory ranges use the advisory's ecosystem and preserve their text.
        advs = [
            ("A_wren", "wren", "libz", "1.0.0-alpha", "1.0.0"),
            ("A_heron", "heron", "libz", "2.0a1", None),
            ("A_crane", "crane", "libz", "1.2~rc1-1", "1.2-1"),
            ("A_plain", "plain", "libz", "1.0.0", "2.0.0"),
        ]
        for idx, (aid, eco, pkg, intro, fixed) in enumerate(advs):
            r = self.post_api(
                "/advisories", "tok-feed", f"adv-{idx}",
                {
                    "advisory_id": aid, "ecosystem": eco, "package": pkg,
                    "ranges": [{"introduced": intro, "fixed": fixed}],
                    "severity": 75, "likelihood": 1, "day": 0,
                },
            )
            self.assertEqual(r.status_code, 201, r.text)
            self.assertEqual(r.json()["advisory"]["ecosystem"], eco)
            self.assertEqual(r.json()["advisory"]["ranges"], [{"introduced": intro, "fixed": fixed}])

        r = requests.get(f"{base}/advisories/A_heron", headers=self.h("tok-ops"), timeout=3)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["advisory"]["ecosystem"], "heron")

        r = requests.get(f"{base}/exposures", headers=self.h("tok-ops"), timeout=3)
        self.assertEqual(r.status_code, 200)
        exps = r.json()["exposures"]
        self.assertEqual([(e["advisory_id"], e["ecosystem"]) for e in exps], [
            ("A_crane", "crane"), ("A_heron", "heron"),
            ("A_plain", "plain"), ("A_wren", "wren"),
        ])
        by_id = {e["advisory_id"]: e for e in exps}
        self.assertEqual(by_id["A_crane"]["version"], "1.2-00")
        self.assertEqual(by_id["A_heron"]["version"], "1!0.3.0")
        self.assertEqual(by_id["A_plain"]["version"], "1.0.0")
        self.assertEqual(by_id["A_wren"]["version"], "1.0.0-alpha+build.9")

        # Ecosystem filter on GET /exposures.
        for eco, aid in [("crane", "A_crane"), ("heron", "A_heron"), ("plain", "A_plain"), ("wren", "A_wren")]:
            r = requests.get(
                f"{base}/exposures", params={"ecosystem": eco},
                headers=self.h("tok-ops"), timeout=3,
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual([e["advisory_id"] for e in r.json()["exposures"]], [aid])
        for q in ["ecosystem=rust", "ecosystem="]:
            self.assertEqual(
                requests.get(f"{base}/exposures?{q}", headers=self.h("tok-ops"), timeout=3).status_code,
                422,
            )
        r = self.post_api(
            "/deployments/d1/scans", "tok-scanner", "scan-bad-eco",
            {"day": 0, "packages": [{"ecosystem": "rust", "package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(r.status_code, 422)

    def test_yanks_freezes_shared_slots_and_skips(self) -> None:
        base = self.base

        # ---- Shared non-plain slots + yanks ----
        fixture = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
            "deployments": [
                {"deployment_id": f"d{i}", "team_id": "t1" if i <= 3 else "t2",
                 "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}
                for i in range(1, 5)
            ],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        self.assertEqual(requests.post(f"{base}/_test/reset", json=fixture, timeout=5).status_code, 204)
        for idx, ver in enumerate(["1.0", "1.1.0", "1.2.0", "1.3.0"]):
            self.assertEqual(
                self.post_api("/releases", "tok-feed", f"sh-r{idx}",
                              {"ecosystem": "heron", "package": "libz", "version": ver, "day": 0}).status_code,
                201,
            )
        self.assertEqual(
            self.post_api("/advisories", "tok-feed", "sh-a", {
                "advisory_id": "H1", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 100, "day": 0,
            }).status_code, 201,
        )
        for i in (1, 2, 3):
            self.assertEqual(
                self.post_api(f"/deployments/d{i}/scans", "tok-scanner", f"sh-s{i}",
                              {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}).status_code,
                200,
            )
        r = self.post_api("/plans", "tok-ops", "sh-p0", {"day": 0, "slots": 1})
        self.assertEqual(r.status_code, 201)
        ups = r.json()["plan"]["upgrades"]
        self.assertEqual(ups, [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "1.2.0"},
            {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "1.2.0"},
            {"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "1.2.0"},
        ])

        # Yanking names a released version by equivalence and returns canonical text.
        self.assertEqual(
            self.post_api("/yanks", "tok-t1", "sh-y0",
                          {"ecosystem": "heron", "package": "libz", "version": "1.2", "day": 0}).status_code,
            403,
        )
        self.assertEqual(
            requests.post(f"{base}/yanks", json={"ecosystem": "heron", "package": "libz", "version": "1.2", "day": 0},
                          headers=self.h("tok-feed"), timeout=3).status_code,
            422,
        )
        y = self.post_api("/yanks", "tok-feed", "sh-y1",
                          {"ecosystem": "heron", "package": "libz", "version": "1.2", "day": 0})
        self.assertEqual(y.status_code, 200)
        self.assertEqual(y.json(), {"yank": {"ecosystem": "heron", "package": "libz", "version": "1.2.0", "day": 0}})
        y2 = self.post_api("/yanks", "tok-feed", "sh-y1",
                           {"ecosystem": "heron", "package": "libz", "version": "1.2", "day": 0})
        self.assertEqual(y2.status_code, 200)
        self.assertEqual(y2.json(), y.json())
        y3 = self.post_api("/yanks", "tok-feed", "sh-y2",
                           {"ecosystem": "heron", "package": "libz", "version": "1.2.0", "day": 0})
        self.assertEqual(y3.status_code, 409)
        self.assertEqual(y3.json()["error"]["code"], "already_yanked")
        y4 = self.post_api("/yanks", "tok-feed", "sh-y3",
                           {"ecosystem": "heron", "package": "libz", "version": "9.9.9", "day": 0})
        self.assertEqual(y4.status_code, 409)
        self.assertEqual(y4.json()["error"]["code"], "unknown_release")
        self.assertEqual(
            requests.post(f"{base}/yanks", json={"ecosystem": "heron", "package": "libz", "version": "1.2", "day": 0},
                          headers=self.h("tok-feed"), timeout=3).status_code,
            422,
        )

        # A scan may report a yanked release.
        self.assertEqual(
            self.post_api("/deployments/d4/scans", "tok-scanner", "sh-s4",
                          {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.2.0"}]}).status_code,
            200,
        )
        # Next plan must skip the yanked 1.2.0 and use 1.3.0 for d1..d3 only.
        r = self.post_api("/plans", "tok-ops", "sh-p1", {"day": 1, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "1.3.0"},
            {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "1.3.0"},
            {"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "1.3.0"},
        ])

        # ---- Each plain upgrade takes its own slot ----
        fx_plain = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [
                {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
                 "windows": [0, 1, 2, 3, 4, 5, 6]}
                for i in (1, 2)
            ],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        self.assertEqual(requests.post(f"{base}/_test/reset", json=fx_plain, timeout=5).status_code, 204)
        for idx, ver in enumerate(["1.0.0", "1.1.0"]):
            self.assertEqual(self.post_api("/releases", "tok-feed", f"pl-r{idx}",
                                           {"package": "libz", "version": ver, "day": 0}).status_code, 201)
        self.assertEqual(self.post_api("/advisories", "tok-feed", "pl-a", {
            "advisory_id": "P1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 75, "likelihood": 1, "day": 0,
        }).status_code, 201)
        for i in (1, 2):
            self.assertEqual(self.post_api(f"/deployments/d{i}/scans", "tok-scanner", f"pl-s{i}",
                                           {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code, 200)
        r = self.post_api("/plans", "tok-ops", "pl-p0", {"day": 0, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
        ])
        r = self.post_api("/plans", "tok-ops", "pl-p1", {"day": 1, "slots": 5})
        self.assertEqual(r.status_code, 201)
        # Fewer than slots is fine when no further upgrade would close an exposure.
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
        ])

        # ---- Pass over an exposure with no usable closing version ----
        fx_skip = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 5,
                 "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 1,
                 "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        self.assertEqual(requests.post(f"{base}/_test/reset", json=fx_skip, timeout=5).status_code, 204)
        for idx, (pkg, ver) in enumerate([("oth", "1.0"), ("oth", "2.0"), ("libz", "1.0"), ("libz", "2.0")]):
            self.assertEqual(self.post_api("/releases", "tok-feed", f"sk-r{idx}",
                                           {"ecosystem": "heron", "package": pkg, "version": ver, "day": 0}).status_code, 201)
        for idx, (aid, pkg) in enumerate([("A_oth", "oth"), ("A_libz", "libz")]):
            self.assertEqual(self.post_api("/advisories", "tok-feed", f"sk-a{idx}", {
                "advisory_id": aid, "ecosystem": "heron", "package": pkg,
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 75, "likelihood": 1, "day": 0,
            }).status_code, 201)
        self.assertEqual(self.post_api("/deployments/d1/scans", "tok-scanner", "sk-s1",
                                       {"day": 0, "packages": [{"ecosystem": "heron", "package": "oth", "version": "1.0"}]}).status_code, 200)
        self.assertEqual(self.post_api("/deployments/d2/scans", "tok-scanner", "sk-s2",
                                       {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}).status_code, 200)
        self.assertEqual(self.post_api("/yanks", "tok-feed", "sk-y", {
            "ecosystem": "heron", "package": "oth", "version": "2.0", "day": 0,
        }).status_code, 200)
        r = self.post_api("/plans", "tok-ops", "sk-p", {"day": 0, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        ])

        # ---- Freezes ----
        fx_freeze = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
        }
        self.assertEqual(requests.post(f"{base}/_test/reset", json=fx_freeze, timeout=5).status_code, 204)
        for idx, ver in enumerate(["1.0", "2.0"]):
            self.assertEqual(self.post_api("/releases", "tok-feed", f"fz-r{idx}",
                                           {"ecosystem": "heron", "package": "libz", "version": ver, "day": 0}).status_code, 201)
        self.assertEqual(self.post_api("/advisories", "tok-feed", "fz-a", {
            "advisory_id": "H1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
            "severity": 75, "likelihood": 1, "day": 0,
        }).status_code, 201)
        for i in (1, 2):
            self.assertEqual(self.post_api(f"/deployments/d{i}/scans", "tok-scanner", f"fz-s{i}",
                                           {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}).status_code, 200)
        r = self.post_api("/freezes", "tok-t1", "fz-other",
                          {"deployment_id": "d3", "from": 1, "until": 2, "day": 0})
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json()["error"]["code"], "not_found")
        r2 = self.post_api("/freezes", "tok-t1", "fz-other",
                           {"deployment_id": "d3", "from": 1, "until": 2, "day": 0})
        self.assertEqual(r2.status_code, 404)
        self.assertEqual(r2.json(), r.json())
        self.assertEqual(self.post_api("/freezes", "tok-feed", "fz-feed",
                                       {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}).status_code, 403)
        for bad_body in [
            {"deployment_id": "d1", "from": -1, "until": 2, "day": 0},
            {"deployment_id": "d1", "from": 2, "until": 1, "day": 0},
            {"deployment_id": "d1", "from": 1, "until": 2},
        ]:
            self.assertEqual(self.post_api("/freezes", "tok-t1", "fz-bad", bad_body).status_code, 422)
        r = self.post_api("/freezes", "tok-t1", "fz-d1",
                          {"deployment_id": "d1", "from": 1, "until": 2, "day": 0})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json(), {"freeze": {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}})
        r2 = self.post_api("/freezes", "tok-t1", "fz-d1",
                           {"deployment_id": "d1", "from": 1, "until": 2, "day": 0})
        self.assertEqual(r2.status_code, 201)
        self.assertEqual(r2.json(), r.json())
        self.assertEqual(
            self.post_api("/freezes", "tok-t1", "fz-d1",
                          {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}).status_code,
            409,
        )
        self.assertEqual(
            self.post_api("/freezes", "tok-ops", "fz-d2",
                          {"deployment_id": "d2", "from": 1, "until": 1, "day": 0}).status_code,
            201,
        )
        # Day 0 is not frozen yet.
        r = self.post_api("/plans", "tok-ops", "fz-p0", {"day": 0, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"},
            {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        ])
        # Both frozen on day 1.
        r = self.post_api("/plans", "tok-ops", "fz-p1", {"day": 1, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [])
        # d1 still frozen on day 2 (until is inclusive); d2 is not.
        r = self.post_api("/plans", "tok-ops", "fz-p2", {"day": 2, "slots": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [
            {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        ])
        # New freezes cannot start before their day, and stale days are refused.
        self.assertEqual(
            self.post_api("/freezes", "tok-ops", "fz-early",
                          {"deployment_id": "d2", "from": 1, "until": 3, "day": 2}).status_code,
            422,
        )
        r = self.post_api("/freezes", "tok-ops", "fz-stale",
                          {"deployment_id": "d2", "from": 1, "until": 2, "day": 1})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "stale_time")
        r2 = self.post_api("/freezes", "tok-ops", "fz-stale",
                           {"deployment_id": "d2", "from": 1, "until": 2, "day": 1})
        self.assertEqual(r2.status_code, 409)
        self.assertEqual(r2.json(), r.json())

    def test_restart_persists_stage2_state(self) -> None:
        db_dir = os.path.join(self.tmpdir, "db_stage2_restart")
        s1 = ServerProc(db_dir)
        s1.start()
        try:
            fixture = {
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                     "windows": [0, 1, 2, 3, 4, 5, 6]}
                ],
                "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
            }
            self.assertEqual(requests.post(f"{s1.base}/_test/reset", json=fixture, timeout=5).status_code, 204)
            for idx, ver in enumerate(["1.0", "2.0", "3.0"]):
                self.assertEqual(self.post_api("/releases", "tok-feed", f"rs-r{idx}",
                                               {"ecosystem": "heron", "package": "libz", "version": ver, "day": 0},
                                               base=s1.base).status_code, 201)
            self.assertEqual(self.post_api("/advisories", "tok-feed", "rs-a", {
                "advisory_id": "H1", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "3.0"}],
                "severity": 75, "likelihood": 1, "day": 0,
            }, base=s1.base).status_code, 201)
            self.assertEqual(self.post_api("/deployments/d1/scans", "tok-scanner", "rs-s", {
                "day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
            }, base=s1.base).status_code, 200)
            self.assertEqual(self.post_api("/yanks", "tok-feed", "rs-y", {
                "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0,
            }, base=s1.base).status_code, 200)
            self.assertEqual(self.post_api("/freezes", "tok-t1", "rs-fz", {
                "deployment_id": "d1", "from": 1, "until": 2, "day": 0,
            }, base=s1.base).status_code, 201)
            p0 = self.post_api("/plans", "tok-ops", "rs-p0", {"day": 0, "slots": 1}, base=s1.base)
            self.assertEqual(p0.status_code, 201)
            self.assertEqual(p0.json()["plan"]["upgrades"], [
                {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0"},
            ])
            p1 = self.post_api("/plans", "tok-ops", "rs-p1", {"day": 1, "slots": 1}, base=s1.base)
            self.assertEqual(p1.json()["plan"]["upgrades"], [])
            # Kill without graceful shutdown.
            s1.kill_ungraceful()
            s1.start()
            # Idempotent replays survive.
            r = self.post_api("/plans", "tok-ops", "rs-p0", {"day": 0, "slots": 1}, base=s1.base)
            self.assertEqual(r.status_code, 201)
            self.assertEqual(r.json(), p0.json())
            # Stale yank is refused; an already yanked release stays yanked.
            r = self.post_api("/yanks", "tok-feed", "rs-y2", {
                "ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0,
            }, base=s1.base)
            self.assertEqual(r.status_code, 409)
            self.assertEqual(r.json()["error"]["code"], "stale_time")
            r = self.post_api("/yanks", "tok-feed", "rs-y3", {
                "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1,
            }, base=s1.base)
            self.assertEqual(r.status_code, 409)
            self.assertEqual(r.json()["error"]["code"], "already_yanked")
            # Freeze still applies on day 2 (highest is 1; day 2 allowed).
            r = self.post_api("/plans", "tok-ops", "rs-p2", {"day": 2, "slots": 1}, base=s1.base)
            self.assertEqual(r.status_code, 201)
            self.assertEqual(r.json()["plan"]["upgrades"], [])
            # Day 3 is outside the freeze; 2.0 is still yanked so 3.0 is chosen.
            r = self.post_api("/plans", "tok-ops", "rs-p3", {"day": 3, "slots": 1}, base=s1.base)
            self.assertEqual(r.status_code, 201)
            self.assertEqual(r.json()["plan"]["upgrades"], [
                {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0"},
            ])
            r = self.post_api("/yanks", "tok-feed", "rs-y4", {
                "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3,
            }, base=s1.base)
            self.assertEqual(r.status_code, 409)
            self.assertEqual(r.json()["error"]["code"], "already_yanked")
        finally:
            s1.stop()


    def test_stage1_export_import_and_replay(self) -> None:
        stage1_app = os.path.normpath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stage-1", "app.py")
        )
        if not os.path.exists(stage1_app):
            self.skipTest("stage-1 app not available beside stage-2")
        s1 = ServerProc(os.path.join(self.tmpdir, "db_stage1_src"), app_path=stage1_app)
        s1.start()
        s2 = None
        try:
            b1 = s1.base
            self.assertEqual(requests.post(f"{b1}/_test/reset", json=self.fixture, timeout=5).status_code, 204)
            old_rel = self.post_api(
                "/releases", "tok-feed", "imp-r1",
                {"package": "libz", "version": "1.0.0", "day": 0}, base=b1,
            )
            self.assertEqual(old_rel.status_code, 201)
            self.assertEqual(
                self.post_api("/releases", "tok-feed", "imp-r2",
                              {"package": "libz", "version": "1.2.0", "day": 0}, base=b1).status_code,
                201,
            )
            old_adv = self.post_api(
                "/advisories", "tok-feed", "imp-a1",
                {
                    "advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 75, "likelihood": 50, "day": 0,
                },
                base=b1,
            )
            self.assertEqual(old_adv.status_code, 201)
            old_scan = self.post_api(
                "/deployments/d1/scans", "tok-scanner", "imp-s1",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                base=b1,
            )
            self.assertEqual(old_scan.status_code, 200)
            self.assertEqual(
                self.post_api("/advisories/A1/exploited", "tok-feed", "imp-e1",
                              {"day": 0}, base=b1).status_code,
                200,
            )
            old_refusal = self.post_api(
                "/releases", "tok-feed", "imp-refuse",
                {"package": "libz", "version": "1.0.0", "day": 0}, base=b1,
            )
            self.assertEqual(old_refusal.status_code, 409)
            old_plan0 = self.post_api("/plans", "tok-ops", "imp-p0", {"day": 0, "slots": 1}, base=b1)
            self.assertEqual(old_plan0.status_code, 201)
            self.assertEqual(
                self.post_api("/plans", "tok-ops", "imp-p1", {"day": 1, "slots": 0}, base=b1).status_code,
                201,
            )
            old_stale = self.post_api(
                "/releases", "tok-feed", "imp-stale",
                {"package": "libz", "version": "1.3.0", "day": 0}, base=b1,
            )
            self.assertEqual(old_stale.status_code, 409)
            self.assertEqual(old_stale.json()["error"]["code"], "stale_time")
            s1_summary = requests.get(f"{b1}/summary", headers=self.h("tok-ops"), timeout=3).json()
            exported = requests.get(f"{b1}/_test/export", timeout=5)
            self.assertEqual(exported.status_code, 200)
            stage1_doc = exported.json()
            self.assertEqual(stage1_doc["format"], "exposure-stage1-export-v1")
        finally:
            s1.stop()

        # Import the Stage-1 document into Stage 2.
        r = requests.post(f"{self.base}/_test/import", json=stage1_doc, timeout=10)
        self.assertEqual(r.status_code, 204, r.text)

        dep = requests.get(f"{self.base}/deployments/d1", headers=self.h("tok-ops"), timeout=3).json()["deployment"]
        self.assertEqual(dep["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(dep["last_scan_day"], 0)
        exps = requests.get(f"{self.base}/exposures", headers=self.h("tok-ops"), timeout=3).json()["exposures"]
        self.assertEqual(len(exps), 1)
        self.assertEqual(exps[0]["ecosystem"], "plain")
        self.assertEqual(exps[0]["package"], "libz")
        self.assertEqual(exps[0]["version"], "1.0.0")
        self.assertTrue(exps[0]["exploited"])
        adv = requests.get(f"{self.base}/advisories/A1", headers=self.h("tok-ops"), timeout=3).json()["advisory"]
        self.assertEqual(adv["ecosystem"], "plain")
        self.assertEqual(adv["published_day"], 0)
        self.assertEqual(
            requests.get(f"{self.base}/summary", headers=self.h("tok-ops"), timeout=3).json(),
            s1_summary,
        )

        # Prior idempotent responses replay exactly, including old bodies and refusals.
        for path, tok, key, body, expected in [
            ("/releases", "tok-feed", "imp-r1", {"package": "libz", "version": "1.0.0", "day": 0}, old_rel),
            ("/advisories", "tok-feed", "imp-a1", {
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 50, "day": 0,
            }, old_adv),
            ("/deployments/d1/scans", "tok-scanner", "imp-s1",
             {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, old_scan),
            ("/plans", "tok-ops", "imp-p0", {"day": 0, "slots": 1}, old_plan0),
            ("/releases", "tok-feed", "imp-refuse",
             {"package": "libz", "version": "1.0.0", "day": 0}, old_refusal),
            ("/releases", "tok-feed", "imp-stale",
             {"package": "libz", "version": "1.3.0", "day": 0}, old_stale),
        ]:
            rr = self.post_api(path, tok, key, body)
            self.assertEqual(rr.status_code, expected.status_code, path)
            self.assertEqual(rr.json(), expected.json(), path)
        # Old bodies really are the stage-1 shapes (no ecosystem field).
        self.assertNotIn("ecosystem", old_rel.json()["release"])
        self.assertNotIn("ecosystem", old_plan0.json()["plan"]["upgrades"][0])

        # Quarter continues in Stage 2 from the imported highest_day.
        r = self.post_api("/releases", "tok-feed", "imp-new",
                          {"ecosystem": "wren", "package": "libw", "version": "1.0.0", "day": 1})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["release"]["ecosystem"], "wren")
        r = self.post_api("/releases", "tok-feed", "imp-old",
                          {"package": "libz", "version": "1.4.0", "day": 0})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"]["code"], "stale_time")

        # Stage-2 export of the upgraded state is self-consistent and round-trips.
        doc2 = requests.get(f"{self.base}/_test/export", timeout=5).json()
        self.assertEqual(doc2["format"], "exposure-stage3-export-v1")
        self.assertEqual(doc2["state"]["plans"][0]["upgrades"][0]["ecosystem"], "plain")
        s2 = ServerProc(os.path.join(self.tmpdir, "db_stage2_after_s1"))
        s2.start()
        self.assertEqual(requests.post(f"{s2.base}/_test/import", json=doc2, timeout=10).status_code, 204)
        self.assertEqual(
            requests.get(f"{s2.base}/summary", headers=self.h("tok-ops"), timeout=3).json(),
            requests.get(f"{self.base}/summary", headers=self.h("tok-ops"), timeout=3).json(),
        )
        rr = self.post_api("/releases", "tok-feed", "imp-r1",
                           {"package": "libz", "version": "1.0.0", "day": 0}, base=s2.base)
        self.assertEqual(rr.status_code, 201)
        self.assertEqual(rr.json(), old_rel.json())
        dep2 = requests.get(f"{s2.base}/deployments/d1", headers=self.h("tok-ops"), timeout=3).json()["deployment"]
        self.assertEqual(dep2["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        if s2 is not None:
            s2.stop()
            s2 = None

    def _dashboard_seed(self) -> None:
        base = self.base
        for idx, (eco, pkg, ver) in enumerate([
            ("plain", "pkg-a", "1.0.0"), ("plain", "pkg-a", "2.0.0"),
            ("wren", "libz", "1.0.0"), ("wren", "libz", "1.2.0"),
            ("heron", "libz", "2.0"), ("heron", "libz", "3.0"),
        ]):
            self.assertEqual(
                self.post_api("/releases", "tok-feed", f"dash-r{idx}",
                              {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}).status_code,
                201,
            )
        for idx, (aid, eco, pkg, intro, fixed, sev) in enumerate([
            ("A_plain", "plain", "pkg-a", None, None, 10),
            ("A_wren", "wren", "libz", "1.0.0", "1.2.0", 75),
            ("A_heron", "heron", "libz", "2.0", "3.0", 95),
        ]):
            self.assertEqual(
                self.post_api("/advisories", "tok-feed", f"dash-a{idx}", {
                    "advisory_id": aid, "ecosystem": eco, "package": pkg,
                    "ranges": [{"introduced": intro, "fixed": fixed}],
                    "severity": sev, "likelihood": 1, "day": 0,
                }).status_code,
                201,
            )
        self.assertEqual(
            self.post_api(
                "/deployments/d1/scans", "tok-scanner", "dash-s",
                {"day": 0, "packages": [
                    {"ecosystem": "plain", "package": "pkg-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                ]},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.post_api("/advisories/A_heron/exploited", "tok-feed", "dash-e", {"day": 0}).status_code,
            200,
        )
        self.assertEqual(
            self.post_api("/plans", "tok-ops", "dash-p", {"day": 31, "slots": 0}).status_code,
            201,
        )

    def test_dashboard_contract(self) -> None:
        base = self.base
        self._dashboard_seed()
        summary = requests.get(f"{base}/summary", headers=self.h("tok-ops"), timeout=3).json()
        self.assertEqual(summary, {
            "day": 31, "open_exposures": 3, "overdue": 2, "exploited_open": 1, "risk": 15405,
        })
        dash = requests.get(f"{base}/dashboard", timeout=3)
        self.assertEqual(dash.status_code, 200)
        self.assertNotIn("http://", dash.text)
        self.assertNotIn("https://", dash.text)

        try:
            from playwright.sync_api import sync_playwright
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"playwright unavailable: {exc}")

        try:
            pw = sync_playwright().start()
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"chromium unavailable: {exc}")
        try:
            page = browser.new_page()
            page.goto(f"{base}/dashboard")

            # Before open: error hidden, no summary/exposure element visible, 5 options.
            self.assertFalse(page.get_by_test_id("dashboard-error").is_visible())
            self.assertEqual(page.locator('[data-testid^="summary-"]:visible').count(), 0)
            self.assertEqual(page.locator('[data-testid^="exposure-"]:visible').count(), 0)
            options = page.get_by_test_id("exposures-ecosystem").locator("option").evaluate_all(
                "els => els.map(e => e.value)"
            )
            self.assertEqual(options, ["", "plain", "wren", "heron", "crane"])

            # Wrong token shows an error with a message and no fleet data.
            page.get_by_test_id("dashboard-token").fill("not-the-ops-token")
            page.get_by_test_id("dashboard-open").click()
            err = page.get_by_test_id("dashboard-error")
            err.wait_for(state="visible")
            self.assertTrue((err.inner_text() or "").strip())
            self.assertEqual(page.locator('[data-testid^="summary-"]:visible').count(), 0)
            self.assertEqual(page.locator('[data-testid^="exposure-"]:visible').count(), 0)

            # Correct token opens the fleet.
            page.get_by_test_id("dashboard-token").fill("tok-ops")
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for(state="visible")
            self.assertFalse(err.is_visible())
            for field, expected in [
                ("summary-day", "31"),
                ("summary-open-exposures", "3"),
                ("summary-overdue", "2"),
                ("summary-exploited-open", "1"),
                ("summary-risk", "15405"),
            ]:
                self.assertEqual(page.get_by_test_id(field).inner_text(), expected, field)

            rows = page.get_by_test_id("exposures").locator(":scope > *")
            self.assertEqual(rows.count(), 3)
            expected_rows = [
                ("d1/A_heron", "heron libz", "2.0", "7", "exploited"),
                ("d1/A_plain", "plain pkg-a", "1.0.0", "180", "open"),
                ("d1/A_wren", "wren libz", "1.0.0", "30", "overdue"),
            ]
            for idx, (rowid, pkg, ver, due, state) in enumerate(expected_rows):
                self.assertEqual(rows.nth(idx).get_attribute("data-testid"), f"exposure-{rowid}")
                base_tid = f"exposure-{rowid}"
                self.assertEqual(page.get_by_test_id(f"{base_tid}-package").inner_text(), pkg)
                self.assertEqual(page.get_by_test_id(f"{base_tid}-version").inner_text(), ver)
                self.assertEqual(page.get_by_test_id(f"{base_tid}-due").inner_text(), due)
                self.assertEqual(page.get_by_test_id(f"{base_tid}-state").inner_text(), state)

            # Choosing an ecosystem filters the rows.
            page.get_by_test_id("exposures-ecosystem").select_option("wren")
            page.wait_for_function(
                """() => {
                    const rows = document.querySelectorAll('[data-testid="exposures"] > *');
                    return rows.length === 1
                        && rows[0].getAttribute('data-testid') === 'exposure-d1/A_wren';
                }"""
            )
            self.assertEqual(page.get_by_test_id("exposure-d1/A_wren-package").inner_text(), "wren libz")
            self.assertEqual(page.get_by_test_id("exposure-d1/A_wren-state").inner_text(), "overdue")

            # Refresh keeps token and filter and re-reads the fleet.
            page.get_by_test_id("dashboard-refresh").click()
            page.wait_for_timeout(250)
            self.assertEqual(page.get_by_test_id("exposures-ecosystem").input_value(), "wren")
            self.assertEqual(page.get_by_test_id("exposures").locator(":scope > *").count(), 1)

            # A bad token on refresh clears/hides the fleet and keeps the filter.
            page.get_by_test_id("dashboard-token").fill("bad")
            page.get_by_test_id("dashboard-refresh").click()
            err.wait_for(state="visible")
            self.assertEqual(page.get_by_test_id("exposures-ecosystem").input_value(), "wren")
            self.assertEqual(page.locator('[data-testid^="summary-"]:visible').count(), 0)
            self.assertEqual(page.locator('[data-testid^="exposure-"]:visible').count(), 0)

            # Restoring the token with refresh opens the fleet again with same filter.
            page.get_by_test_id("dashboard-token").fill("tok-ops")
            page.get_by_test_id("dashboard-refresh").click()
            page.get_by_test_id("summary-day").wait_for(state="visible")
            self.assertFalse(err.is_visible())
            self.assertEqual(page.get_by_test_id("exposures-ecosystem").input_value(), "wren")
            self.assertEqual(page.get_by_test_id("exposures").locator(":scope > *").count(), 1)

            # Reset and seed more than 50 exposures to verify the dashboard limit.
            self.assertEqual(requests.post(f"{base}/_test/reset", json=self.fixture, timeout=5).status_code, 204)
            self.assertEqual(
                self.post_api("/releases", "tok-feed", "bulk-r",
                              {"package": "bulk", "version": "1.0.0", "day": 0}).status_code,
                201,
            )
            for i in range(55):
                r = self.post_api("/advisories", "tok-feed", f"bulk-a{i}", {
                    "advisory_id": f"B{i:02d}", "package": "bulk",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "severity": 10, "likelihood": 1, "day": 0,
                })
                self.assertEqual(r.status_code, 201, r.text)
            self.assertEqual(
                self.post_api("/deployments/d1/scans", "tok-scanner", "bulk-s",
                              {"day": 0, "packages": [{"package": "bulk", "version": "1.0.0"}]}).status_code,
                200,
            )
            expected_ids = [
                f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                for e in requests.get(
                    f"{base}/exposures?limit=50", headers=self.h("tok-ops"), timeout=3
                ).json()["exposures"]
            ]
            self.assertEqual(len(expected_ids), 50)
            page.goto(f"{base}/dashboard")
            page.get_by_test_id("dashboard-token").fill("tok-ops")
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for(state="visible")
            rows = page.get_by_test_id("exposures").locator(":scope > *")
            self.assertEqual(rows.count(), 50)
            actual_ids = [rows.nth(i).get_attribute("data-testid") for i in range(50)]
            self.assertEqual(actual_ids, expected_ids)
            self.assertEqual(actual_ids[0], "exposure-d1/B00")
            self.assertEqual(actual_ids[-1], "exposure-d1/B49")
            page.get_by_test_id("exposures-ecosystem").select_option("crane")
            page.wait_for_function(
                """() => document.querySelectorAll('[data-testid="exposures"] > *').length === 0"""
            )
            page.get_by_test_id("exposures-ecosystem").select_option("plain")
            page.wait_for_function(
                """() => document.querySelectorAll('[data-testid="exposures"] > *').length === 50"""
            )
        finally:
            browser.close()
            pw.stop()


class ExposureStage3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.mkdtemp(prefix="exposure_stage3_")
        cls.srv = ServerProc(os.path.join(cls.tmpdir, "db1"))
        cls.srv.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.stop()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self) -> None:
        self.base = self.srv.base
        self.fixture = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                 "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "tok-feed",
            "scanner_token": "tok-scanner",
            "ops_token": "tok-ops",
        }
        self.assertEqual(
            requests.post(f"{self.base}/_test/reset", json=self.fixture, timeout=5).status_code,
            204,
        )

    @staticmethod
    def h(tok: str, idem: str | None = None) -> dict[str, str]:
        out = {"Authorization": f"Bearer {tok}"}
        if idem is not None:
            out["Idempotency-Key"] = idem
        return out

    def post_api(self, path: str, tok: str, key: str, body: dict, base: str | None = None) -> requests.Response:
        return requests.post(
            f"{base or self.base}{path}", json=body, headers=self.h(tok, key), timeout=5
        )

    def test_release_requires_validation_and_dto(self) -> None:
        r = self.post_api("/releases", "tok-feed", "s3-req-ok", {
            "ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}],
        })
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["release"]["requires"], [
            {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}},
        ])

        r = self.post_api("/releases", "tok-feed", "s3-req-none", {
            "package": "plainpkg", "version": "1.0.0", "day": 0,
        })
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["release"]["requires"], [])

        bad = [
            {"package": "a", "version": "1.0.0", "day": 0,
             "requires": [{"package": "a", "range": {"introduced": None, "fixed": None}}]},
            {"package": "b", "version": "1.0.0", "day": 0,
             "requires": [
                 {"package": "z", "range": {"introduced": None, "fixed": None}},
                 {"package": "z", "range": {"introduced": None, "fixed": None}},
             ]},
            {"package": "c", "version": "1.0.0", "day": 0,
             "requires": [
                 {"package": f"p{i:02d}", "range": {"introduced": None, "fixed": None}}
                 for i in range(11)
             ]},
            {"package": "d", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]},
            {"package": "e", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.0.0"}}]},
        ]
        for idx, body in enumerate(bad):
            r = self.post_api("/releases", "tok-feed", f"s3-req-bad-{idx}", body)
            self.assertEqual(r.status_code, 422, (idx, r.text))

    def test_via_top_level_reachability(self) -> None:
        releases = [
            ("api", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]),
            ("worker", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]),
            ("util", None), ("cron", None),
            ("libz", [{"package": "util", "range": {"introduced": None, "fixed": None}}]),
        ]
        for idx, (pkg, reqs) in enumerate(releases):
            body = {"ecosystem": "wren", "package": pkg, "version": "1.0.0", "day": 0}
            if reqs is not None:
                body["requires"] = reqs
            self.assertEqual(
                self.post_api("/releases", "tok-feed", f"s3-via-r{idx}", body).status_code,
                201,
            )
        for idx, pkg in enumerate(("api", "worker", "libz", "util", "cron")):
            self.assertEqual(
                self.post_api("/advisories", "tok-feed", f"s3-via-a{idx}", {
                    "advisory_id": f"V{pkg}", "ecosystem": "wren", "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50, "likelihood": 100, "day": 1,
                }).status_code,
                201,
            )
        self.assertEqual(
            self.post_api("/deployments/d1/scans", "tok-scanner", "s3-via-scan", {
                "day": 2,
                "packages": [
                    {"ecosystem": "wren", "package": pkg, "version": "1.0.0"}
                    for pkg in ("api", "worker", "libz", "util", "cron")
                ],
            }).status_code,
            200,
        )
        r = requests.get(f"{self.base}/exposures", headers=self.h("tok-ops"), timeout=5)
        self.assertEqual(r.status_code, 200)
        via = {e["package"]: e["via"] for e in r.json()["exposures"]}
        self.assertEqual(via["libz"], ["api", "worker"])
        self.assertEqual(via["util"], ["api", "worker"])
        self.assertEqual(via["cron"], ["cron"])

    def test_plan_dependency_set_and_rule3(self) -> None:
        reqs = {
            "api": {
                "1.0.0": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}],
                "2.0.0": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}],
            },
            "worker": {
                "1.0.0": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}],
                "2.0.0": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}],
            },
        }
        for pkg, versions in (("libz", ("1.0.0", "1.1.0", "2.0.0")),
                              ("api", ("1.0.0", "2.0.0")),
                              ("worker", ("1.0.0", "2.0.0"))):
            for idx, ver in enumerate(versions):
                body = {"package": pkg, "version": ver, "day": 0}
                if pkg in reqs and ver in reqs[pkg]:
                    body["requires"] = reqs[pkg][ver]
                self.assertEqual(
                    self.post_api("/releases", "tok-feed", f"s3-plan-r-{pkg}-{idx}", body).status_code,
                    201,
                )
        self.assertEqual(
            self.post_api("/advisories", "tok-feed", "s3-plan-a", {
                "advisory_id": "D1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": 1,
            }).status_code,
            201,
        )
        self.assertEqual(
            self.post_api("/deployments/d1/scans", "tok-scanner", "s3-plan-scan", {
                "day": 2,
                "packages": [
                    {"package": "api", "version": "1.0.0"},
                    {"package": "worker", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            }).status_code,
            200,
        )
        r = self.post_api("/plans", "tok-ops", "s3-plan-3", {"day": 3, "slots": 3})
        self.assertEqual(r.status_code, 201)
        actual = {(u["package"], u["version"]) for u in r.json()["plan"]["upgrades"]}
        self.assertEqual(actual, {("api", "2.0.0"), ("worker", "2.0.0"), ("libz", "1.1.0")})
        r = self.post_api("/plans", "tok-ops", "s3-plan-2", {"day": 4, "slots": 2})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json()["plan"]["upgrades"], [])

    def test_as_of_reads_and_validation(self) -> None:
        self.assertEqual(
            self.post_api("/releases", "tok-feed", "s3-asof-r0", {
                "package": "libz", "version": "1.0.0", "day": 0,
            }).status_code,
            201,
        )
        self.assertEqual(
            self.post_api("/advisories", "tok-feed", "s3-asof-a", {
                "advisory_id": "T1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": 1,
            }).status_code,
            201,
        )
        self.assertEqual(
            self.post_api("/deployments/d1/changes", "tok-ops", "s3-asof-ch", {
                "day": 2, "criticality": 5, "windows": [4],
            }).status_code,
            200,
        )
        self.assertEqual(
            self.post_api("/deployments/d1/scans", "tok-scanner", "s3-asof-sc0", {
                "day": 3, "packages": [{"package": "libz", "version": "1.0.0"}],
            }).status_code,
            200,
        )
        dep1 = requests.get(f"{self.base}/deployments/d1?as_of=1",
                            headers=self.h("tok-ops"), timeout=5).json()["deployment"]
        self.assertEqual(dep1["criticality"], 3)
        self.assertEqual(dep1["windows"], [0, 1, 2, 3, 4, 5, 6])
        self.assertIsNone(dep1["last_scan_day"])
        self.assertEqual(dep1["packages"], [])
        dep2 = requests.get(f"{self.base}/deployments/d1?as_of=2",
                            headers=self.h("tok-ops"), timeout=5).json()["deployment"]
        self.assertEqual(dep2["criticality"], 5)
        self.assertEqual(dep2["windows"], [4])
        self.assertIsNone(dep2["last_scan_day"])
        dep3 = requests.get(f"{self.base}/deployments/d1?as_of=3",
                            headers=self.h("tok-ops"), timeout=5).json()["deployment"]
        self.assertEqual(dep3["last_scan_day"], 3)
        self.assertEqual(dep3["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(
            requests.get(f"{self.base}/exposures?as_of=2", headers=self.h("tok-ops"), timeout=5).json()["exposures"],
            [],
        )
        exp3 = requests.get(f"{self.base}/exposures?as_of=3",
                            headers=self.h("tok-ops"), timeout=5).json()["exposures"]
        self.assertEqual(len(exp3), 1)
        self.assertEqual(exp3[0]["version"], "1.0.0")
        self.assertEqual(exp3[0]["via"], ["libz"])
        self.assertFalse(exp3[0]["overdue"])
        self.assertEqual(
            requests.get(f"{self.base}/summary?as_of=2", headers=self.h("tok-ops"), timeout=5).json(),
            {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0},
        )
        self.assertEqual(
            requests.get(f"{self.base}/summary?as_of=3", headers=self.h("tok-ops"), timeout=5).json(),
            {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 250},
        )
        for path in ("/deployments/d1", "/exposures", "/summary"):
            for qs in ("as_of=-1", "as_of=4", "as_of=abc", "as_of=1&as_of=2"):
                r = requests.get(f"{self.base}{path}?{qs}", headers=self.h("tok-ops"), timeout=5)
                self.assertEqual(r.status_code, 422, (path, qs, r.text))
        self.assertEqual(
            self.post_api("/releases", "tok-feed", "s3-asof-r1", {
                "package": "libz", "version": "1.1.0", "day": 3,
            }).status_code,
            201,
        )
        self.assertEqual(
            self.post_api("/deployments/d1/scans", "tok-scanner", "s3-asof-sc1", {
                "day": 4, "packages": [{"package": "libz", "version": "1.1.0"}],
            }).status_code,
            200,
        )
        self.assertEqual(
            requests.get(f"{self.base}/exposures?as_of=3", headers=self.h("tok-ops"), timeout=5).json()["exposures"],
            exp3,
        )
        self.assertEqual(
            requests.get(f"{self.base}/exposures?as_of=4", headers=self.h("tok-ops"), timeout=5).json()["exposures"],
            [],
        )
        doc = requests.get(f"{self.base}/_test/export", timeout=5).json()
        fresh = ServerProc(os.path.join(self.tmpdir, "db_stage3_hist"))
        fresh.start()
        try:
            self.assertEqual(
                requests.post(f"{fresh.base}/_test/import", json=doc, timeout=10).status_code,
                204,
            )
            self.assertEqual(
                requests.get(f"{fresh.base}/exposures?as_of=3", headers=self.h("tok-ops"), timeout=5).json()["exposures"],
                exp3,
            )
            self.assertEqual(
                requests.get(f"{fresh.base}/exposures?as_of=4", headers=self.h("tok-ops"), timeout=5).json()["exposures"],
                [],
            )
        finally:
            fresh.stop()

    def test_stage2_import_min_as_of_and_stage3_round_trip(self) -> None:
        stage2_path = os.path.abspath(os.path.join(
            os.path.dirname(__file__), "..", "stage-2", "app.py"
        ))
        s2 = ServerProc(os.path.join(self.tmpdir, "db_stage2"), app_path=stage2_path)
        s2.start()
        try:
            self.assertEqual(
                requests.post(f"{s2.base}/_test/reset", json=self.fixture, timeout=5).status_code,
                204,
            )
            self.assertEqual(
                self.post_api("/releases", "tok-feed", "s2-r", {
                    "package": "libz", "version": "1.0.0", "day": 2,
                }, base=s2.base).status_code,
                201,
            )
            self.assertEqual(
                self.post_api("/advisories", "tok-feed", "s2-a", {
                    "advisory_id": "S2A", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 50, "likelihood": 100, "day": 2,
                }, base=s2.base).status_code,
                201,
            )
            self.assertEqual(
                self.post_api("/deployments/d1/scans", "tok-scanner", "s2-s", {
                    "day": 2, "packages": [{"package": "libz", "version": "1.0.0"}],
                }, base=s2.base).status_code,
                200,
            )
            doc2 = requests.get(f"{s2.base}/_test/export", timeout=5).json()
            self.assertEqual(doc2["format"], "exposure-stage2-export-v1")
        finally:
            s2.stop()
        r = requests.post(f"{self.base}/_test/import", json=doc2, timeout=10)
        self.assertEqual(r.status_code, 204)
        self.assertEqual(
            requests.get(f"{self.base}/summary?as_of=1",
                         headers=self.h("tok-ops"), timeout=5).status_code,
            422,
        )
        summary2 = requests.get(f"{self.base}/summary?as_of=2",
                                headers=self.h("tok-ops"), timeout=5).json()
        self.assertEqual(summary2["day"], 2)
        self.assertEqual(summary2["open_exposures"], 1)
        doc3 = requests.get(f"{self.base}/_test/export", timeout=5).json()
        self.assertEqual(doc3["format"], "exposure-stage3-export-v1")
        self.assertEqual(doc3["state"]["min_as_of_day"], 2)
        fresh = ServerProc(os.path.join(self.tmpdir, "db_stage3_fresh"))
        fresh.start()
        try:
            self.assertEqual(
                requests.post(f"{fresh.base}/_test/import", json=doc3, timeout=10).status_code,
                204,
            )
            self.assertEqual(
                requests.get(f"{fresh.base}/summary?as_of=2",
                             headers=self.h("tok-ops"), timeout=5).json(),
                summary2,
            )
            fresh.kill_ungraceful()
            fresh.start()
            self.assertEqual(
                requests.get(f"{fresh.base}/summary?as_of=2",
                             headers=self.h("tok-ops"), timeout=5).json(),
                summary2,
            )
        finally:
            fresh.stop()

if __name__ == "__main__":
    unittest.main(verbosity=2)
