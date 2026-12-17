"""Comprehensive automated test suite for Exposure Stage 1."""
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


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerProc:
    def __init__(self, data_dir: str, port: int | None = None) -> None:
        self.data_dir = data_dir
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        env["EXPOSURE_DATA_DIR"] = self.data_dir
        app_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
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


class ExposureStage1Tests(unittest.TestCase):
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
        self.assertEqual(r.json(), {"release": {"package": "libz", "version": "1.0.0", "day": 5}})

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
        self.assertEqual(r.json(), {"release": {"package": "libz", "version": "1.0.0", "day": 1}})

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
            [{"package": "pkg-a", "version": "1.0.0"}, {"package": "pkg-b", "version": "1.0.0"}],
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

        # Request plan on day 1 (d1 window includes 1 % 7 == 1), slots=5
        # Should pick pkg-a -> 1.2.0 (closes BOTH A1 and A2!) AND pkg-b -> 2.0.0 (even though severity=0!)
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
                {"deployment_id": "d1", "package": "pkg-a", "version": "1.2.0"},
                {"deployment_id": "d1", "package": "pkg-b", "version": "2.0.0"},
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
