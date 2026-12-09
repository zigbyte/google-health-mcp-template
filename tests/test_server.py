import asyncio
import importlib
import json
import math
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from zoneinfo import ZoneInfo

# Ensure mcp/ is on sys.path
MCP_DIR = Path(__file__).resolve().parent.parent
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

# Set required env vars before importing server.py
os.environ.setdefault("GOOGLE_CLIENT_ID", "test-client-id")
os.environ.setdefault("GOOGLE_CLIENT_SECRET", "test-client-secret")
os.environ.setdefault("USER_TIMEZONE", "America/Toronto")
os.environ.setdefault("JWT_SIGNING_KEY", "unit-test-jwt-signing-key-32bytes!!")

# Stub optional external runtime dependencies (fastmcp, mcp, key_value, uvicorn)
# so this stdlib unittest suite runs cleanly in any Python 3.11+ environment.
_REGISTERED_ROUTES: dict[str, list[str]] = {}


def _install_stubs() -> None:
    if "uvicorn" not in sys.modules:
        uv = types.ModuleType("uvicorn")
        uv.run = MagicMock()
        sys.modules["uvicorn"] = uv

    if "pydantic" not in sys.modules:
        pyd = types.ModuleType("pydantic")

        class _BaseModel:
            def __init__(self, **kwargs):
                for k, v in kwargs.items():
                    setattr(self, k, v)

        pyd.BaseModel = _BaseModel
        sys.modules["pydantic"] = pyd

    if "fastmcp" not in sys.modules:
        fm = types.ModuleType("fastmcp")

        class _FastMCP:
            def __init__(self, *args, **kwargs):
                self.kwargs = kwargs

            def tool(self, *args, **kwargs):
                def _dec(fn):
                    return fn
                return _dec

            def custom_route(self, path: str, methods: list[str] | None = None):
                _REGISTERED_ROUTES[path] = list(methods or [])

                def _dec(fn):
                    return fn
                return _dec

            def http_app(self, *args, **kwargs):
                return MagicMock()

        fm.FastMCP = _FastMCP
        sys.modules["fastmcp"] = fm

        fm_server = types.ModuleType("fastmcp.server")
        fm_auth = types.ModuleType("fastmcp.server.auth")
        fm_jwt = types.ModuleType("fastmcp.server.auth.jwt_issuer")
        fm_jwt.derive_jwt_key = lambda high_entropy_material, salt: b"A" * 43 + b"="

        fm_prov = types.ModuleType("fastmcp.server.auth.providers")
        fm_google = types.ModuleType("fastmcp.server.auth.providers.google")

        class _GoogleProvider:
            def __init__(self, **kwargs):
                self._jwt_signing_key = b"test-signing-key"
                self._client_storage = kwargs.get("client_storage")

        fm_google.GoogleProvider = _GoogleProvider

        fm_deps = types.ModuleType("fastmcp.server.dependencies")
        fm_deps.get_access_token = MagicMock(return_value=None)

        sys.modules["fastmcp.server"] = fm_server
        sys.modules["fastmcp.server.auth"] = fm_auth
        sys.modules["fastmcp.server.auth.jwt_issuer"] = fm_jwt
        sys.modules["fastmcp.server.auth.providers"] = fm_prov
        sys.modules["fastmcp.server.auth.providers.google"] = fm_google
        sys.modules["fastmcp.server.dependencies"] = fm_deps

    if "key_value" not in sys.modules:
        kv = types.ModuleType("key_value")
        kv_aio = types.ModuleType("key_value.aio")
        kv_ad = types.ModuleType("key_value.aio.adapters")
        kv_pyd = types.ModuleType("key_value.aio.adapters.pydantic")

        class _PydanticAdapter:
            def __class_getitem__(cls, item):
                return cls

            def __init__(self, *args, **kwargs):
                pass

        kv_pyd.PydanticAdapter = _PydanticAdapter

        kv_wr = types.ModuleType("key_value.aio.wrappers")
        kv_enc = types.ModuleType("key_value.aio.wrappers.encryption")

        class _FernetEncryptionWrapper:
            def __init__(self, *args, **kwargs):
                pass

        kv_enc.FernetEncryptionWrapper = _FernetEncryptionWrapper

        sys.modules["key_value"] = kv
        sys.modules["key_value.aio"] = kv_aio
        sys.modules["key_value.aio.adapters"] = kv_ad
        sys.modules["key_value.aio.adapters.pydantic"] = kv_pyd
        sys.modules["key_value.aio.wrappers"] = kv_wr
        sys.modules["key_value.aio.wrappers.encryption"] = kv_enc

    if "mcp" not in sys.modules:
        mcp_mod = types.ModuleType("mcp")
        mcp_srv = types.ModuleType("mcp.server")
        mcp_auth = types.ModuleType("mcp.server.auth")
        mcp_prov = types.ModuleType("mcp.server.auth.provider")
        mcp_prov.AccessToken = MagicMock
        mcp_prov.RefreshToken = MagicMock
        mcp_prov.TokenError = Exception

        mcp_shared = types.ModuleType("mcp.shared")
        mcp_sh_auth = types.ModuleType("mcp.shared.auth")
        mcp_sh_auth.OAuthClientInformationFull = MagicMock
        mcp_sh_auth.OAuthToken = MagicMock

        sys.modules["mcp"] = mcp_mod
        sys.modules["mcp.server"] = mcp_srv
        sys.modules["mcp.server.auth"] = mcp_auth
        sys.modules["mcp.server.auth.provider"] = mcp_prov
        sys.modules["mcp.shared"] = mcp_shared
        sys.modules["mcp.shared.auth"] = mcp_sh_auth


_install_stubs()
import server  # noqa: E402


class _FakeSnap:
    def __init__(self, doc_id: str, data: dict | None):
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self):
        return dict(self._data) if self._data is not None else None


class _FakeQuery:
    def __init__(self, docs: dict[str, dict]):
        self._docs = docs
        self._filters: list[tuple[str, str, object]] = []

    def where(self, field: str, op: str, val: object):
        q = _FakeQuery(self._docs)
        q._filters = list(self._filters) + [(field, op, val)]
        return q

    async def stream(self):
        for doc_id, data in self._docs.items():
            ok = True
            for field, op, val in self._filters:
                v = data.get(field)
                if v is None:
                    ok = False
                    break
                if op == ">=" and not (v >= val):
                    ok = False
                elif op == "<=" and not (v <= val):
                    ok = False
                elif op == "==" and not (v == val):
                    ok = False
            if ok:
                yield _FakeSnap(doc_id, data)


class _FakeDocRef:
    def __init__(self, store: dict[str, dict], doc_id: str):
        self._store = store
        self._doc_id = doc_id

    async def get(self):
        return _FakeSnap(self._doc_id, self._store.get(self._doc_id))

    async def set(self, payload: dict, merge: bool = False):
        if merge and self._doc_id in self._store:
            self._store[self._doc_id] = {**self._store[self._doc_id], **payload}
        else:
            self._store[self._doc_id] = dict(payload)


class _FakeCollection:
    def __init__(self, store: dict[str, dict]):
        self._store = store

    def document(self, doc_id: str):
        return _FakeDocRef(self._store, doc_id)

    def where(self, field: str, op: str, val: object):
        return _FakeQuery(self._store).where(field, op, val)


class _FakeFirestore:
    def __init__(self, collections: dict[str, dict[str, dict]] | None = None):
        self.collections: dict[str, dict[str, dict]] = {
            k: dict(v) for k, v in (collections or {}).items()
        }

    def collection(self, name: str):
        self.collections.setdefault(name, {})
        return _FakeCollection(self.collections[name])


class TestSecurityAndValidation(unittest.TestCase):
    def test_data_type_regex_rejects_traversal_and_invalid_chars(self):
        self.assertEqual(server._validate_data_type("daily-resting-heart-rate"), "daily-resting-heart-rate")
        self.assertEqual(server._validate_data_type("steps2"), "steps2")
        for bad in ["../users/other", "steps/extra", "STEPS", "weight;drop", "", "heart_rate"]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                server._validate_data_type(bad)

    def test_fetch_and_query_reject_invalid_data_type(self):
        async def _run():
            with self.assertRaises(ValueError):
                await server._fetch_data_points("../secret")
            with self.assertRaises(ValueError):
                await server.query_health_data_type("bad/type")

        asyncio.run(_run())

    def test_allowed_email_fail_closed(self):
        tok_obj = MagicMock()
        tok_obj.token = "oauth-access-token"
        tok_obj.claims = {"email": "owner@example.com"}

        with patch.object(server, "get_access_token", return_value=tok_obj):
            # Unset/empty ALLOWED_EMAIL must fail closed!
            with patch.dict(os.environ, {"ALLOWED_EMAIL": ""}, clear=False):
                with self.assertRaises(PermissionError):
                    server._get_verified_token()

            # Matching ALLOWED_EMAIL succeeds
            with patch.dict(os.environ, {"ALLOWED_EMAIL": "owner@example.com"}, clear=False):
                self.assertEqual(server._get_verified_token(), "oauth-access-token")

            # Mismatched ALLOWED_EMAIL fails
            with patch.dict(os.environ, {"ALLOWED_EMAIL": "other@example.com"}, clear=False):
                with self.assertRaises(PermissionError):
                    server._get_verified_token()


class TestCGMAnalyticsAndLLU(unittest.TestCase):
    def test_tbr_tar_and_none_last_point_and_fasting_window(self):
        # America/Toronto in November is EST (UTC-5):
        # 07:00Z = 02:00 local (OUTSIDE 04:00..06:59 fasting window)
        # 10:00Z = 05:00 local (INSIDE 04:00..06:59 fasting window)
        # 11:30Z = 06:30 local (INSIDE 04:00..06:59 fasting window)
        points = {
            "2026-11-20T07:00:00Z": {"mg_dl": 50.0, "trend": 1},   # <54 (L2 hypo) & <70, NOT fasting
            "2026-11-20T10:00:00Z": {"mg_dl": 65.0, "trend": 2},   # <70, fasting
            "2026-11-20T11:30:00Z": {"mg_dl": 95.0, "trend": 3},   # 70-140, fasting
            "2026-11-20T15:00:00Z": {"mg_dl": 155.0, "trend": 4},  # >140, <=180
            "2026-11-20T16:00:00Z": {"mg_dl": 195.0, "trend": 5},  # >180 & >140
            "2026-11-20T17:00:00Z": {"mg_dl": None, "trend": 3},   # None last point -> must NOT crash
        }
        stats = server._compute_glucose_day_stats(points)
        self.assertEqual(stats["sample_count"], 5)
        self.assertEqual(stats["tbr_below_54_pct"], 20.0)
        self.assertEqual(stats["tbr_below_70_pct"], 40.0)
        self.assertEqual(stats["tir_70_140_pct"], 20.0)
        self.assertEqual(stats["tir_70_180_pct"], 40.0)
        self.assertEqual(stats["tar_above_140_pct"], 40.0)
        self.assertEqual(stats["tar_above_180_pct"], 20.0)
        # Fasting should average 65.0 and 95.0 => 80.0 (NOT 50.0 at 02:00 local!)
        self.assertEqual(stats["fasting_mg_dl"], 80.0)
        # Last valid point is 195.0 at 16:00Z (not the None point at 17:00Z)
        self.assertEqual(stats["latest_mg_dl"], 195.0)
        self.assertEqual(stats["latest_timestamp"], "2026-11-20T16:00:00Z")

    def test_get_glucose_gmi_14d_gate_utc_sort_and_meal_spikes(self):
        async def _run():
            # 1) <14 days -> gmi_pct is None, gmi_requires_14d is True
            g_docs_7d = {}
            for i in range(7):
                day = f"2026-11-{10 + i:02d}"
                pts = {
                    f"{day}T12:00:00-05:00": {"mg_dl": 90.0, "trend": 3},  # 17:00Z (pre-meal -10m)
                    f"{day}T17:15:00Z": {"mg_dl": 135.0, "trend": 4},      # +5m after meal (excluded from pre-meal -20..0)
                    f"{day}T17:45:00Z": {"mg_dl": 150.0, "trend": 4},      # +35m post-meal peak
                }
                g_docs_7d[day] = {"date": day, "points": pts, **server._compute_glucose_day_stats(pts)}

            fake_db_7d = _FakeFirestore({server.GLUCOSE_COLLECTION: g_docs_7d})
            meals_payload = {
                "meals": [
                    # Malformed meal that would crash if not isolated
                    {"nutritionLog": {"interval": {"startTime": "not-a-timestamp"}, "foodDisplayName": "Bad"}},
                    # Valid meal + exact duplicate
                    {
                        "nutritionLog": {
                            "interval": {"startTime": "2026-11-10T17:10:00Z"},
                            "foodDisplayName": "Oats",
                            "energy": {"kcal": 400},
                            "totalCarbohydrate": {"grams": 60},
                        }
                    },
                    {
                        "nutritionLog": {
                            "interval": {"startTime": "2026-11-10T17:10:00Z"},
                            "foodDisplayName": "Oats",
                            "energy": {"kcal": 400},
                            "totalCarbohydrate": {"grams": 60},
                        }
                    },
                ]
            }

            async def _fake_meals(**kwargs):
                return meals_payload

            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db_7d),
                patch.object(server, "get_meals", new=_fake_meals),
                patch.dict(os.environ, {"LLU_EMAIL": "", "LLU_PASSWORD": ""}, clear=False),
            ):
                res7 = await server.get_glucose(
                    start_date="2026-11-10", end_date="2026-11-16", include_meal_spikes=True
                )

            self.assertIsNone(res7["summary"]["gmi_pct"])
            self.assertTrue(res7["summary"]["gmi_requires_14d"])
            self.assertIn("tbr_below_70_pct", res7["summary"])
            self.assertIn("tbr_below_54_pct", res7["summary"])
            self.assertIn("tar_above_140_pct", res7["summary"])
            self.assertIn("tar_above_180_pct", res7["summary"])
            # Deduped to 1 spike; pre-meal must be 90.0 (excluding 135.0 at +5m), peak 150.0 -> delta 60.0
            self.assertEqual(len(res7["meal_spikes"]), 1)
            self.assertEqual(res7["meal_spikes"][0]["pre_meal_mg_dl"], 90.0)
            self.assertEqual(res7["meal_spikes"][0]["peak_mg_dl"], 150.0)
            self.assertEqual(res7["meal_spikes"][0]["delta_mg_dl"], 60.0)

            # 2) >=14 days -> gmi_pct is populated, gmi_requires_14d is False
            g_docs_14d = {}
            for i in range(14):
                day = f"2026-11-{1 + i:02d}"
                pts = {f"{day}T12:00:00Z": {"mg_dl": 100.0, "trend": 3}}
                g_docs_14d[day] = {"date": day, "points": pts, **server._compute_glucose_day_stats(pts)}
            fake_db_14d = _FakeFirestore({server.GLUCOSE_COLLECTION: g_docs_14d})
            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db_14d),
                patch.dict(os.environ, {"LLU_EMAIL": "", "LLU_PASSWORD": ""}, clear=False),
            ):
                res14 = await server.get_glucose(
                    start_date="2026-11-01", end_date="2026-11-14", include_meal_spikes=False
                )
            self.assertFalse(res14["summary"]["gmi_requires_14d"])
            self.assertEqual(res14["summary"]["gmi_pct"], round(3.31 + 0.02392 * 100.0, 2))

        asyncio.run(_run())

    def test_fernet_round_trip_and_plaintext_backward_compat(self):
        with patch.dict(os.environ, {"JWT_SIGNING_KEY": "my-super-secret-signing-key"}, clear=False):
            enc, is_enc = server._encrypt_llu_token("llu-jwt-secret-token")
            self.assertTrue(is_enc)
            self.assertNotEqual(enc, "llu-jwt-secret-token")
            self.assertEqual(server._decrypt_llu_token(enc, encrypted=True), "llu-jwt-secret-token")
            # Backward-compatible read of legacy plaintext token
            self.assertEqual(server._decrypt_llu_token("legacy-plaintext-jwt", encrypted=None), "legacy-plaintext-jwt")

    def test_llu_timestamp_tz_conversion_and_status_check(self):
        # FactoryTimestamp -> UTC
        dt_utc = server._parse_llu_timestamp("11/20/2026 05:00:00 PM", default_tz=timezone.utc)
        self.assertEqual(dt_utc, datetime(2026, 11, 20, 17, 0, 0, tzinfo=timezone.utc))
        # Fallback local Timestamp -> America/Toronto (UTC-5 in Nov) -> UTC
        dt_local_to_utc = server._parse_llu_timestamp(
            "11/20/2026 12:00:00 PM", default_tz=ZoneInfo("America/Toronto")
        )
        self.assertEqual(dt_local_to_utc, datetime(2026, 11, 20, 17, 0, 0, tzinfo=timezone.utc))

        # Status check fails loudly when status != 0
        server._check_llu_status({"status": 0}, "test")
        with self.assertRaises(RuntimeError):
            server._check_llu_status({"status": 2, "error": "invalid"}, "connections")


class TestDailyCutSummaryAndStrengthE1RM(unittest.TestCase):
    def test_sleep_debt_sessions_key_fiber_and_completeness_gate(self):
        async def _run():
            today = datetime.now(server.USER_TZ).date()
            d_complete_1k = (today - timedelta(days=3)).isoformat()
            d_incomplete_850 = (today - timedelta(days=2)).isoformat()
            d_complete_2m_650 = (today - timedelta(days=1)).isoformat()

            energy_res = {
                "daily_energy": {
                    d_complete_1k: {"tdee_kcal": 2200.0, "active_zone_minutes": 30},
                    d_incomplete_850: {"tdee_kcal": 2100.0, "active_zone_minutes": 20},
                    d_complete_2m_650: {"tdee_kcal": 2000.0, "active_zone_minutes": 15},
                }
            }
            meals_res = {
                "meals": [
                    {
                        "nutritionLog": {
                            "interval": {"startTime": f"{d_complete_1k}T12:00:00Z"},
                            "foodDisplayName": "Big Bowl",
                            "energy": {"kcal": 1100},
                            "totalFiber": {"grams": 14.5},
                            "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 80}}],
                        }
                    },
                    {
                        "nutritionLog": {
                            "interval": {"startTime": f"{d_incomplete_850}T12:00:00Z"},
                            "foodDisplayName": "Light Lunch",
                            "energy": {"kcal": 850},
                            "nutrients": [
                                {"nutrient": "PROTEIN", "quantity": {"grams": 50}},
                                {"nutrient": "DIETARY_FIBER", "quantity": {"grams": 8.0}},
                            ],
                        }
                    },
                    {
                        "nutritionLog": {
                            "interval": {"startTime": f"{d_complete_2m_650}T09:00:00Z"},
                            "foodDisplayName": "Eggs",
                            "energy": {"kcal": 350},
                            "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 30}}],
                        }
                    },
                    {
                        "nutritionLog": {
                            "interval": {"startTime": f"{d_complete_2m_650}T18:00:00Z"},
                            "foodDisplayName": "Chicken",
                            "energy": {"kcal": 350},
                            "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 45}}],
                        }
                    },
                ]
            }
            sleep_res = {
                "sessions": [
                    {
                        "sleep": {
                            "interval": {"endTime": f"{d_complete_2m_650}T12:00:00Z"},
                            "stages": [
                                {
                                    "type": "DEEP",
                                    "interval": {
                                        "startTime": f"{d_complete_2m_650}T06:00:00Z",
                                        "endTime": f"{d_complete_2m_650}T12:00:00Z",
                                    },
                                }
                            ],
                        }
                    }
                ]
            }

            def _async_const(val):
                async def _fn(*args, **kwargs):
                    return val
                return _fn

            with (
                patch.object(server, "get_daily_energy", new=_async_const(energy_res)),
                patch.object(server, "get_meals", new=_async_const(meals_res)),
                patch.object(server, "get_hydration", new=_async_const({"daily_totals": {}})),
                patch.object(server, "get_body_composition", new=_async_const({"weights": []})),
                patch.object(server, "get_recovery_vitals", new=_async_const({"daily_vitals": {}})),
                patch.object(server, "get_daily_checkins", new=_async_const({"checkins": []})),
                patch.object(server, "get_sleep", new=_async_const(sleep_res)),
                patch.object(server, "get_glucose", new=_async_const({})),
                patch.object(server, "get_supplement_med_logs", new=_async_const({"logs": []})),
                patch.object(server, "_evaluate_and_sync_streaks", new=_async_const(({"tracks": {}}, {}))),
                patch.object(server, "_load_user_goals", new=_async_const((server._default_goals_from_env(), "default"))),
            ):
                res = await server.get_daily_cut_summary(days=5)

            # Sleep debt: 6.0h vs 7.5h target => 1.5h (was None before fix!)
            self.assertEqual(res["derived_signals"]["sleep_debt_hours_window"], 1.5)
            ds = res["daily_summary"]
            self.assertTrue(ds[d_complete_1k]["is_complete_day"])
            self.assertFalse(ds[d_incomplete_850]["is_complete_day"])
            self.assertTrue(ds[d_complete_2m_650]["is_complete_day"])
            self.assertEqual(ds[d_complete_1k]["fiber_g"], 14.5)
            self.assertEqual(ds[d_incomplete_850]["fiber_g"], 8.0)

        asyncio.run(_run())

    def test_epley_e1rm_r1_and_r15_cap(self):
        async def _run():
            today = datetime.now(server.USER_TZ).date().isoformat()
            fake_db = _FakeFirestore(
                {
                    server.STRENGTH_COLLECTION: {
                        "log1": {
                            "date": today,
                            "exercise": "Bench Press",
                            "exercise_key": "bench press",
                            "logged_at": f"{today}T12:00:00Z",
                            "total_sets": 1,
                            "total_volume_lbs": 200.0,
                            "top_weight_lbs": 200.0,
                            "sets": [{"weight_lbs": 200, "reps": 1}],
                        },
                        "log2": {
                            "date": today,
                            "exercise": "Goblet Squat",
                            "exercise_key": "goblet squat",
                            "logged_at": f"{today}T12:05:00Z",
                            "total_sets": 1,
                            "total_volume_lbs": 1500.0,
                            "top_weight_lbs": 100.0,
                            "sets": [{"weight_lbs": 100, "reps": 15}],
                        },
                    }
                }
            )
            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db),
            ):
                res = await server.get_strength_logs(start_date=today, end_date=today)

            # r=1 -> exact w_val (200.0), not 206.7
            self.assertEqual(res["exercise_summary"]["Bench Press"]["top_e1rm_lbs"], 200.0)
            # r=15 -> capped at 12 reps: 100 * (1 + 12/30) = 140.0, not 150.0
            self.assertEqual(res["exercise_summary"]["Goblet Squat"]["top_e1rm_lbs"], 140.0)

        asyncio.run(_run())


class TestProgressiveStreaksAndCron(unittest.TestCase):
    def test_streaks_over_25_and_65_days_not_capped_at_21(self):
        base = datetime(2026, 9, 1, tzinfo=timezone.utc).date()
        track = server._default_streaks_doc()["tracks"]["steps"]
        track["threshold_history"] = [{"effective_from": base.isoformat(), "target": 6000}]
        cycle_rules = server._default_streaks_doc()["cycle_rules"]

        # 30 consecutive hit days
        days_30 = [(base + timedelta(days=i)).isoformat() for i in range(30)]
        vals_30 = {d: 7000.0 for d in days_30}
        out30 = server._evaluate_daily_track_pure(
            track, "steps", vals_30, days_30, days_30[-1], cycle_rules, {}, []
        )
        self.assertEqual(out30["current_streak"], 30)
        self.assertEqual(out30["best_streak"], 30)

        # 65 consecutive hit days (exceeds 60d cache -> archived_streak_hits preserves count)
        days_65 = [(base + timedelta(days=i)).isoformat() for i in range(65)]
        vals_65 = {d: 7000.0 for d in days_65}
        out65 = server._evaluate_daily_track_pure(
            track, "steps", vals_65, days_65, days_65[-1], cycle_rules, {}, []
        )
        self.assertEqual(out65["current_streak"], 65)
        self.assertEqual(len(out65["evaluated_days_cache"]), 60)

    def test_falsy_zero_max_freeze_bank_and_empty_cycle_lists(self):
        track = server._default_streaks_doc()["tracks"]["steps"]
        track["max_freeze_bank"] = 0
        track["freeze_bank"] = 0
        cycle_rules = {
            "menstrual_step_multiplier": 0.75,
            "menstrual_step_days": [],
            "menstrual_free_pause_days": [],
            "joint_pain_pause_threshold": 5.0,
        }
        checkins = [{"date": "2026-11-10", "cycle_day_1": True}]
        # Day 1 of cycle, but menstrual_free_pause_days=[] -> must NOT pause!
        paused, reason = server._is_readiness_paused(
            "2026-11-10", "steps", track, cycle_rules, {}, checkins
        )
        self.assertFalse(paused)
        self.assertIsNone(reason)

        # Day 1 of cycle, but menstrual_step_days=[] -> must NOT reduce target!
        tgt = server._effective_daily_target("2026-11-10", "steps", track, cycle_rules, checkins)
        self.assertEqual(tgt, 6000.0)

        # With max_freeze_bank=0, earning a 7-day streak must NOT grant a freeze shield
        base = datetime(2026, 11, 1, tzinfo=timezone.utc).date()
        days_7 = [(base + timedelta(days=i)).isoformat() for i in range(7)]
        out = server._evaluate_daily_track_pure(
            track, "steps", {d: 8000.0 for d in days_7}, days_7, days_7[-1], cycle_rules, {}, []
        )
        self.assertEqual(out["freeze_bank"], 0)

    def test_rhr_elevated_flag_triggers_readiness_pause(self):
        track = server._default_streaks_doc()["tracks"]["steps"]
        cycle_rules = server._default_streaks_doc()["cycle_rules"]
        paused, reason = server._is_readiness_paused(
            "2026-11-15", "steps", track, cycle_rules, {}, [], rhr_elevated_flag=True
        )
        self.assertTrue(paused)
        self.assertEqual(reason, "rhr_elevated_recovery")

    def test_dismiss_level_up_prevents_reproposal_until_customized(self):
        async def _run():
            doc = server._default_streaks_doc()
            base = datetime(2026, 11, 1, tzinfo=timezone.utc).date()
            doc["tracks"]["steps"]["threshold_history"] = [{"effective_from": base.isoformat(), "target": 6000}]
            days_14 = [(base + timedelta(days=i)).isoformat() for i in range(14)]
            evaluated = server._evaluate_daily_track_pure(
                doc["tracks"]["steps"],
                "steps",
                {d: 8000.0 for d in days_14},
                days_14,
                days_14[-1],
                doc["cycle_rules"],
                {},
                [],
            )
            self.assertIsNotNone(evaluated["level_up_pending"])
            self.assertEqual(evaluated["level_up_pending"]["proposed_level"], 2)
            doc["tracks"]["steps"] = evaluated

            fake_db = _FakeFirestore({server.PROFILE_COLLECTION: {"streaks": doc}})
            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db),
            ):
                res = await server.update_streak_rules(action="dismiss_level_up", metric="steps")
                self.assertEqual(res["track"]["dismissed_level"], 2)
                self.assertIsNone(res["track"]["level_up_pending"])

                # Re-evaluating next day must NOT re-propose level 2!
                next_day = (base + timedelta(days=14)).isoformat()
                re_eval = server._evaluate_daily_track_pure(
                    res["track"],
                    "steps",
                    {next_day: 8500.0},
                    [next_day],
                    next_day,
                    doc["cycle_rules"],
                    {},
                    [],
                )
                self.assertIsNone(re_eval["level_up_pending"])

        asyncio.run(_run())

    def test_update_streak_rules_rejects_nan_inf_and_invalid_bounds(self):
        async def _run():
            doc = server._default_streaks_doc()
            fake_db = _FakeFirestore({server.PROFILE_COLLECTION: {"streaks": doc}})
            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db),
            ):
                with self.assertRaises(ValueError):
                    await server.update_streak_rules(action="customize", metric="steps", custom_target=float("nan"))
                with self.assertRaises(ValueError):
                    await server.update_streak_rules(action="customize", metric="steps", step_increment=float("inf"))
                with self.assertRaises(ValueError):
                    await server.update_streak_rules(
                        action="customize_cycle_rules", menstrual_step_multiplier=float("nan")
                    )
                # min_hits > days_to_level_up
                with self.assertRaises(ValueError):
                    await server.update_streak_rules(
                        action="customize", metric="steps", days_to_level_up=10, min_hits_to_level_up=12
                    )
                # custom_target > max_target
                with self.assertRaises(ValueError):
                    await server.update_streak_rules(
                        action="customize", metric="steps", custom_target=12000, max_target=10000
                    )

        asyncio.run(_run())

    def test_weekly_strength_evaluator(self):
        track = server._default_streaks_doc()["tracks"]["strength"]
        track["threshold_history"] = [{"effective_from": "2026-10-01", "target": 2}]
        completed_weeks = [
            ("2026-W45", "2026-11-02", "2026-11-08"),
            ("2026-W46", "2026-11-09", "2026-11-15"),
            ("2026-W47", "2026-11-16", "2026-11-22"),
        ]
        strength_days = {
            "2026-W45": {"2026-11-03", "2026-11-06"},
            "2026-W46": {"2026-11-10", "2026-11-12", "2026-11-14"},
            "2026-W47": {"2026-11-17", "2026-11-20"},
        }
        out = server._evaluate_weekly_strength_track_pure(
            track, strength_days, completed_weeks, server._default_streaks_doc()["cycle_rules"], {}, []
        )
        self.assertEqual(out["current_streak"], 3)
        self.assertIsNotNone(out["level_up_pending"])
        self.assertEqual(out["level_up_pending"]["proposed_target"], 3.0)

    def test_cron_sync_glucose_post_only_sanitized_500_and_streaks_eval(self):
        self.assertEqual(_REGISTERED_ROUTES.get("/cron/sync-glucose"), ["POST"])

        async def _run():
            req = MagicMock()
            req.headers = {"x-cron-secret": "top-secret"}

            # 1) Happy path runs _evaluate_and_sync_streaks(include_google_health=False)
            eval_mock = AsyncMock(return_value=({}, {}))
            with (
                patch.dict(os.environ, {"CRON_SECRET": "top-secret"}, clear=False),
                patch.object(server, "_llu_sync_latest", new=AsyncMock(return_value={"ok": True, "status": "synced"})),
                patch.object(server, "_evaluate_and_sync_streaks", new=eval_mock),
            ):
                resp = await server.cron_sync_glucose(req)
                self.assertEqual(resp.status_code, 200)
                body = json.loads(resp.body.decode("utf-8"))
                self.assertTrue(body["streaks_synced"])
                eval_mock.assert_awaited_once_with(include_google_health=False)

            # 2) Error path sanitizes 500 error (must NOT leak internal secret/exception message)
            with (
                patch.dict(os.environ, {"CRON_SECRET": "top-secret"}, clear=False),
                patch.object(server, "_llu_sync_latest", new=AsyncMock(side_effect=RuntimeError("SECRET_DB_URL_LEAK"))),
            ):
                resp_err = await server.cron_sync_glucose(req)
                self.assertEqual(resp_err.status_code, 500)
                err_body = json.loads(resp_err.body.decode("utf-8"))
                self.assertNotIn("SECRET_DB_URL_LEAK", err_body["error"])

        asyncio.run(_run())

    def test_evaluate_and_sync_streaks_all_4_tracks_and_rhr_pause_and_force_refresh(self):
        async def _run():
            today = datetime.now(server.USER_TZ).date()
            yest = (today - timedelta(days=1)).isoformat()
            d2 = (today - timedelta(days=2)).isoformat()
            doc = server._default_streaks_doc()
            doc["tracks"]["protein"]["enabled"] = True

            # Elevated RHR: 10 baseline days at 58 bpm, then last 2 days at 72 bpm
            vitals = {}
            for i in range(12, 2, -1):
                vitals[(today - timedelta(days=i)).isoformat()] = {"resting_hr_bpm": 58.0}
            vitals[d2] = {"resting_hr_bpm": 72.0}
            vitals[yest] = {"resting_hr_bpm": 73.0}

            glucose_docs = {
                d2: {"date": d2, "sample_count": 250, "tir_70_140_pct": 88.0},
                yest: {"date": yest, "sample_count": 240, "tir_70_140_pct": 90.0},
            }
            fake_db = _FakeFirestore(
                {
                    server.PROFILE_COLLECTION: {"streaks": doc},
                    server.CHECKIN_COLLECTION: {},
                    server.GLUCOSE_COLLECTION: glucose_docs,
                    server.STRENGTH_COLLECTION: {},
                }
            )

            async def _fake_steps(**kwargs):
                return {"daily_steps": {d2: 3000, yest: 3000}}  # below target -> paused by elevated RHR!

            async def _fake_vitals(**kwargs):
                return {"daily_vitals": vitals}

            async def _fake_meals(**kwargs):
                return {
                    "meals": [
                        {
                            "nutritionLog": {
                                "interval": {"startTime": f"{yest}T12:00:00Z"},
                                "foodDisplayName": "Steak",
                                "energy": {"kcal": 1200},
                                "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 135}}],
                            }
                        },
                        {
                            "nutritionLog": {
                                "interval": {"startTime": f"{d2}T12:00:00Z"},
                                "foodDisplayName": "Snack",
                                "energy": {"kcal": 400},  # incomplete day -> unlogged!
                                "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 20}}],
                            }
                        },
                    ]
                }

            load_spy = AsyncMock(side_effect=server._load_streaks_doc)
            with (
                patch.object(server, "_get_firestore_client", return_value=fake_db),
                patch.object(server, "_load_streaks_doc", new=load_spy),
                patch.object(server, "get_steps", new=_fake_steps),
                patch.object(server, "get_recovery_vitals", new=_fake_vitals),
                patch.object(server, "get_meals", new=_fake_meals),
            ):
                out_doc, overlay = await server._evaluate_and_sync_streaks(include_google_health=True)

            # Must have called _load_streaks_doc(force_refresh=True)
            load_spy.assert_awaited_once_with(force_refresh=True)
            # Steps paused by elevated RHR
            self.assertEqual(out_doc["tracks"]["steps"]["evaluated_days_cache"][yest]["status"], "paused")
            self.assertEqual(out_doc["tracks"]["steps"]["evaluated_days_cache"][yest]["note"], "rhr_elevated_recovery")
            self.assertEqual(overlay["steps"]["today_status"], "paused")
            # CGM TIR backfilled multi-day (both d2 and yest hit)
            self.assertEqual(out_doc["tracks"]["cgm_tir"]["evaluated_days_cache"][d2]["status"], "hit")
            self.assertEqual(out_doc["tracks"]["cgm_tir"]["evaluated_days_cache"][yest]["status"], "hit")
            # Protein: yest complete (1200 kcal, 135g -> hit), d2 incomplete (400 kcal -> unlogged)
            self.assertEqual(out_doc["tracks"]["protein"]["evaluated_days_cache"][yest]["status"], "hit")
            self.assertEqual(out_doc["tracks"]["protein"]["evaluated_days_cache"][d2]["status"], "unlogged")

        asyncio.run(_run())

    def test_load_streaks_doc_firestore_error_does_not_cache_or_overwrite(self):
        async def _run():
            # Reset module cache
            server._streaks_cache = None
            server._streaks_cache_ts = 0.0

            failing_doc = MagicMock()
            failing_doc.get = AsyncMock(side_effect=ConnectionError("Firestore unavailable"))
            failing_doc.set = AsyncMock()
            failing_col = MagicMock()
            failing_col.document = MagicMock(return_value=failing_doc)
            failing_db = MagicMock()
            failing_db.collection = MagicMock(return_value=failing_col)

            with (
                patch.object(server, "_get_firestore_client", return_value=failing_db),
                patch.object(server, "_get_verified_token", return_value="tok"),
            ):
                # 1) Direct load raises and leaves cache empty
                with self.assertRaises(RuntimeError):
                    await server._load_streaks_doc(force_refresh=True)
                self.assertIsNone(server._streaks_cache)

                # 2) _evaluate_and_sync_streaks aborts and NEVER writes defaults
                with self.assertRaises(RuntimeError):
                    await server._evaluate_and_sync_streaks(include_google_health=False)
                failing_doc.set.assert_not_awaited()

                # 3) update_streak_rules aborts and NEVER writes defaults
                with self.assertRaises(RuntimeError):
                    await server.update_streak_rules(action="pause_today", metric="steps")
                failing_doc.set.assert_not_awaited()

            # 4) Missing doc (exists=False) is NOT an error and initializes defaults safely
            empty_db = _FakeFirestore({server.PROFILE_COLLECTION: {}})
            with patch.object(server, "_get_firestore_client", return_value=empty_db):
                doc = await server._load_streaks_doc(force_refresh=True)
                self.assertIn("steps", doc["tracks"])
                self.assertIsNotNone(server._streaks_cache)

        asyncio.run(_run())


class TestP1P2Fixes(unittest.TestCase):
    def test_fastmcp_instructions_cover_all_domains(self):
        instructions = (
            getattr(server.mcp, "instructions", None)
            or getattr(server.mcp, "kwargs", {}).get("instructions", "")
        )
        lower = instructions.lower()
        for expected in [
            "sleep",
            "steps",
            "workouts",
            "heart rate",
            "hrv",
            "body",
            "weight",
            "nutrition",
            "meals",
            "hydration",
            "freestyle libre",
            "cgm",
            "glucose",
            "spikes",
            "supplements",
            "vitamins",
            "medications",
            "progressive streaks",
            "goals",
            "milestones",
            "get_daily_cut_summary",
            "get_glucose",
            "get_streaks",
            "log_supplement_or_med",
        ]:
            self.assertIn(expected, lower, f"Missing {expected!r} in FastMCP instructions")

    def test_http_app_uses_stateless_http_and_json_response(self):
        with patch.object(server.mcp, "http_app", return_value="fake-app") as mock_http_app:
            result = server._create_http_app()
        self.assertEqual(result, "fake-app")
        mock_http_app.assert_called_once()
        _, kwargs = mock_http_app.call_args
        self.assertEqual(kwargs.get("path"), "/mcp")
        self.assertTrue(kwargs.get("stateless_http"))
        self.assertTrue(kwargs.get("json_response"))
        middleware = kwargs.get("middleware") or []
        self.assertEqual(len(middleware), 1)
        self.assertIs(middleware[0].cls, server.FilterOAuthScopesMiddleware)

    def test_filter_oauth_scopes_middleware_authorize_token_and_register(self):
        async def _invoke(scope: dict, chunks: list[bytes]) -> tuple[dict, bytes]:
            captured: dict[str, object] = {}

            async def inner_app(s, r, _send):
                captured["scope"] = s
                body_parts: list[bytes] = []
                while True:
                    msg = await r()
                    if msg.get("type") != "http.request":
                        break
                    body_parts.append(msg.get("body", b""))
                    if not msg.get("more_body", False):
                        break
                captured["body"] = b"".join(body_parts)

            mw = server.FilterOAuthScopesMiddleware(inner_app)
            idx = 0

            async def receive():
                nonlocal idx
                if idx < len(chunks):
                    chunk = chunks[idx]
                    idx += 1
                    return {
                        "type": "http.request",
                        "body": chunk,
                        "more_body": idx < len(chunks),
                    }
                return {"type": "http.disconnect"}

            async def send(_msg):
                pass

            await mw(scope, receive, send)
            return captured["scope"], captured["body"]

        async def _run():
            # 1) /authorize query string strips Gemini internal scopes
            auth_scope = {
                "type": "http",
                "method": "GET",
                "path": "/authorize",
                "query_string": (
                    b"client_id=abc&scope=openid+ACCESS_VIEW_MANAGE_MCP_CONTENT+"
                    b"SHARE_THROUGH_MCP_CONVERSATION_INFO"
                ),
                "headers": [],
            }
            out_scope, _ = await _invoke(auth_scope, [b""])
            self.assertEqual(out_scope["query_string"], b"client_id=abc&scope=openid")

            # 2) /token form body strips internal scopes (multi-chunk) and updates content-length
            token_raw = (
                b"grant_type=refresh_token&refresh_token=r1&"
                b"scope=openid+ACCESS_VIEW_MANAGE_MCP_CONTENT+TRIGGER_TOOLS_AND_FUNCTION"
            )
            token_scope = {
                "type": "http",
                "method": "POST",
                "path": "/token",
                "query_string": b"",
                "headers": [(b"content-length", str(len(token_raw)).encode("ascii"))],
            }
            out_scope, out_body = await _invoke(token_scope, [token_raw[:25], token_raw[25:]])
            self.assertEqual(
                out_body,
                b"grant_type=refresh_token&refresh_token=r1&scope=openid",
            )
            cl_headers = [v for k, v in out_scope["headers"] if k.lower() == b"content-length"]
            self.assertEqual(cl_headers, [str(len(out_body)).encode("ascii")])

            # 3) /token without invalid scopes preserves raw body untouched
            clean_token_raw = b"grant_type=authorization_code&code=xyz&scope=openid"
            clean_token_scope = {
                "type": "http",
                "method": "POST",
                "path": "/token",
                "query_string": b"",
                "headers": [(b"content-length", str(len(clean_token_raw)).encode("ascii"))],
            }
            _, out_body = await _invoke(clean_token_scope, [clean_token_raw])
            self.assertEqual(out_body, clean_token_raw)

            # 4) /register JSON body strips internal scopes and updates content-length
            reg_payload = {
                "client_name": "Gemini",
                "scope": "openid ACCESS_VIEW_MANAGE_MCP_CONTENT SHARE_THROUGH_MCP_CONVERSATION_INFO",
            }
            reg_raw = json.dumps(reg_payload).encode("utf-8")
            reg_scope = {
                "type": "http",
                "method": "POST",
                "path": "/register",
                "query_string": b"",
                "headers": [(b"content-length", str(len(reg_raw)).encode("ascii"))],
            }
            out_scope, out_body = await _invoke(reg_scope, [reg_raw])
            parsed = json.loads(out_body.decode("utf-8"))
            self.assertEqual(parsed["scope"], "openid")
            cl_headers = [v for k, v in out_scope["headers"] if k.lower() == b"content-length"]
            self.assertEqual(cl_headers, [str(len(out_body)).encode("ascii")])

            # 5) /register with ONLY invalid scopes falls back to HEALTH_SCOPES
            reg_only_bad = json.dumps(
                {"client_name": "Gemini", "scope": "ACCESS_VIEW_MANAGE_MCP_CONTENT"}
            ).encode("utf-8")
            out_scope, out_body = await _invoke(
                {"type": "http", "method": "POST", "path": "/register", "headers": []},
                [reg_only_bad],
            )
            self.assertEqual(
                json.loads(out_body.decode("utf-8"))["scope"],
                " ".join(server.HEALTH_SCOPES),
            )

            # 6) /register without invalid scopes (or malformed JSON) preserves raw body untouched
            reg_clean = b'{"client_name": "Gemini",   "scope": "openid"}'
            _, out_body = await _invoke(
                {"type": "http", "method": "POST", "path": "/register", "headers": []},
                [reg_clean],
            )
            self.assertEqual(out_body, reg_clean)

            reg_bad_json = b"{not-json"
            _, out_body = await _invoke(
                {"type": "http", "method": "POST", "path": "/register", "headers": []},
                [reg_bad_json],
            )
            self.assertEqual(out_body, reg_bad_json)

        asyncio.run(_run())

    def test_log_meal_uses_sugar_nutrient_key_not_total_sugars(self):
        async def _run():
            captured = {}

            async def _fake_create(data_type: str, payload: dict):
                captured["data_type"] = data_type
                captured["payload"] = payload
                return {"name": "users/me/dataPoints/1", **payload}

            with patch.object(server, "_create_data_point", new=_fake_create):
                res = await server.log_meal(
                    food_name="Apple",
                    calories_kcal=95,
                    meal_type="SNACK",
                    protein_grams=0.5,
                    carbs_grams=25.0,
                    fat_grams=0.3,
                    fiber_grams=4.4,
                    sugar_grams=19.0,
                    eaten_at="2026-06-15T12:00:00Z",
                )

            self.assertEqual(res["status"], "logged")
            self.assertEqual(captured["data_type"], "nutrition-log")
            nutrients = captured["payload"]["nutritionLog"]["nutrients"]
            by_key = {n["nutrient"]: n["quantity"]["grams"] for n in nutrients}
            self.assertNotIn("TOTAL_SUGARS", by_key)
            self.assertEqual(by_key["SUGAR"], 19.0)
            self.assertEqual(by_key["PROTEIN"], 0.5)
            self.assertEqual(by_key["DIETARY_FIBER"], 4.4)

        asyncio.run(_run())

    def test_log_supplement_or_med_accepts_bare_hh_mm_and_iso8601(self):
        async def _run():
            added_docs: list[dict] = []

            class _AddCol:
                async def add(self, doc: dict):
                    added_docs.append(dict(doc))
                    ref = MagicMock()
                    ref.id = f"doc-{len(added_docs)}"
                    return (None, ref)

            fake_db = MagicMock()
            fake_db.collection = MagicMock(return_value=_AddCol())

            with (
                patch.object(server, "_get_verified_token", return_value="tok"),
                patch.object(server, "_get_firestore_client", return_value=fake_db),
            ):
                # 1) Bare HH:MM combines with today's date in USER_TZ
                res_hhmm = await server.log_supplement_or_med(
                    items=[{"name": "Creatine", "dose": 5, "unit": "g"}],
                    taken_at="09:48",
                )
                today_tz = datetime.now(server.USER_TZ).date()
                expected_utc = datetime(
                    today_tz.year, today_tz.month, today_tz.day, 9, 48, 0, tzinfo=server.USER_TZ
                ).astimezone(timezone.utc)
                self.assertEqual(res_hhmm["status"], "logged")
                self.assertEqual(res_hhmm["date"], today_tz.isoformat())
                self.assertEqual(
                    res_hhmm["entries"][0]["taken_at"],
                    expected_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                )

                # 2) Bare HH:MM:SS with explicit date (EDT = UTC-4 in America/Toronto)
                res_hhmmss = await server.log_supplement_or_med(
                    items=[{"name": "Vitamin D3", "dose": 2000, "unit": "IU"}],
                    date="2026-06-15",
                    taken_at="09:48:30",
                )
                self.assertEqual(res_hhmmss["date"], "2026-06-15")
                self.assertEqual(res_hhmmss["entries"][0]["taken_at"], "2026-06-15T13:48:30Z")

                # 3) Full ISO-8601 timestamps continue working identically
                res_iso = await server.log_supplement_or_med(
                    items=[{"name": "Magnesium", "dose": 400, "unit": "mg"}],
                    taken_at="2026-06-15T14:00:00Z",
                )
                self.assertEqual(res_iso["entries"][0]["taken_at"], "2026-06-15T14:00:00Z")

                # 4) Invalid string still raises ValueError
                with self.assertRaises(ValueError):
                    await server.log_supplement_or_med(
                        items=[{"name": "Zinc"}],
                        taken_at="not-a-time",
                    )

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
