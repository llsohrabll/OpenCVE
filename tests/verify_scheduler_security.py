"""Run via python - in the scheduler. Simulated providers and optional read-only SQL."""
import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import httpx
import openai
import pendulum
from airflow.sdk.exceptions import AirflowException, AirflowSkipException
from airflow.providers.postgres.hooks.postgres import PostgresHook
from psycopg.types.json import Jsonb

sys.path.insert(0, "/opt/airflow/dags")

from includes import constants, utils
from includes.tasks import smtp

from includes.tasks.automations import build_notifications_cache, skip_too_deep_automations
from includes.tasks.automations.actions import SendNotificationAction
from includes.tasks.automations.conditions import evaluate_condition_tree


class SchedulerChecks(unittest.TestCase):
    def test_interval_boundaries(self):
        end = pendulum.datetime(2026, 12, 1, 0, tz="UTC")
        start = end.subtract(hours=1)
        ctx = {"data_interval_start": start, "data_interval_end": end}
        self.assertEqual(utils.data_interval(ctx), (start, end))
        self.assertEqual(utils.get_dates_from_context(ctx), (start, end.subtract(seconds=1)))
        with self.assertRaises(AirflowSkipException):
            utils.data_interval({"dag_run": Mock(run_type="manual")})
        with self.assertRaises(AirflowException):
            utils.data_interval(dict(ctx, data_interval_start=end))

    def test_legacy_smtp_without_credentials(self):
        settings = {"HOST": "relay.example.invalid", "PORT": "25", "USER": "", "PASSWORD": "",
                    "USE_TLS": "False", "START_TLS": "True", "MAIL_FROM": "alerts@example.invalid"}
        with patch.dict(os.environ, {"AIRFLOW__OPENCVE__NOTIFICATION_SMTP_" + k: v
                                     for k, v in settings.items()}), patch.object(
            smtp.aiosmtplib, "send", new_callable=AsyncMock
        ) as send:
            config = utils.get_smtp_conf()
            asyncio.run(smtp.send_email(config, "recipient@example.invalid"))
        send.assert_awaited_once()
        self.assertTrue(send.await_args.kwargs["start_tls"])
        self.assertNotIn("username", send.await_args.kwargs)
        self.assertNotIn("password", send.await_args.kwargs)
        self.assertEqual(send.await_args.args[0]["To"], "recipient@example.invalid")

    def test_legacy_openai_adapter(self):
        def answer(request):
            self.assertEqual(request.url.path, "/v1/chat/completions")
            return httpx.Response(200, json={
                "id": "test", "object": "chat.completion", "created": 1, "model": "fixture",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": "test summary"}}],
            })
        url = "https://example.invalid/v1"
        with httpx.Client(transport=httpx.MockTransport(answer)) as transport:
            client = openai.OpenAI(api_key="fixture", base_url=url, http_client=transport)
            with patch.object(utils.openai, "OpenAI", return_value=client), patch.object(utils.time, "sleep"):
                text = utils.call_llm("fixture", url, "fixture", [{"role": "user", "content": "sample"}], Mock())
        self.assertEqual(text, "test summary")

    @unittest.skipUnless(os.getenv("NIGHTWATCH_TEST_SCHEDULER_DB") == "1", "requires test schema")
    def test_postgres_provider_parameter_binding(self):
        hook = PostgresHook(postgres_conn_id="opencve_postgres")
        key = str(uuid4())
        with hook.get_conn() as db, db.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SELECT %(data)s, %(key)s::uuid = ANY(%(keys)s::uuid[])",
                        {"data": Jsonb({"sample": 1}), "key": key, "keys": [key]})
            self.assertEqual(cur.fetchone(), ({"sample": 1}, True))
            for sql, params in [
                (constants.SQL_PROJECT_WITH_AUTOMATIONS, {"projects": [key]}),
                (constants.SQL_CVE_TRACKER_STATUS_BATCH, {"project_ids": [key], "cve_ids": []}),
                (constants.SQL_NOTIFICATION_BY_IDS, {"notification_ids": [key]}),
                (constants.SQL_CVE_ID_BY_CVE_ID, {"cve_ids": []}),
                (constants.SQL_PROJECT_WITH_SUBSCRIPTIONS, {"vendors": [], "products": []}),
            ]:
                cur.execute(sql, params)
                self.assertIsNone(cur.fetchone())

    def test_cvss(self):
        for value in (None, True, 6):
            with self.subTest(value=value):
                rule = {"type": "cvss_gte", "value": value}
                self.assertFalse(evaluate_condition_tree(rule, {}, {}))
                data = {"cve_metrics": {"cvssV3_1": {"data": {"score": 7.5}}}}
                self.assertEqual(evaluate_condition_tree(rule, data, {}), value == 6)

    def test_skip_invalid_shape(self):
        nested = {}
        for _ in range(66):
            nested = [nested]
        valid = [None] * 10 + [{"conditions": {}}]
        invalid = [None] * 10 + [nested]
        self.assertEqual(skip_too_deep_automations([valid, invalid], 10), [valid])

    def test_delivery_is_project_bound(self):
        hook = Mock()
        source, other, dest = (str(uuid4()) for _ in range(3))
        hook.get_records.return_value = [(dest, source, "notice", "email", {})]
        hook.get_first.return_value = None
        action = {"type": "send_notification", "value": dest}
        cache = build_notifications_cache(hook, [{"actions": [action]}])
        self.assertIn((source, dest), cache)
        context = {"postgres_hook": hook, "automation": {"project_id": other},
                   "notifications_cache": cache}
        result = asyncio.run(SendNotificationAction().execute(action, context))
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(hook.get_first.call_args.kwargs["parameters"]["project_id"], other)


if __name__ == "__main__":
    unittest.main()
