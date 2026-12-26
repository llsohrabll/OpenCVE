"""Run via python - in the scheduler. No messages, real credentials or writes."""
import asyncio
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, "/opt/airflow/dags")

from includes.tasks.automations import build_notifications_cache, skip_too_deep_automations
from includes.tasks.automations.actions import SendNotificationAction
from includes.tasks.automations.conditions import evaluate_condition_tree


class SchedulerChecks(unittest.TestCase):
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
