"""Contract tests for shared listener selection and the policy projection."""

import unittest
from unittest.mock import patch

from companion import RoutingError, explicit_listener, loopback, project


def policy(*rules, **options):
    return {
        "schema_version": 1,
        "mitm": {"tls_decryption": {"rules": rules, **options}},
    }


class RoutingTests(unittest.TestCase):
    def test_candidates(self):
        actual = project(
            policy(
                {"destination_hosts": ["Example.Test.:443", "*.example.test"]},
                {
                    "action": "block",
                    "destination_hosts": ["blocked.test", "example.test"],
                },
                {"process_names": ["codex"], "destination_hosts": ["private.test"]},
                {"enabled": False, "destination_hosts": ["disabled.test"]},
            )
        )
        self.assertEqual(
            actual,
            {
                "domains": ["*.example.test", "blocked.test", "example.test"],
                "skipped": 1,
            },
        )

    def test_omitted_mitm_tables_use_broker_defaults(self):
        for item in ({"schema_version": 1}, {"schema_version": 1, "mitm": {}}):
            with self.subTest(item=item):
                self.assertEqual(project(item), {"domains": [], "skipped": 0})

    def test_empty_policy_releases_all_previous_candidates(self):
        self.assertEqual(project(policy()), {"domains": [], "skipped": 0})

    def test_unsupported_policy(self):
        for item in (
            policy(default_action="intercept"),
            policy(missing_sni_action="block"),
            policy({"new_selector": ["x"], "destination_hosts": ["test"]}),
            policy({}),
        ):
            with self.subTest(item=item), self.assertRaises(RoutingError):
                project(item)

    def test_loopback(self):
        self.assertEqual(loopback("[::1]:1080"), ("::1", 1080))
        for item in (
            "0.0.0.0:8000",
            "127.0.0.1:0",
            "example.com:80",
            "127.0.0.1:65536",
        ):
            with self.subTest(item=item), self.assertRaises(ValueError):
                loopback(item)

    @patch("companion.http.client.HTTPConnection")
    def test_stale_handoff(self, connect):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"process_id":22,"lifecycle":"running"}'
        with self.assertRaisesRegex(RoutingError, "startup file"):
            explicit_listener({"pid": 21, "api_addr": "127.0.0.1:8888"})
        connect.return_value.close.assert_called_once()
