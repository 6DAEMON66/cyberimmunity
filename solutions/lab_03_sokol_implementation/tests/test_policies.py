import unittest

from policies import ALLOWED_FLOWS, ENTITY_INTEGRITY, check_security_policy


class SecurityPolicyTests(unittest.TestCase):
    def test_architecture_has_twelve_entities(self):
        self.assertEqual(len(ENTITY_INTEGRITY), 12)

    def test_twelve_data_flows_and_health_decision_are_explicit(self):
        self.assertEqual(len(ALLOWED_FLOWS), 13)
        for sender, destination, operation in ALLOWED_FLOWS:
            with self.subTest(flow=(sender, destination, operation)):
                allowed, _ = check_security_policy(
                    sender, destination, operation
                )
                self.assertTrue(allowed)

    def test_every_entity_can_report_heartbeat(self):
        for sender in ENTITY_INTEGRITY:
            with self.subTest(sender=sender):
                allowed, _ = check_security_policy(
                    sender, "SelfDiagnostics", "heartbeat"
                )
                self.assertTrue(allowed)

    def test_direct_low_to_high_flows_are_denied(self):
        forbidden = (
            ("GNSS", "MotionControl", "nav_command"),
            ("Comm", "CSU", "verified_position"),
            ("DefectDetector", "EventLog", "append"),
        )
        for sender, destination, operation in forbidden:
            with self.subTest(flow=(sender, destination, operation)):
                allowed, _ = check_security_policy(
                    sender, destination, operation
                )
                self.assertFalse(allowed)

    def test_unlisted_flow_is_denied_even_between_trusted_entities(self):
        allowed, _ = check_security_policy(
            "PositionVerifier", "EventLog", "append"
        )
        self.assertFalse(allowed)

    def test_unknown_entity_is_denied(self):
        allowed, _ = check_security_policy(
            "Unknown", "CSU", "verified_position"
        )
        self.assertFalse(allowed)


if __name__ == "__main__":
    unittest.main()
