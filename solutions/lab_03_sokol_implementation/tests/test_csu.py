import unittest
from unittest.mock import Mock

from sokol_entities import CSU


class CSULandingTests(unittest.TestCase):
    def make_csu(self, landed=False):
        # Не запускаем MQTT-клиент: проверяем только логику принятия решения.
        csu = object.__new__(CSU)
        csu.landed = landed
        csu.send = Mock(return_value=True)
        csu._append_event = Mock()
        return csu

    def test_first_landing_sends_one_command_and_logs_error(self):
        csu = self.make_csu()

        csu._start_landing("Потеря GNSS", 47.39, 8.54)

        self.assertTrue(csu.landed)
        csu.send.assert_called_once_with(
            "MotionControl",
            "nav_command",
            {"command": "land", "lat": 47.39, "lon": 8.54},
        )
        csu._append_event.assert_called_once()
        self.assertEqual(csu._append_event.call_args.args[0], "ERROR")

    def test_additional_anomaly_after_landing_is_logged_without_second_command(self):
        csu = self.make_csu(landed=True)

        csu._start_landing("Подмена GNSS", 47.40, 8.55)

        self.assertTrue(csu.landed)
        csu.send.assert_not_called()
        csu._append_event.assert_called_once()
        self.assertEqual(csu._append_event.call_args.args[0], "WARNING")
        self.assertIn("Подмена GNSS", csu._append_event.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
