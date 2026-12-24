"""Автоматические проверки ключевых требований лабораторной."""
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from . import csu, integrity, journal
from .models import Order


class LabSecurityTests(TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        base = Path(self.temp_dir.name)
        self.old_state_dir = integrity.STATE_DIR
        self.old_state_file = integrity.STATE_FILE
        self.old_log_dir = journal.LOG_DIR
        self.old_log_file = journal.LOG_FILE
        integrity.STATE_DIR = base / "secure_state"
        integrity.STATE_FILE = integrity.STATE_DIR / "orders_integrity.json"
        journal.LOG_DIR = base / "logs"
        journal.LOG_FILE = journal.LOG_DIR / "events.log"

        self.env_patch = patch.dict(os.environ, {
            "CI_DATA_KEY": Fernet.generate_key().decode("ascii"),
            "CI_LOG_KEY": Fernet.generate_key().decode("ascii"),
            "CI_INTEGRITY_KEY": "test-integrity-key-not-for-production-123456",
        })
        self.env_patch.start()
        csu.initialize_integrity(force=True)

    def tearDown(self):
        self.env_patch.stop()
        integrity.STATE_DIR = self.old_state_dir
        integrity.STATE_FILE = self.old_state_file
        journal.LOG_DIR = self.old_log_dir
        journal.LOG_FILE = self.old_log_file
        self.temp_dir.cleanup()

    def _create_sample_order(self):
        return csu.create_order({
            "name": "Иван",
            "phone": "+79991234567",
            "address": "Москва",
            "items": [1, 2],
        })

    def test_order_fields_are_encrypted_in_database(self):
        self._create_sample_order()
        obj = Order.objects.get()
        self.assertNotIn("Иван".encode("utf-8"), bytes(obj.name_enc))
        self.assertNotIn("+79991234567".encode("ascii"), bytes(obj.phone_enc))

    def test_two_stage_checksum(self):
        self._create_sample_order()
        digest = csu.get_orders_checksum()
        rows, returned_digest = csu.get_orders_for_checksum(digest)
        self.assertEqual(digest, returned_digest)
        self.assertEqual(len(rows), 1)

    def test_database_tampering_is_detected(self):
        self._create_sample_order()
        obj = Order.objects.get()
        obj.name_enc = b"tampered-data"
        obj.save(update_fields=["name_enc"])
        with self.assertRaises(integrity.IntegrityViolation):
            csu.get_orders_checksum()

    def test_journal_is_encrypted(self):
        csu.write_event("LAB_TEST_EVENT", {"order_id": 7})
        encrypted_bytes = journal.LOG_FILE.read_bytes()
        self.assertNotIn(b"LAB_TEST_EVENT", encrypted_bytes)
        self.assertEqual(journal.read_events()[0]["event"], "LAB_TEST_EVENT")

    def test_invalid_order_is_rejected(self):
        client = APIClient()
        response = client.post("/api/order", {
            "name": "Иван", "phone": "wrong", "address": "Москва", "items": [1]
        }, format="json")
        self.assertEqual(response.status_code, 400)

    def test_admin_api_requires_token_and_returns_two_stages(self):
        self._create_sample_order()
        client = APIClient()
        self.assertEqual(client.get("/api/admin/orders").status_code, 401)

        user = get_user_model().objects.create_user(
            username="labadmin", password="Test-password-123!", is_staff=True
        )
        token, _ = Token.objects.get_or_create(user=user)
        client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        first = client.get("/api/admin/orders")
        self.assertEqual(first.status_code, 200)
        checksum_value = first.data["checksum"]
        second = client.get("/api/admin/orders", {"checksum": checksum_value})
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.data["orders"][0]["name"], "Иван")
