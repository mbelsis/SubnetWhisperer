import importlib
import os
import sys
import unittest
from pathlib import Path


TEST_ENCRYPTION_KEY = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
ADMIN_PASSWORD = "admin-test-password"
VIEWER_PASSWORD = "viewer-test-password"


def load_app_with_temp_db():
    project_root = Path(__file__).resolve().parents[1]
    instance_dir = project_root / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    db_path = instance_dir / "test_suite.db"
    if db_path.exists():
        db_path.unlink()

    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["SESSION_SECRET"] = "test-session-secret"
    os.environ["ENCRYPTION_KEY"] = TEST_ENCRYPTION_KEY
    os.environ["START_SCHEDULER"] = "false"
    os.environ["LOG_TO_FILE"] = "false"
    os.environ["ADMIN_PASSWORD"] = "initial-admin-pass"

    modules_to_clear = [
        "app",
        "models",
        "forms",
        "ssh_utils",
        "subnet_utils",
        "encryption_utils",
        "scheduler",
        "audit",
        "retention",
        "migrations",
        "migrations.schema",
        "agent_actions",
        "agent_service",
        "agent_admin", "host_repository", "host_admin", "host_sync",
        "mcp_server",
    ]
    for module_name in modules_to_clear:
        sys.modules.pop(module_name, None)

    app_module = importlib.import_module("app")
    app_module.app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
    )

    return str(db_path), app_module


class AppRoutesTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_path, cls.app_module = load_app_with_temp_db()
        cls.app = cls.app_module.app
        cls.db = cls.app_module.db

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.drop_all()
            cls.db.engine.dispose()
        db_file = Path(cls.db_path)
        if db_file.exists():
            db_file.unlink()

    def setUp(self):
        self.client = self.app.test_client()
        self.app_module.login_throttle._failures.clear()
        os.environ.pop("ALLOWED_SCAN_NETWORKS", None)
        with self.app.app_context():
            self.db.session.query(self.app_module.AuditEvent).delete()
            self.db.session.query(self.app_module.ScanResult).delete()
            self.db.session.query(self.app_module.ScanSession).delete()
            self.db.session.query(self.app_module.CommandTemplate).delete()
            self.db.session.query(self.app_module.CredentialSet).delete()
            self.db.session.query(self.app_module.ScheduledScan).delete()
            self.db.session.query(self.app_module.User).delete()
            admin_user = self.app_module.User(username="admin", is_admin=True)
            admin_user.set_password(ADMIN_PASSWORD)
            viewer = self.app_module.User(username="viewer", is_admin=False)
            viewer.set_password(VIEWER_PASSWORD)
            self.db.session.add_all([admin_user, viewer])
            self.db.session.commit()

    def login(self, username="admin", password=ADMIN_PASSWORD):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    def test_login_page_loads(self):
        response = self.client.get("/login")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Login", response.data)

    def test_start_scan_requires_subnets(self):
        login_response = self.login()
        self.assertEqual(login_response.status_code, 302)

        response = self.client.post("/start_scan", json={})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "No data provided"})

    def test_start_scan_rejects_missing_manual_credentials(self):
        login_response = self.login()
        self.assertEqual(login_response.status_code, 302)

        response = self.client.post(
            "/start_scan",
            json={
                "subnets": "192.168.1.10",
                "auth_type": "password",
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "Username is required"})

    def test_scan_results_summary_returns_saved_results(self):
        login_response = self.login()
        self.assertEqual(login_response.status_code, 302)

        with self.app.app_context():
            session = self.app_module.ScanSession(
                username="tester",
                auth_type="password",
                total_ips=2,
                status="completed",
            )
            self.db.session.add(session)
            self.db.session.commit()

            self.db.session.add_all(
                [
                    self.app_module.ScanResult(
                        scan_session_id=session.id,
                        ip_address="192.168.1.10",
                        status_code="success",
                        ssh_status=True,
                        command_status=True,
                    ),
                    self.app_module.ScanResult(
                        scan_session_id=session.id,
                        ip_address="192.168.1.11",
                        status_code="failed",
                        ssh_status=False,
                        command_status=False,
                        error_message="Connection timed out",
                    ),
                ]
            )
            self.db.session.commit()
            session_id = session.id

        response = self.client.get(f"/scan_results/{session_id}")
        payload = response.get_json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["summary"]["total"], 2)
        self.assertEqual(payload["summary"]["success"], 1)
        self.assertEqual(payload["summary"]["failed"], 1)

    def test_create_schedule_page_loads_for_authenticated_user(self):
        login_response = self.login()
        self.assertEqual(login_response.status_code, 302)

        response = self.client.get("/schedules/create")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Schedule", response.data)

    def test_logout_requires_post(self):
        self.login()
        self.assertEqual(self.client.get("/logout").status_code, 405)
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 302)

    def test_open_redirect_is_blocked(self):
        response = self.client.post(
            "/login?next=/\\evil.com",
            data={"username": "admin", "password": ADMIN_PASSWORD},
        )
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("evil.com", response.headers["Location"])

    def test_non_admin_cannot_manage_credentials_or_schedules(self):
        self.login("viewer", VIEWER_PASSWORD)
        self.assertEqual(self.client.get("/credentials").status_code, 302)
        self.assertEqual(self.client.get("/schedules").status_code, 302)
        response = self.client.post(
            "/start_scan",
            json={"subnets": "192.168.1.10", "use_credential_sets": True, "multiple_credentials": True},
        )
        self.assertEqual(response.status_code, 403)

    def test_forced_password_change_redirects(self):
        with self.app.app_context():
            user = self.app_module.User.query.filter_by(username="viewer").one()
            user.must_change_password = True
            self.db.session.commit()
        self.login("viewer", VIEWER_PASSWORD)
        response = self.client.get("/results")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/change_password", response.headers["Location"])

    def test_change_password_enforces_minimum_length(self):
        self.login()
        response = self.client.post(
            "/change_password",
            data={"current_password": ADMIN_PASSWORD, "new_password": "short", "confirm_password": "short"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"at least 8 characters", response.data)

    def test_password_change_invalidates_other_sessions(self):
        other = self.app.test_client()
        other.post("/login", data={"username": "viewer", "password": VIEWER_PASSWORD})
        self.assertEqual(other.get("/results").status_code, 200)
        with self.app.app_context():
            user = self.app_module.User.query.filter_by(username="viewer").one()
            user.set_password("a-brand-new-password")
            self.db.session.commit()
        self.assertEqual(other.get("/results").status_code, 302)

    def test_start_scan_rejects_bad_concurrency(self):
        self.login()
        response = self.client.post(
            "/start_scan",
            json={"subnets": "192.168.1.10", "username": "u", "password": "p", "concurrency": "abc"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Concurrency", response.get_json()["error"])

    def test_start_scan_rejects_huge_subnet(self):
        self.login()
        response = self.client.post(
            "/start_scan",
            json={"subnets": "10.0.0.0/8", "username": "u", "password": "p"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Too many", response.get_json()["error"])

    def test_validate_subnets_reports_errors(self):
        self.login()
        response = self.client.post("/validate_subnets", json={"subnets": "10.0.0.1-3\n999.1.1.1"})
        payload = response.get_json()
        self.assertEqual(payload["count"], 3)
        self.assertFalse(payload["valid"])
        self.assertTrue(payload["errors"])

    def test_template_update_and_duplicate_name(self):
        self.login()
        with self.app.app_context():
            first = self.app_module.CommandTemplate(name="one", commands="uptime")
            second = self.app_module.CommandTemplate(name="two", commands="df -h")
            self.db.session.add_all([first, second])
            self.db.session.commit()
            first_id = first.id
        response = self.client.put(f"/template/{first_id}", json={"name": "two", "commands": "uptime"})
        self.assertEqual(response.status_code, 409)
        response = self.client.put(f"/template/{first_id}", json={"name": "renamed", "commands": "uptime"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["template"]["name"], "renamed")

    def test_csv_export_neutralizes_formulas(self):
        self.login()
        with self.app.app_context():
            session = self.app_module.ScanSession(username="t", auth_type="password", total_ips=1, status="completed")
            self.db.session.add(session)
            self.db.session.commit()
            self.db.session.add(self.app_module.ScanResult(
                scan_session_id=session.id, ip_address="10.0.0.1", status_code="failed",
                error_message='=HYPERLINK("http://x","y")'))
            self.db.session.commit()
            session_id = session.id
        response = self.client.get(f"/scan_results/{session_id}/export/csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"'=HYPERLINK", response.data)

    def test_delete_scan(self):
        self.login()
        with self.app.app_context():
            session = self.app_module.ScanSession(username="t", auth_type="password", total_ips=0, status="completed")
            self.db.session.add(session)
            self.db.session.commit()
            session_id = session.id
        self.assertEqual(self.client.delete(f"/api/delete_scan/{session_id}").get_json(), {"success": True})
        self.assertEqual(self.client.delete(f"/api/delete_scan/{session_id}").status_code, 404)

    def test_schedule_next_run_starts_at_start_date(self):
        from datetime import datetime, timedelta
        with self.app.app_context():
            start = datetime.utcnow() + timedelta(days=1)
            schedule = self.app_module.ScheduledScan(
                name="s", subnets="10.0.0.1", username="u", auth_type="password",
                schedule_frequency="daily", start_date=start, is_active=True)
            self.assertEqual(schedule.calculate_next_run(), start)

    def test_initial_admin_password_file_removed_after_change(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "initial_admin_password")
            with open(path, "w") as f:
                f.write("generated\n")
            original = self.app_module.INITIAL_ADMIN_PASSWORD_FILE
            self.app_module.INITIAL_ADMIN_PASSWORD_FILE = path
            try:
                self.login()
                self.client.post("/change_password", data={
                    "current_password": ADMIN_PASSWORD, "new_password": "another-admin-pw",
                    "confirm_password": "another-admin-pw"})
                self.assertFalse(os.path.exists(path))
            finally:
                self.app_module.INITIAL_ADMIN_PASSWORD_FILE = original

    def test_load_private_key_with_passphrase(self):
        import io
        import paramiko
        import ssh_utils
        key = paramiko.RSAKey.generate(2048)
        buf = io.StringIO()
        key.write_private_key(buf, password="s3cret-phrase")
        pem = buf.getvalue()
        loaded = ssh_utils.load_private_key(pem, "s3cret-phrase")
        self.assertEqual(loaded.get_base64(), key.get_base64())
        with self.assertRaisesRegex(paramiko.SSHException, "passphrase-protected"):
            ssh_utils.load_private_key(pem)
        with self.assertRaisesRegex(paramiko.SSHException, "wrong passphrase"):
            ssh_utils.load_private_key(pem, "wrong")


    # --- Fixes from the security review -------------------------------------

    def _make_session(self, created_by_id=None, status="completed", **kwargs):
        with self.app.app_context():
            session = self.app_module.ScanSession(
                username="t", auth_type="password", total_ips=1, status=status,
                created_by_id=created_by_id, **kwargs)
            self.db.session.add(session)
            self.db.session.commit()
            return session.id

    def _user_id(self, username):
        with self.app.app_context():
            return self.app_module.User.query.filter_by(username=username).one().id

    def test_non_admin_only_sees_own_scans(self):
        admin_scan = self._make_session(created_by_id=self._user_id("admin"))
        scheduled_scan = self._make_session(created_by_id=None)
        own_scan = self._make_session(created_by_id=self._user_id("viewer"))
        self.login("viewer", VIEWER_PASSWORD)
        for scan_id in (admin_scan, scheduled_scan):
            self.assertEqual(self.client.get(f"/scan_results/{scan_id}").status_code, 404)
            self.assertEqual(self.client.get(f"/scan_status/{scan_id}").status_code, 404)
            self.assertEqual(self.client.get(f"/scan_results/{scan_id}/export/json").status_code, 404)
        self.assertEqual(self.client.get(f"/scan_results/{own_scan}").status_code, 200)
        page = self.client.get("/results").data.decode()
        self.assertIn(f'data-scan-id="{own_scan}"', page)
        self.assertNotIn(f'data-scan-id="{admin_scan}"', page)

    def test_admin_sees_all_scans_with_counts(self):
        scan_id = self._make_session(created_by_id=self._user_id("viewer"))
        with self.app.app_context():
            self.db.session.add_all([
                self.app_module.ScanResult(scan_session_id=scan_id, ip_address="10.0.0.1", status_code="success"),
                self.app_module.ScanResult(scan_session_id=scan_id, ip_address="10.0.0.2", status_code="failed"),
                self.app_module.ScanResult(scan_session_id=scan_id, ip_address="10.0.0.3", status_code="pending"),
            ])
            self.db.session.commit()
        self.login()
        response = self.client.get("/results")
        self.assertEqual(response.status_code, 200)
        page = response.data.decode()
        self.assertIn(f'data-scan-id="{scan_id}"', page)
        self.assertIn('<td class="text-success">1</td>', page)
        self.assertIn('<td class="text-danger">1</td>', page)
        self.assertIn('<td>3</td>', page)

    def test_started_scan_records_owner(self):
        import ssh_utils
        original = ssh_utils.start_scan_session
        ssh_utils.start_scan_session = lambda **kwargs: None
        try:
            self.login("viewer", VIEWER_PASSWORD)
            response = self.client.post("/start_scan", json={
                "subnets": "192.168.1.10", "username": "u", "password": "p"})
        finally:
            ssh_utils.start_scan_session = original
        self.assertEqual(response.status_code, 200, response.get_json())
        with self.app.app_context():
            scan = self.db.session.get(self.app_module.ScanSession, response.get_json()["scan_id"])
            self.assertEqual(scan.created_by_id, self._user_id("viewer"))

    def test_login_is_throttled_after_repeated_failures(self):
        for _ in range(5):
            self.assertEqual(self.login("viewer", "wrong-password").status_code, 200)
        # Even the right password is refused while locked out
        self.assertEqual(self.login("viewer", VIEWER_PASSWORD).status_code, 429)
        # Other accounts are not affected by the per-user limit
        self.assertEqual(self.login().status_code, 302)

    def test_long_passwords_do_not_crash(self):
        long_password = "x" * 100
        with self.app.app_context():
            user = self.app_module.User.query.filter_by(username="viewer").one()
            self.assertFalse(user.check_password(long_password))
            with self.assertRaises(ValueError):
                user.set_password(long_password)
        self.assertEqual(self.login("viewer", long_password).status_code, 200)
        self.login()
        response = self.client.post("/change_password", data={
            "current_password": ADMIN_PASSWORD, "new_password": long_password,
            "confirm_password": long_password})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"at most 72 bytes", response.data)

    def test_non_admin_cannot_scan_loopback(self):
        self.login("viewer", VIEWER_PASSWORD)
        response = self.client.post("/start_scan", json={
            "subnets": "127.0.0.1", "username": "u", "password": "p"})
        self.assertEqual(response.status_code, 403)
        self.assertIn("not allowed", response.get_json()["error"])

    def test_allowed_scan_networks_applies_to_admins(self):
        os.environ["ALLOWED_SCAN_NETWORKS"] = "10.0.0.0/24"
        self.login()
        response = self.client.post("/start_scan", json={
            "subnets": "10.0.0.5, 10.0.1.5", "username": "u", "password": "p"})
        self.assertEqual(response.status_code, 403)
        self.assertIn("10.0.1.5", response.get_json()["error"])
        payload = self.client.post("/validate_subnets", json={"subnets": "10.0.1.5"}).get_json()
        self.assertFalse(payload["valid"])

    def test_credential_set_not_sent_outside_allowed_networks(self):
        import ssh_utils
        from subnet_utils import parse_network_list
        cred = {"id": 1, "username": "u", "auth_type": "password", "password": "secret",
                "allowed_networks": parse_network_list("10.0.0.0/24, 10.0.5.1-10.0.5.9")}
        calls = []
        original = ssh_utils._connect
        ssh_utils._connect = lambda *a, **k: calls.append(a) or object()
        try:
            errors = []
            client, used = ssh_utils._try_connect("192.168.1.1", 22, [cred], errors)
            self.assertIsNone(client)
            self.assertEqual(calls, [])
            self.assertIn("outside its allowed networks", errors[0])
            client, used = ssh_utils._try_connect("10.0.5.3", 22, [cred], [])
            self.assertIs(used, cred)
        finally:
            ssh_utils._connect = original

    def test_credential_set_allowed_networks_saved_and_validated(self):
        self.login()
        self.client.post("/add_credential", data={
            "username": "svc", "auth_type": "password", "password": "pw",
            "priority": 1, "allowed_networks": "not-a-network"})
        with self.app.app_context():
            self.assertEqual(self.app_module.CredentialSet.query.count(), 0)
        self.client.post("/add_credential", data={
            "username": "svc", "auth_type": "password", "password": "pw",
            "priority": 1, "allowed_networks": "10.0.0.0/24"})
        with self.app.app_context():
            cred = self.app_module.CredentialSet.query.one()
            self.assertEqual(cred.allowed_networks, "10.0.0.0/24")

    def test_sudo_password_is_always_consumed_by_sudo(self):
        import ssh_utils
        self.assertEqual(ssh_utils._sudo_wrap("sudo ls /root"), "sudo -k -S -p '' ls /root")

    def test_interrupted_scans_are_failed_and_deletable(self):
        from datetime import datetime, timedelta
        import ssh_utils
        old = datetime.utcnow() - timedelta(hours=1)
        stale = self._make_session(status="running", started_at=old, heartbeat_at=old)
        live = self._make_session(status="running", heartbeat_at=datetime.utcnow())
        self.login()
        self.assertEqual(self.client.delete(f"/api/delete_scan/{live}").status_code, 409)
        with self.app.app_context():
            self.assertEqual(ssh_utils.fail_stale_scan_sessions(), 1)
            self.assertEqual(self.db.session.get(self.app_module.ScanSession, stale).status, "failed")
            self.assertEqual(self.db.session.get(self.app_module.ScanSession, live).status, "running")
        self.assertEqual(self.client.delete(f"/api/delete_scan/{stale}").status_code, 200)

    def test_sqlite_uses_wal_and_busy_timeout(self):
        from sqlalchemy import text
        with self.app.app_context():
            with self.db.engine.connect() as conn:
                self.assertEqual(conn.execute(text("PRAGMA journal_mode")).scalar().lower(), "wal")
                self.assertEqual(conn.execute(text("PRAGMA busy_timeout")).scalar(), 30000)

    def test_delete_user_keeps_their_scans(self):
        scan_id = self._make_session(created_by_id=self._user_id("viewer"))
        self.login()
        self.client.post(f"/users/{self._user_id('viewer')}/delete")
        with self.app.app_context():
            scan = self.db.session.get(self.app_module.ScanSession, scan_id)
            self.assertIsNotNone(scan)
            self.assertIsNone(scan.created_by_id)

    # --- Logging, audit trail and retention ---------------------------------

    def _events(self, action=None):
        with self.app.app_context():
            q = self.app_module.AuditEvent.query
            if action:
                q = q.filter_by(action=action)
            return [e.to_dict() for e in q.order_by(self.app_module.AuditEvent.id).all()]

    def test_audit_records_logins(self):
        self.login("viewer", "wrong-password")
        self.login("nobody", "whatever")
        self.login()
        failed = self._events("auth.login_failed")
        self.assertEqual([(e["actor"], e["details"]["reason"]) for e in failed],
                         [("viewer", "wrong password"), ("nobody", "unknown user")])
        ok = self._events("auth.login")
        self.assertEqual(ok[0]["actor"], "admin")
        self.assertEqual(ok[0]["source_ip"], "127.0.0.1")
        self.client.post("/logout")
        self.assertEqual(len(self._events("auth.logout")), 1)

    def test_throttled_logins_are_not_stored(self):
        for _ in range(8):
            self.login("viewer", "wrong-password")
        self.assertEqual(len(self._events("auth.login_failed")), 5)
        self.assertEqual(self._events("auth.login_throttled"), [])

    def test_audit_credential_changes_without_secrets(self):
        self.login()
        self.client.post("/add_credential", data={
            "username": "svc", "auth_type": "password", "password": "Sup3r-Secret-PW",
            "sudo_password": "Sudo-Secret-PW", "priority": 3})
        events = self._events("credential.create")
        self.assertEqual(len(events), 1)
        details = events[0]["details"]
        self.assertEqual(details["ssh_username"], "svc")
        self.assertTrue(details["password_changed"])
        self.assertTrue(details["sudo_password_changed"])
        with self.app.app_context():
            raw = " ".join(e.details or "" for e in self.app_module.AuditEvent.query.all())
        self.assertNotIn("Sup3r-Secret-PW", raw)
        self.assertNotIn("Sudo-Secret-PW", raw)

    def test_audit_scan_start_export_delete_and_user_admin(self):
        import ssh_utils
        original = ssh_utils.start_scan_session
        captured = {}
        ssh_utils.start_scan_session = lambda **kwargs: captured.update(kwargs)
        try:
            self.login()
            response = self.client.post("/start_scan", json={
                "subnets": "192.168.1.10", "username": "u", "password": "Scan-Secret-PW",
                "custom_commands": "uptime\necho password=hunter2"})
        finally:
            ssh_utils.start_scan_session = original
        scan_id = response.get_json()["scan_id"]
        self.assertEqual(captured["initiated_by"], "admin")
        start = self._events("scan.start")[0]
        self.assertEqual(start["target_id"], str(scan_id))
        self.assertEqual(start["details"]["ip_count"], 1)
        self.assertIn("uptime", start["details"]["commands"])
        self.assertIn("echo password=***REDACTED***", start["details"]["commands"])
        with self.app.app_context():
            raw = " ".join(e.details or "" for e in self.app_module.AuditEvent.query.all())
        self.assertNotIn("Scan-Secret-PW", raw)
        self.assertNotIn("hunter2", raw)
        with self.app.app_context():
            scan = self.db.session.get(self.app_module.ScanSession, scan_id)
            scan.status = "completed"
            self.db.session.commit()
        self.client.get(f"/scan_results/{scan_id}/export/csv")
        self.assertEqual(self._events("scan.export")[0]["details"], {"format": "csv"})
        self.client.delete(f"/api/delete_scan/{scan_id}")
        self.assertEqual(len(self._events("scan.delete")), 1)
        self.client.post("/users/create", data={"username": "newbie", "password": "Newbie-Passw0rd"})
        self.assertEqual(self._events("user.create")[0]["details"], {"is_admin": False, "username": "newbie"})

    def test_audit_page_is_admin_only_and_filters(self):
        self.login("viewer", "wrong-password")
        self.login()
        page = self.client.get("/audit")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"auth.login_failed", page.data)
        filtered = self.client.get("/audit?action=auth.login").data
        self.assertNotIn(b"auth.login_failed", filtered)
        self.assertIn(b"auth.login", filtered)
        self.assertIn(b"auth.login_failed", self.client.get("/audit?actor=viewer").data)
        viewer = self.app.test_client()
        viewer.post("/login", data={"username": "viewer", "password": VIEWER_PASSWORD})
        self.assertEqual(viewer.get("/audit").status_code, 302)

    def test_retention_purges_old_scans_and_audit_events(self):
        from datetime import datetime, timedelta
        import retention
        old = datetime.utcnow() - timedelta(days=40)
        old_done = self._make_session(created_at=old)
        old_running = self._make_session(status="running", created_at=old, heartbeat_at=datetime.utcnow())
        recent = self._make_session()
        with self.app.app_context():
            self.db.session.add(self.app_module.ScanResult(
                scan_session_id=old_done, ip_address="10.0.0.1", status_code="success"))
            self.db.session.add(self.app_module.AuditEvent(action="auth.login", actor="x", created_at=old))
            self.db.session.commit()
        os.environ.update(SCAN_RETENTION_DAYS="30", AUDIT_RETENTION_DAYS="30")
        try:
            with self.app.app_context():
                self.assertEqual(retention.run_retention(), (1, 1))
                remaining = {s.id for s in self.app_module.ScanSession.query.all()}
                self.assertEqual(remaining, {old_running, recent})
                self.assertEqual(self.app_module.ScanResult.query.count(), 0)
        finally:
            os.environ.pop("SCAN_RETENTION_DAYS")
            os.environ.pop("AUDIT_RETENTION_DAYS")
        purge = self._events("retention.purge")[0]
        self.assertEqual(purge["actor"], "system")
        self.assertEqual(purge["details"]["scans_deleted"], 1)
        with self.app.app_context():
            self.assertEqual(retention.run_retention(), (0, 0))  # disabled by default

    def test_scan_log_lines_are_single_line_and_quoted(self):
        import json
        import ssh_utils
        scan_id = self._make_session(status="running")
        fields = {"status_code": "failed", "ssh_status": True, "sudo_status": False,
                  "command_status": False, "server_info": None,
                  "error_message": "boom\nscan=999 host=evil status=success",
                  "command_output": json.dumps([
                      {"command": "whoami", "exit_status": 0, "stdout": "u", "stderr": "", "success": True,
                       "security_blocked": False},
                      {"command": "false", "exit_status": 1, "stdout": "", "stderr": "bad\nthing",
                       "success": False, "security_blocked": False},
                      {"command": "rm -rf /", "exit_status": -2, "stdout": "", "stderr": "blocked",
                       "success": False, "security_blocked": True}])}
        original = ssh_utils._scan_host
        ssh_utils._scan_host = lambda *a, **k: dict(fields)
        try:
            with self.assertLogs("scan", level="INFO") as logs:
                ssh_utils.execute_ssh_commands("10.0.0.7", "u", password="p", scan_session_id=scan_id,
                                               port=2222, initiated_by="viewer")
        finally:
            ssh_utils._scan_host = original
        self.assertEqual(len(logs.records), 3)
        host_line = logs.records[0].getMessage()
        self.assertIn("scan=%d host=10.0.0.7:2222 by=\"viewer\" status=failed" % scan_id, host_line)
        self.assertIn("commands_ok=1 commands_failed=1 commands_blocked=1", host_line)
        for record in logs.records:
            self.assertNotIn("\n", record.getMessage())
        self.assertIn('error="boom\\nscan=999', host_line)
        self.assertIn('command="rm -rf /" exit=-2 blocked=yes', logs.records[2].getMessage())

    def test_log_file_is_written_and_rotated(self):
        import logging
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "app.log")
            os.environ.update(LOG_TO_FILE="true", LOG_FILE=path, LOG_MAX_BYTES="2000", LOG_BACKUP_COUNT="2")
            root = logging.getLogger()
            before = list(root.handlers)
            try:
                self.app_module._configure_logging()
                self.assertEqual(self.app_module.LOG_FILE, path)
                for i in range(100):
                    logging.getLogger("scan").warning("line %d %s", i, "x" * 50)
            finally:
                for handler in root.handlers[:]:
                    if handler not in before:
                        handler.close()
                        root.removeHandler(handler)
                for key in ("LOG_FILE", "LOG_MAX_BYTES", "LOG_BACKUP_COUNT"):
                    os.environ.pop(key)
                os.environ["LOG_TO_FILE"] = "false"
                self.app_module.LOG_FILE = None
            files = sorted(os.listdir(os.path.dirname(path)))
            self.assertEqual(files, ["app.log", "app.log.1", "app.log.2"])
            with open(path) as f:
                self.assertIn("WARNING scan: line 99", f.read())

if __name__ == "__main__":
    unittest.main()
