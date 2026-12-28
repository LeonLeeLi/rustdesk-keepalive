"""保活测试使用模拟网络、进程和日志。"""

from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import rustdesk_keepalive as keepalive


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.config = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(keepalive, "CONFIG", self.config))
        self.links = [{"ifname": "wlan0", "ifindex": 2, "flags": ["UP", "LOWER_UP"]}]
        self.ipv4_routes = [
            {"dst": "default", "dev": "wlan0", "gateway": "192.0.2.1", "expires": 120},
            {"dst": "192.0.2.0/24", "dev": "wlan0"},
        ]
        self.ipv4_rules = [{"priority": 32766, "table": "main"}]
        self.enterContext(patch.object(keepalive, "ip_records", side_effect=self.ip_records))

    def ip_records(self, *args):
        responses = {
            ("link", "show"): self.links,
            ("address", "show"): [],
            ("-4", "route", "show", "table", "all"): self.ipv4_routes,
            ("-6", "route", "show", "table", "all"): [],
            ("-4", "rule", "show"): self.ipv4_rules,
            ("-6", "rule", "show"): [],
        }
        return responses[args]

    def test_route_expiration_and_order_do_not_change_fingerprint(self):
        before = keepalive.network_fingerprint()
        self.ipv4_routes[0]["expires"] -= 10
        self.ipv4_routes.reverse()
        self.links[0]["flags"].reverse()

        self.assertEqual(keepalive.network_fingerprint(), before)

    def test_route_gateway_change_updates_fingerprint(self):
        before = keepalive.network_fingerprint()
        self.ipv4_routes[0]["gateway"] = "192.0.2.254"

        self.assertNotEqual(keepalive.network_fingerprint(), before)

    def test_tun_and_policy_routing_changes_update_fingerprint(self):
        before = keepalive.network_fingerprint()
        self.links.append({"ifname": "tun0", "ifindex": 3, "flags": ["UP"]})
        with_tun = keepalive.network_fingerprint()
        self.ipv4_rules.insert(0, {"priority": 100, "table": 100})

        self.assertNotEqual(with_tun, before)
        self.assertNotEqual(keepalive.network_fingerprint(), with_tun)

    def test_kde_proxy_changes_update_fingerprint(self):
        config_file = self.config / "kioslaverc"
        config_file.write_text("[Proxy Settings]\nProxyType=0\n", encoding="utf-8")
        before = keepalive.network_fingerprint()
        config_file.write_text(
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1:8080\n",
            encoding="utf-8",
        )

        self.assertNotEqual(keepalive.network_fingerprint(), before)

    def test_throne_tracks_only_selected_settings(self):
        database = self.config / "Throne/config/throne.db"
        database.parent.mkdir(parents=True)
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
            conn.executemany(
                "INSERT INTO settings VALUES (?, ?)",
                [("current_route_id", "1"), ("unrelated", "旧值")],
            )
        before = keepalive.network_fingerprint()

        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE settings SET value = '新值' WHERE key = 'unrelated'")
        self.assertEqual(keepalive.network_fingerprint(), before)

        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE settings SET value = '2' WHERE key = 'current_route_id'")
        self.assertNotEqual(keepalive.network_fingerprint(), before)


class RecoveryTests(unittest.TestCase):
    identity = [410, 800]

    def setUp(self):
        self.state = {}

    def sample(self, now, fingerprint="原网络", failed=False, identity=None):
        return keepalive.recovery_reason(
            self.state, identity or self.identity, fingerprint, failed, now
        )

    def test_initial_baseline_and_unchanged_network_do_not_request_recovery(self):
        self.assertIsNone(self.sample(100))
        self.assertIsNone(self.sample(110))
        self.assertEqual(self.state["fingerprint"], "原网络")

    def test_each_network_change_restarts_settle_window(self):
        self.sample(100)
        self.assertIsNone(self.sample(110, "第一次变化"))
        self.assertIsNone(self.sample(120, "第二次变化"))
        self.assertIsNone(self.sample(130, "第二次变化"))
        self.assertEqual(self.sample(135, "第二次变化"), "网络或代理配置已稳定")

    def test_sampling_gap_requires_new_settle_window(self):
        self.sample(100)
        self.sample(110, "新网络")
        self.assertIsNone(self.sample(160, "新网络"))
        self.assertIsNone(self.sample(170, "新网络"))
        self.assertEqual(self.sample(175, "新网络"), "网络或代理配置已稳定")

    def test_cooldown_defers_recovery_without_discarding_change(self):
        self.sample(100)
        self.state["last_attempt"] = 100
        for now in range(110, 190, 10):
            self.assertIsNone(self.sample(now, "新网络"))

        self.assertEqual(self.sample(190, "新网络"), "网络或代理配置已稳定")

    def test_continuous_registration_failures_request_recovery(self):
        self.sample(100)
        self.assertEqual(self.sample(110, failed=True), "检测到连续注册失败")
        self.assertIsNone(self.sample(120))

    def test_new_server_resets_pending_network_change(self):
        self.sample(100)
        self.sample(110, "新网络")

        self.assertIsNone(self.sample(130, "新网络", identity=[411, 900]))
        self.assertIsNone(self.state["changed_at"])


class SessionTests(unittest.TestCase):
    def test_only_target_established_connections_block_recovery(self):
        unrelated_socket = (
            'tcp ESTAB 0 0 192.0.2.1:48800 198.51.100.1:443 users:(("rustdesk",pid=4100,fd=8))\n'
        )
        registration_socket = (
            'udp UNCONN 0 0 0.0.0.0:39000 0.0.0.0:* users:(("rustdesk",pid=410,fd=9))\n'
        )
        established_socket = (
            'tcp ESTAB 0 0 192.0.2.1:48801 198.51.100.2:443 users:(("rustdesk",pid=410,fd=10))\n'
        )

        with (
            patch.object(keepalive, "ipc_pid", side_effect=FileNotFoundError),
            patch.object(keepalive, "command", return_value=unrelated_socket + registration_socket)
            as command,
        ):
            self.assertFalse(keepalive.session_busy(410))
            command.return_value += established_socket
            self.assertTrue(keepalive.session_busy(410))

    def test_stop_option_is_read_from_user_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / "rustdesk").mkdir()
            with patch.object(keepalive, "CONFIG", config):
                self.assertFalse(keepalive.manually_stopped())
                (config / "rustdesk/RustDesk2.toml").write_text(
                    '[options]\nstop-service = "Y"\n', encoding="utf-8"
                )
                self.assertTrue(keepalive.manually_stopped())


class TickTests(unittest.TestCase):
    def setUp(self):
        self.identity = [410, 800]
        self.state = {
            "identity": self.identity,
            "fingerprint": "新网络",
            "changed_at": 180,
            "sample_at": 190,
        }
        self.identity_probe = self.enterContext(
            patch.object(keepalive, "server_identity", return_value=self.identity)
        )
        self.stopped = self.enterContext(
            patch.object(keepalive, "manually_stopped", return_value=False)
        )
        self.network = self.enterContext(
            patch.object(keepalive, "network_fingerprint", return_value="新网络")
        )
        self.busy = self.enterContext(patch.object(keepalive, "session_busy", return_value=False))
        self.enterContext(patch.object(keepalive, "explicit_failures", return_value=False))
        self.enterContext(patch.object(keepalive.time, "clock_gettime", return_value=200))
        self.open_pidfd = self.enterContext(patch.object(keepalive.os, "pidfd_open", return_value=99))
        self.close_pidfd = self.enterContext(patch.object(keepalive.os, "close"))
        self.send = self.enterContext(patch.object(keepalive.signal, "pidfd_send_signal"))
        self.save = self.enterContext(patch.object(keepalive, "save_state"))
        self.enterContext(redirect_stdout(StringIO()))

    def test_active_session_defers_signal_until_it_ends(self):
        self.busy.return_value = True
        keepalive.tick(None, self.state, False)
        self.send.assert_not_called()
        self.assertEqual(self.state["changed_at"], 180)

        self.busy.return_value = False
        keepalive.tick(None, self.state, False)
        self.send.assert_called_once_with(99, keepalive.signal.SIGTERM)
        self.assertEqual(self.state["last_attempt"], 200)
        self.assertIsNone(self.state["changed_at"])
        self.assertEqual(self.close_pidfd.call_count, 2)

    def test_stopped_server_is_never_signalled(self):
        self.stopped.return_value = True
        keepalive.tick(None, self.state, False)

        self.network.assert_not_called()
        self.open_pidfd.assert_not_called()
        self.send.assert_not_called()
        self.assertIsNone(self.state["identity"])

    def test_checks_server_identity_again_before_signal(self):
        self.identity_probe.side_effect = (self.identity, [411, 900])
        keepalive.tick(None, self.state, False)

        self.send.assert_not_called()
        self.close_pidfd.assert_called_once_with(99)

    def test_diagnostic_neither_signals_nor_writes_state(self):
        keepalive.tick(None, self.state, True)

        self.open_pidfd.assert_not_called()
        self.send.assert_not_called()
        self.save.assert_not_called()


class FailureLogTests(unittest.TestCase):
    now = 1_700_000_100

    def setUp(self):
        data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(keepalive, "DATA", data))
        self.log_path = data / "logs/RustDesk/server/rustdesk_rCURRENT.log"
        self.log_path.parent.mkdir(parents=True)

    def line(self, seconds_ago, message, source="rendezvous_mediator"):
        stamp = datetime.fromtimestamp(self.now - seconds_ago, timezone.utc)
        return f"[{stamp.isoformat(sep=' ')}] WARN [src/{source}.rs:42] {message}\n"

    def test_three_recent_registration_failures_are_detected(self):
        lines = [
            self.line(30, "register_peer timed out"),
            self.line(20, "registration failed"),
            self.line(10, "register_pk timeout"),
        ]
        self.log_path.write_text("".join(lines), encoding="utf-8")

        self.assertTrue(keepalive.explicit_failures(self.now, self.now - 100))
        self.assertFalse(keepalive.explicit_failures(self.now, self.now - 25))
        self.assertFalse(keepalive.explicit_failures(self.now + 150, self.now - 100))

    def test_success_clears_failure_streak_and_other_errors_are_ignored(self):
        lines = [
            self.line(40, "register_peer timed out"),
            self.line(30, "registration failed"),
            self.line(20, "Latency of rendezvous.example: 15 ms"),
            self.line(10, "register_pk timeout"),
            self.line(9, "registration failed", source="http"),
            self.line(5, "HTTP heartbeat timeout"),
        ]
        self.log_path.write_text("".join(lines), encoding="utf-8")

        self.assertFalse(keepalive.explicit_failures(self.now, self.now - 100))

    def test_missing_log_is_not_a_failure(self):
        self.assertFalse(keepalive.explicit_failures(self.now, self.now - 100))


if __name__ == "__main__":
    unittest.main()
