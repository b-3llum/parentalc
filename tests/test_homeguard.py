"""Run with: python3 -m unittest discover tests"""
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import homeguard as hg

DAY = {"start": "09:00", "end": "21:00", "cap": 0}
MONDAY, SATURDAY = dt.date(2026, 1, 5), dt.date(2026, 1, 10)


def at(hour, minute=0, day=MONDAY):
    return dt.datetime.combine(day, dt.time(hour, minute))


class TimeLeft(unittest.TestCase):
    def left(self, now, st=None, week=None, weekend=None):
        return hg.time_left({"week": week or DAY, "weekend": weekend or DAY}, st or {}, now)

    def test_opening_and_closing(self):
        self.assertEqual(self.left(at(9)), (720, None))
        self.assertEqual(self.left(at(20, 59)), (1, None))
        for now in (at(8, 59), at(21)):
            left, why = self.left(now)
            self.assertEqual(left, 0)
            self.assertIn("Outside hours", why)

    def test_weekend_has_its_own_hours(self):
        late = {"start": "09:00", "end": "23:00", "cap": 0}
        self.assertEqual(self.left(at(22, day=SATURDAY), weekend=late), (60, None))
        self.assertEqual(self.left(at(22), weekend=late)[0], 0)

    def test_daily_limit(self):
        capped = DAY | {"cap": 60}
        self.assertEqual(self.left(at(12), {"used": 1800}, capped), (30, None))
        self.assertEqual(self.left(at(12), {"used": 3600}, capped), (0, "Daily limit reached"))
        self.assertEqual(self.left(at(20, 50), {"used": 0}, capped), (10, None))

    def test_extra_time(self):
        now = at(21, 30)
        self.assertEqual(self.left(now, {"until": now.timestamp() + 1800}), (30, None))
        self.assertEqual(self.left(now, {"until": now.timestamp() - 1})[0], 0)

    def test_manual_lock_beats_extra_time(self):
        now = at(12)
        self.assertEqual(self.left(now, {"locked": True, "until": now.timestamp() + 1800}), (0, "Locked by you"))

    def test_bad_times_are_refused(self):
        for bad in ("9:00", "24:00", "12:60", "", None):
            with self.assertRaises(ValueError):
                hg.minutes(bad)


class Sessions(unittest.TestCase):
    def test_locked_hint_is_not_trusted(self):
        def run(*cmd, **kw):
            out = "3 1001 kid seat0\n" if cmd[1] == "list-sessions" else \
                "Name=kid\nClass=user\nActive=yes\nLockedHint=yes\n"
            return CompletedProcess(cmd, 0, out, "")
        with mock.patch.object(hg, "run", run):
            self.assertEqual(hg.sessions("kid"), [("3", True)])


class WithFiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        self.expired, self.ran, self.clock = [], [], 1_000_000.0
        for name, value in {
            "ETC": d, "VAR": d, "PVAR": d, "CONFIG": d / "config.json", "ALLOW": d / "allow.json", "STATE": d / "state.json",
            "set_expired": lambda user, on: self.expired.append((user, on)) or True,
            "run": lambda *cmd, **kw: self.ran.append(cmd) or CompletedProcess(cmd, 0, "", ""),
            "sessions": lambda user: [("3", True), ("4", False)],
            "time_left": lambda cfg, st: self.left,
            "notify": lambda cfg, text: None,
            "kid": lambda cfg: None,
        }.items():
            p = mock.patch.object(hg, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(hg.time, "time", lambda: self.clock)
        p.start()
        self.addCleanup(p.stop)
        self.left = (60, None)
        hg.write_json(hg.CONFIG, {"user": "kid", "password": "x", "week": DAY, "weekend": DAY,
                                  "sites": ["example.com"], "bundles": [], "paused": False})

    def tick(self):
        self.ran.clear()
        hg.tick(hg.time.monotonic())
        return [c[1:] for c in self.ran if c[0] == "loginctl"]

    def test_locks_then_ends_the_session(self):
        self.assertEqual(self.tick(), [])
        self.left = (0, "Outside hours")
        locks = [("lock-session", "3"), ("lock-session", "4")]
        self.assertEqual(self.tick(), locks)
        self.assertEqual(self.expired[-1], ("kid", True))
        self.clock += hg.GRACE - 1
        self.assertEqual(self.tick(), locks)
        self.clock += 1
        self.assertEqual(self.tick(), [("terminate-user", "kid")])

    def test_log_round_trip_and_retention(self):
        for n in (0, 19, 20, 400):
            hg.log_file(dt.date.today() - dt.timedelta(days=n)).write_text("")
        p = hg.Proxy()
        p.save_log([(1_000_000, True, "example.com"), (1_000_000, False, "blocked.net")])
        self.assertEqual(len(hg.log_days()), 2)
        today = hg.log_days()[0]
        self.assertEqual({(r["host"], r["ok"]) for r in hg.log_read(today)}, {("example.com", True), ("blocked.net", False)})
        self.assertEqual(hg.log_read("../config"), [])

    def test_lock_is_applied_at_once(self):
        import threading
        import time
        ticks = []
        stop = threading.Event()

        def tick(last):
            if stop.is_set():
                raise SystemExit
            ticks.append(time.monotonic())
            return last, 60
        with mock.patch.object(hg, "tick", tick):
            thread = threading.Thread(target=hg.loop, daemon=True)
            thread.start()
            time.sleep(0.4)
            self.assertEqual(len(ticks), 1)
            start = time.monotonic()
            hg.act({"op": "lock", "on": True})
            while len(ticks) < 2 and time.monotonic() - start < 3:
                time.sleep(0.01)
            self.assertEqual(len(ticks), 2)
            self.assertLess(ticks[1] - start, 0.6)
            stop.set()
            hg.act({"op": "lock", "on": False})
            thread.join(3)
            self.assertFalse(thread.is_alive())

    def test_notifications(self):
        cfg = hg.read_json(hg.CONFIG, {}) | {"notify": "names"}
        seen = {"blocked.net": {"n": 1, "t": 110, "asked": 0}, "example.com": {"n": 1, "t": 110, "asked": 0}}
        told = {}
        self.assertEqual(hg.notice(cfg, {}, seen, told, 100, 115), "Tried to open: blocked.net")
        self.assertIsNone(hg.notice(cfg, {}, seen, told, 100, 120))
        seen["blocked.net"].update(t=125, asked=125)
        self.assertEqual(hg.notice(cfg, {}, seen, told, 100, 126), "Asked for: blocked.net")
        cfg["notify"] = "plain"
        self.assertEqual(hg.notice(cfg, {}, seen, {}, 100, 126), "Asked for: a blocked site")

    def test_own_programs(self):
        home = hg.VAR / "home"
        home.mkdir()
        (home / "game.AppImage").write_text("")
        (home / "notes.txt").write_text("")
        (home / "tool").write_text("")
        (home / "tool").chmod(0o755)
        (home / "link").symlink_to("/bin/sh")
        self.assertEqual(hg.own_programs(str(home)), ["game.AppImage", "tool"])

    def test_expired_watching_is_switched_off(self):
        hg.write_json(hg.STATE, {"watch_until": self.clock - 1, "watch": {"password": "x"}})
        with mock.patch.object(hg, "as_user", lambda cfg, script: CompletedProcess((), 0, "", "")), \
                mock.patch.object(hg, "firewall", lambda cfg: CompletedProcess((), 0, "", "")):
            self.tick()
        st = hg.read_json(hg.STATE, {})
        self.assertEqual(st["watch_until"], 0)
        self.assertNotIn("watch", st)

    def test_shared_port_belongs_to_the_user(self):
        out = ("LISTEN 0 10 *:3389 *:* ino:1 sk:1 <->\n"
               "LISTEN 0 10 *:3390 *:* uid:1001 ino:2 sk:2 <->\nLISTEN 0 10 *:8000 *:* uid:1002 ino:3 <->\n")
        with mock.patch.object(hg, "run", lambda *a, **k: CompletedProcess(a, 0, out, "")):
            self.assertEqual(hg.shared_port(1001), 3390)
            self.assertIsNone(hg.shared_port(1002))
            self.assertIsNone(hg.shared_port(100))

    def test_unlocking_restarts_the_grace_period(self):
        self.left = (0, "Locked by you")
        self.tick()
        self.left = (30, None)
        self.clock += hg.GRACE
        self.assertEqual(self.tick(), [])
        self.assertEqual(self.expired[-1], ("kid", False))
        self.left = (0, "Locked by you")
        self.assertEqual(self.tick()[0][0], "lock-session")

    def test_switching_account_while_locked(self):
        self.left = (0, "Outside hours")
        self.tick()
        hg.init("sibling")
        self.assertEqual(self.expired[-1], ("kid", False))
        self.assertEqual(hg.read_json(hg.CONFIG, {})["sites"], ["example.com"])
        self.tick()
        self.assertEqual(self.expired[-1], ("sibling", True))

    def test_updating_same_account_keeps_state(self):
        self.left = (0, "Outside hours")
        self.tick()
        before = hg.read_json(hg.STATE, {})
        hg.init("kid")
        self.assertEqual(hg.read_json(hg.STATE, {}), before)
        self.assertEqual(self.expired, [("kid", True)])


if __name__ == "__main__":
    unittest.main()
