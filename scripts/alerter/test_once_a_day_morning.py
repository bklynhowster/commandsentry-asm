"""(2026-12-03) One morning email a day, however many things start the digest job.

GitHub's timer skipped the 12:00 UTC digest on Dec 2 and Dec 3 in both repos (nothing failed;
it never started). Howie, 08:11: "I want you to implement a sustainable remediation of this
problem." The portal's tick now starts alerter.yml when today's digest is missing, a second
cron backs up the first, and GitHub's own run may still come late. --once-a-day keeps that to
one email: nothing is built if today's digest of that kind was already built since 11:00 UTC.

Pinned: the day boundary; the rule (built, sent without an approval row, three failures; the
weekly waits for the daily); a failed read goes ahead; main checks it before anything else and
only on a real run; the job file (backup crons, every scheduled run guarded, the tick's input,
a run by hand unchanged) by running its own shell block.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "common"))

import run_alerter as ra  # noqa: E402

UTC = timezone.utc
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
WF = os.path.join(REPO, ".github", "workflows", "alerter.yml")


class Cur:
    def __init__(self, conn):
        self.conn = conn
        self.last = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params):
        if self.conn.fail:
            raise RuntimeError("database unreachable")
        self.conn.log.append((sql, params))
        self.last = (sql, params)

    def fetchone(self):
        sql, params = self.last
        if sql == ra.SQL_ONCE_BUILT:
            return self.conn.built.get(params[0], (0, 0))
        if sql == ra.SQL_ONCE_SENT_RUNS:
            return (self.conn.runs.get(params[0], 0),)
        raise AssertionError(sql)


class Conn:
    def __init__(self, built=None, runs=None, fail=False):
        self.built, self.runs, self.fail = built or {}, runs or {}, fail
        self.log, self.rolled_back = [], False

    def cursor(self):
        return Cur(self)

    def rollback(self):
        self.rolled_back = True


NOW = datetime(2026, 12, 3, 12, 25, tzinfo=UTC)


def skip(conn, weekly=False, now=NOW):
    return ra.once_a_day_skip(conn, weekly=weekly, name="weekly_digest" if weekly else "daily_digest",
                              daily_name="daily_digest", now=now)


# ── the day ──────────────────────────────────────────────────────────────────

def test_the_day_starts_at_11_utc():
    assert ra.once_a_day_since(NOW) == datetime(2026, 12, 3, 11, tzinfo=UTC)
    assert ra.once_a_day_since(datetime(2026, 12, 3, 11, tzinfo=UTC)) == datetime(2026, 12, 3, 11, tzinfo=UTC)
    assert ra.once_a_day_since(datetime(2026, 12, 3, 10, 59, tzinfo=UTC)) == datetime(2026, 12, 2, 11, tzinfo=UTC)
    assert ra.ONCE_A_DAY_START_HOUR_UTC == 11, "the portal's tick (morning-digest.ts) uses the same hour"


# ── the rule ─────────────────────────────────────────────────────────────────

def test_nothing_built_today_goes_ahead_and_asks_since_11():
    c = Conn()
    assert skip(c) is None
    assert (ra.SQL_ONCE_BUILT, ("daily", datetime(2026, 12, 3, 11, tzinfo=UTC))) in c.log
    assert (ra.SQL_ONCE_SENT_RUNS, ("daily_digest", datetime(2026, 12, 3, 11, tzinfo=UTC))) in c.log


def test_a_daily_built_today_is_not_built_again():
    why = skip(Conn(built={"daily": (1, 0)}))
    assert why and "already built" in why


def test_a_daily_sent_without_an_approval_row_counts():
    assert skip(Conn(runs={"daily_digest": 1}))


def test_two_failed_builds_try_again_three_give_the_day_up():
    assert skip(Conn(built={"daily": (0, 2)})) is None
    assert skip(Conn(built={"daily": (0, 3)}))


def test_the_weekly_waits_for_the_daily():
    why = skip(Conn(), weekly=True)
    assert why and "waits" in why


def test_the_weekly_goes_once_the_daily_is_built_and_only_once():
    assert skip(Conn(built={"daily": (1, 0)}), weekly=True) is None
    assert skip(Conn(built={"daily": (1, 0), "weekly": (1, 0)}), weekly=True)


def test_a_weekly_does_not_count_as_the_daily():
    assert skip(Conn(built={"weekly": (1, 0)})) is None


def test_a_failed_read_goes_ahead_as_before():
    c = Conn(fail=True)
    assert skip(c) is None
    assert c.rolled_back, "the failed transaction is rolled back before the digest uses the connection"


def test_the_queries_read_only_the_two_record_tables():
    for sql in (ra.SQL_ONCE_BUILT, ra.SQL_ONCE_SENT_RUNS):
        assert sql.lstrip().upper().startswith("SELECT")
    assert "built_at >= %s" in ra.SQL_ONCE_BUILT and "kind = %s" in ra.SQL_ONCE_BUILT
    assert "status = 'success'" in ra.SQL_ONCE_SENT_RUNS and "window_end >= %s" in ra.SQL_ONCE_SENT_RUNS


# ── main ─────────────────────────────────────────────────────────────────────

def test_main_checks_first_and_only_on_a_real_run():
    src = open(ra.__file__, encoding="utf-8").read()
    main = src.split("def main()")[1]
    guard = main.index("if args.once_a_day and record:")
    assert guard < main.index("if args.weekly:\n            return _run_weekly("), "before the weekly"
    assert guard < main.index("cur.execute(SQL_LAST_WINDOW_END, (name,))"), "before the daily reads its window"
    assert guard > main.index("gate = bool(record and others)")
    assert re.search(r'if why:\n\s+print\(f"once a day: \{why\}"\)\n\s+return 0', main), "a skip is a clean exit"
    assert '"--once-a-day"' in main


# ── the job file, run as GitHub runs it ──────────────────────────────────────

def _run_block() -> str:
    t = open(WF, encoding="utf-8").read()
    block = t[t.index("        run: |\n          args=()") + len("        run: |\n"):]
    lines = [ln[10:] if ln.startswith("          ") else ln for ln in block.splitlines()]
    sh = "\n".join(lines)
    assert 'python scripts/alerter/run_alerter.py "${args[@]}"' in sh
    return sh.replace('python scripts/alerter/run_alerter.py "${args[@]}"', 'echo "ARGS:${args[*]}"')


def _args(**env) -> str:
    full = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "EVENT_NAME": "", "EVENT_SCHEDULE": "",
            "IN_KIND": "", "IN_PREVIEW": "", "IN_DRY_RUN": "", "IN_ONCE_A_DAY": ""}
    full.update(env)
    out = subprocess.run(["bash", "-c", _run_block()], env=full, capture_output=True, text=True, check=True).stdout
    return [ln for ln in out.splitlines() if ln.startswith("ARGS:")][0][5:]


def test_every_scheduled_run_is_once_a_day():
    assert _args(EVENT_NAME="schedule", EVENT_SCHEDULE="0 12 * * *") == "--once-a-day"
    assert _args(EVENT_NAME="schedule", EVENT_SCHEDULE="37 12 * * *") == "--once-a-day"
    assert _args(EVENT_NAME="schedule", EVENT_SCHEDULE="5 12 * * 1") == "--weekly --once-a-day"
    assert _args(EVENT_NAME="schedule", EVENT_SCHEDULE="42 12 * * 1") == "--weekly --once-a-day"


def test_the_ticks_start_is_once_a_day_and_a_run_by_hand_is_unchanged():
    assert _args(EVENT_NAME="workflow_dispatch", IN_KIND="daily", IN_ONCE_A_DAY="true") == "--once-a-day"
    assert _args(EVENT_NAME="workflow_dispatch", IN_KIND="weekly", IN_ONCE_A_DAY="true") == "--weekly --once-a-day"
    assert _args(EVENT_NAME="workflow_dispatch", IN_KIND="daily", IN_ONCE_A_DAY="false") == ""
    assert _args(EVENT_NAME="workflow_dispatch", IN_KIND="weekly", IN_PREVIEW="true") == "--weekly --preview"


def test_the_backup_crons_and_the_input_are_declared():
    t = "\n".join(ln for ln in open(WF, encoding="utf-8").read().splitlines() if not ln.lstrip().startswith("#"))
    for cron in ('"0 12 * * *"', '"5 12 * * 1"', '"37 12 * * *"', '"42 12 * * 1"'):
        assert f"- cron: {cron}" in t
    assert re.search(r'once_a_day:\n\s+description: .+\n\s+required: false\n\s+default: "false"', t)
    assert "IN_ONCE_A_DAY:       ${{ github.event.inputs.once_a_day }}" in t
    run = t[t.index("        run: |\n          args=()"):]
    assert "${{" not in run, "inputs reach the shell as variables, never pasted into it"
