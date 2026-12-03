"""(2026-12-03) The daily says what changed, and nothing else.

Howie, 09:56: "I want the emails to have valuable content, not repetitive garbage. ... I don't
need to be told that water is wet over and over and over again." Asked at 10:05 what the daily
should do with old open problems that have not changed, he chose "Changes only".

What the dailies were doing (read from digest_pending, Nov 25 - Dec 3):
  - Prodex, every morning: the same "Still sitting there" lines (HSTS on five sites, old weak
    ciphers, no web firewall), word for word, eight days running.
  - Command, every morning: "Nothing new since yesterday. Three things still open, below.",
    three old items a day, round a list of about 75; Dec 3 repeated Nov 26's three exactly.
  - Prodex: the Cloud Armor line re-announced l3h-ss and time after every weekly rescan
    (test_cloud_armor_daily_3w.py holds that half).

Pinned here: the switch is off; both dailies are wired through it; a quiet Command day is one
line with no list and a subject that says so; a quiet Prodex day (no picks) has no "Still sitting
there"; the Monday weekly still carries everything open (its own code is not touched).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "common"))

import digest_daily as dd  # noqa: E402
import digest_voice as dv  # noqa: E402
import run_alerter as ra  # noqa: E402

UTC = timezone.utc
NOW = datetime(2026, 12, 3, 12, 5, tzinfo=UTC)


def _quiet_model():
    return ra._digest_model(
        window_start=datetime(2026, 12, 2, 12, 5, tzinfo=UTC), window_end=NOW, new_findings=[], confirmed=[],
        regressed=[], high_risk=[], new_assets=[], dark_assets=[], stale_assets=[], canary_violations=[], baseline={},
        came_back=[], fixed=[], enforcement_flips=[], unrecognized_pages=[], sites=[], certs=[], prev_deep={}, hints={},
        brand=dict(dd.load_brand(), short_name="Command"), discovery_stale_hours=48, deepscan_stale_hours=720,
        details={}, told={}, not_responding=[], reach_checks=[], quiet_where={}, gaps_to_approver=False)


def _src() -> str:
    with open(ra.__file__, encoding="utf-8") as fh:
        return fh.read()


def test_the_switch_is_off():
    assert ra.DAILY_LISTS_OLD_OPEN is False


def test_both_dailies_go_through_the_switch():
    src = _src()
    main = src.split("def main()")[1]
    i = main.index('# KB 12, the Command daily: its own "still open" lines')
    command = main[i:main.index("subject = _dd.subject(model, from_name)", i)]
    assert "if not _voice_on() and DAILY_LISTS_OLD_OPEN:" in command
    assert "_dd.with_still_open(" in command, "the only call that adds the Command lines sits behind it"
    assert main.count("_dd.with_still_open(") == 1 and main.count("_still_open_daily(") == 1
    assert main.count("_still_open_picks(") == 1
    assert "if voice_on and DAILY_LISTS_OLD_OPEN else [])" in main, "Prodex: no picks unless switched on"


def test_a_quiet_command_day_is_one_line():
    m = _quiet_model()
    assert m["still_open"] == []
    assert m["headline"] == "Nothing new since yesterday."
    subject = dd.subject(m, "COMMANDsentry")
    assert subject.endswith(": nothing new") and "still open" not in subject
    text = dd.render_text(m, portal_url="https://p.example", product_name="COMMANDsentry")
    html = dd.render_html(m, portal_url="https://p.example", product_name="COMMANDsentry")
    assert "STILL OPEN" not in text and "still open" not in text.lower()
    assert "Still open" not in html and "still open, no change" not in html


def test_a_quiet_prodex_day_says_nothing_is_still_sitting_there():
    f = dv.facts(_quiet_model(), still_open=[], slack={"changed": [], "nudge": []}, sentry_only=[])
    assert not [it for it in f["items"] if it["section"] == "still"]
    assert dv.required_ids(f)["still_open"] == []
    out = dv.fallback(f)
    assert out["still_open"] == []
    assert "Still sitting there" not in "\n".join(str(v) for v in out.values())
