"""(2027-01-02) The Command daily of that Saturday, and what it should have said.

Howie: "I got this mail from our daily digest for Command. It's pretty crappy." It read:

    Nothing new since Wednesday.
    Also found today, minor, no action needed: commandcompanies.com: nikto: [000029] /backup.sql:
    Cookie _hcc created without the httponly flag. See: https://developer.mozilla.org/en-US/docs/Web/H;
    unimacgraphics.com: nikto: [000029] /199.16.172.68.sql: Cookie _hcc ...;
    edelivery.commandcommcentral.com's security certificate expires in about 58 days.

Pinned here, on that morning's own rows: a problem already open on a site is not news under a new
id; a scanner's line is never printed; the headline and the small things under it agree; a
certificate is never a minor line, and one renewed by hand gets one heads-up at 30 days, by
certificate and not by host; the database's own timestamps are never printed.
"""
from __future__ import annotations

import inspect
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "common"))

import digest_daily as dd  # noqa: E402
import digest_words as w  # noqa: E402
import run_alerter as ra  # noqa: E402
import told as told_rule  # noqa: E402

UTC = timezone.utc
W0 = datetime(2026, 12, 30, 12, 20, 29, tzinfo=UTC)
W1 = datetime(2027, 1, 2, 12, 20, 48, tzinfo=UTC)
MON = datetime(2027, 1, 4, 12, 20, tzinfo=UTC)
SEE = "See: https://developer.mozilla.org/en-US/docs/Web/H"
CC, UG, ED = "commandcompanies.com", "unimacgraphics.com", "edelivery.commandcommcentral.com"


def hcc(page):
    return f"nikto: [000029] {page}: Cookie _hcc created without the httponly flag. {SEE}"


def F(fid, asset, title, sev="LOW", status="detected"):
    return (fid, asset, title, sev, status, "commandsentry_medium", W1)


NEW = [F("cc1", CC, hcc("/backup.sql")), F("ug1", UG, hcc("/199.16.172.68.sql")),
       F("ed1", ED, "TLS certificate expiring soon — expires < 60 days (58)")]
BEFORE = [(CC, hcc("/site.tar.gz")), (CC, hcc("/commandcompanies.com.tgz")), (UG, hcc("/com.gz")),
          (UG, hcc("/cgibin/")), (UG, hcc("/199.16.173.113.bz2"))]


def cert(host, name, fp, start, end, seen=W1):
    return (host, "TLS certificate expiring soon — expires < 60 days (33)", seen, end, start, name, fp)


CCC = [cert(h, "*.commandcommcentral.com", "BCBC", "2026-01-02 18:09", "2027-02-03 18:09") for h in
       ("24.157.51.86", "24.38.70.14", "api.commandcommcentral.com", "bcbsma.commandcommcentral.com",
        "commandcommcentral.com", "geisinger.commandcommcentral.com", "test.commandcommcentral.com",
        "testapi.commandcommcentral.com")]
SCI = [cert(h, "*.sciimage.com", "77CC", "2026-01-02 18:09", "2027-02-03 18:09") for h in
       ("24.157.51.70", "24.157.51.84", "ftp.sciimage.com", "insite.sciimage.com", "vpn.sciimage.com",
        "vpn2.sciimage.com")]
REST = [cert(CC, "tls.automattic.com", "D885", "2026-11-23 22:46", "2027-02-21 22:46"),
        cert(ED, "enrollment2.edelivery-bessemer.com", "A6E0", "2026-02-28 00:00", "2027-02-28 23:59")]
CERTS = CCC + SCI + REST


def model(t0=W0, t1=W1, **over):
    kw = dict(window_start=t0, window_end=t1, new_findings=[], confirmed=[], regressed=[],
              high_risk=[], new_assets=[], dark_assets=[], stale_assets=[], canary_violations=[],
              baseline={}, brand=dict(dd.DEFAULT_BRAND, short_name="Command"), told={})
    kw.update(over)
    return dd.build_model(**kw)


def text(m):
    return dd.render_text(m, product_name="COMMANDsentry")


# ── that morning, again ─────────────────────────────────────────────────────────────
def test_that_saturdays_email_is_one_line():
    m = model(new_findings=NEW, open_before=BEFORE, certs=CERTS)
    assert m["headline"] == "Nothing new since Wednesday."
    assert m["do"] == [] and m["ticket"] == [] and m["minor"] == [] and m["low"] == 0
    assert dd.subject(m, "COMMANDsentry").endswith(": nothing new")
    for page in (text(m), dd.render_html(m)):
        for never in ("nikto", "_hcc", "backup.sql", "developer.mozilla", "58 days", "Also found", "no action needed"):
            assert never not in page, never


def test_monday_says_the_two_certificates_once_and_by_certificate():
    m = model(t0=W1, t1=MON, certs=CERTS)
    (card,) = m["ticket"]
    assert m["do"] == [] and card["kind"] == "cert"
    assert card["title"] == "Two certificates expire Wednesday, Feb 3"
    assert card["body"].startswith("Between them they cover 14 hosts.")
    assert card["lines"] == [
        "*.commandcommcentral.com: api, bcbsma, commandcommcentral.com, geisinger, test and testapi, "
        "and the addresses 24.157.51.86 and 24.38.70.14",
        "*.sciimage.com: ftp, insite, vpn and vpn2, and the addresses 24.157.51.70 and 24.157.51.84"]
    assert m["headline"] == "Nothing urgent today. This week: renew two certificates before Feb 3."
    soon = [r for r in m["told_full"] if r[0].startswith(told_rule.CERT_PREFIX)]
    assert soon == [("cert-soon:BCBC", "MODERATE", "daily"), ("cert-soon:77CC", "MODERATE", "daily")]
    # said once: with that record, Tuesday says nothing
    tue = model(t0=MON, t1=MON + timedelta(days=1), certs=CERTS, told={r[0]: {} for r in soon})
    assert tue["ticket"] == [] and tue["headline"] == "Nothing new since yesterday."


# ── the minor line ──────────────────────────────────────────────────────────────────
def test_a_new_cookie_problem_is_said_in_plain_words_and_the_headline_agrees():
    m = model(new_findings=NEW[:2])
    assert m["headline"] == "One small thing since Wednesday, nothing urgent."
    assert dd.subject(m, "COMMANDsentry").endswith(": 1 small thing")
    line = ("Minor: commandcompanies.com and unimacgraphics.com: each one sets a cookie (_hcc) that "
            "scripts on the page are allowed to read.")
    assert line in text(m) and line in dd.render_html(m).replace("&#8288;&#8203;", "")
    # the page rebuilds the headline itself (hero_words) and must come to the same one
    assert dd.hero_words(m)[0] == m["headline"]


def test_known_on_one_site_is_still_news_on_the_other():
    m = model(new_findings=NEW[:2], open_before=[b for b in BEFORE if b[0] == CC])
    assert m["minor"] == [([UG], w.words(hcc("/x"))["title"])]


def test_another_cookie_on_the_same_site_is_news():
    other = hcc("/").replace("_hcc", "sid")
    m = model(new_findings=[F("n", CC, other)], open_before=BEFORE)
    assert len(m["minor"]) == 1 and "(sid)" in m["minor"][0][1]


def test_one_that_was_fixed_and_came_back_is_news_even_beside_an_old_row():
    m = model(regressed=[F("cc0", CC, hcc("/"), status="regressed")], open_before=BEFORE)
    assert len(m["minor"]) == 1


def test_a_scanner_line_nobody_translated_points_at_the_portal_and_never_prints():
    raw = "nikto: [000155] /siteseed/: Siteseed pre 1.4.2 have 'major' security problems."
    bare = model(new_findings=[F("r", CC, raw)])
    assert "Minor: one more on commandcompanies.com, described in the portal." in text(bare)
    said = model(new_findings=[F("r", CC, raw)],
                 plain={"r": "The scanner thinks an old page is there. It is probably wrong."})
    assert "Minor: commandcompanies.com: the scanner thinks an old page is there." in text(said)
    for m in (bare, said):
        assert "nikto" not in text(m) and "000155" not in text(m)


def test_raw_is_a_scanners_line_not_a_sentence():
    assert w.is_raw("nikto: No CGI Directories found (use '-C all' to force check all possible dirs).")
    assert w.is_raw("[013587] /: Suggested security header missing")
    for fine in ("OCSP stapling not enabled", "Header missing", hcc("/x"), "", None,
                 "Slider Revolution [revslider] < 6.7.38"):
        assert not w.is_raw(fine), fine


def test_with_cards_above_the_line_says_also():
    m = model(new_findings=[F("h", "a.example", "Exposed panel", "HIGH")] + NEW[:1])
    assert "Also new, minor: commandcompanies.com sets a cookie" in text(m)
    assert m["headline"].startswith("Today: ")


# ── certificates ────────────────────────────────────────────────────────────────────
def test_the_heads_up_window_is_15_to_30_days_and_only_for_certificates_renewed_by_hand():
    end = datetime(2027, 2, 3, 18, 9, tzinfo=UTC)
    at = lambda days: model(t1=end - timedelta(days=days, hours=1), certs=CCC)  # noqa: E731
    assert at(31)["ticket"] == [] and len(at(30)["ticket"]) == 1 and len(at(15)["ticket"]) == 1
    fourteen = at(14)
    assert fourteen["ticket"] == [] and [i["kind"] for i in fourteen["do"]] == ["cert"]
    assert fourteen["do"][0]["title"] == "Renew the *.commandcommcentral.com certificate, on 8 hosts"
    auto = [cert(CC, "tls.automattic.com", "D885", "2026-11-05 18:09", "2027-02-03 18:09")]
    assert model(t1=end - timedelta(days=20), certs=auto)["ticket"] == [], "90 days: a machine renews it"
    assert len(model(t1=end - timedelta(days=5), certs=auto)["do"]) == 1, "unless it did not"


def test_a_certificate_row_is_never_a_minor_line_or_a_second_card():
    t = "TLS certificate expiring soon — expires < 30 days (29)"
    row = F("x", CCC[2][0], t, "MODERATE")
    m = model(t1=MON, new_findings=[row], certs=CCC)
    assert [i["kind"] for i in m["ticket"]] == ["cert"]
    # no start date on record: no heads-up, so the finding itself is what says it
    bare = (row[1], t, MON)
    assert [i["kind"] for i in model(t1=MON, new_findings=[row], certs=[bare])["ticket"]] == ["finding"]


def test_the_certificate_read_carries_what_makes_it_one_certificate():
    q = ra.SQL_CERTS_EXPIRING
    for x in ("cert_notAfter", "cert_notBefore", "cert_commonName", "cert_fingerprintSHA256"):
        assert f"'{x}'" in q
    assert "%" not in q


# ── timestamps, and the reads ───────────────────────────────────────────────────────
def test_a_silent_host_has_a_date_a_person_reads():
    """Dec 30 went out with "last answered 2026-12-16T02:40:43.445309+00:00"."""
    row = lambda v: ("pm.u.com", "pm", "owned", W1, v)  # noqa: E731
    said = lambda v: model(dark_assets=[row(v)])["ticket"][0]["lines"][0]  # noqa: E731
    assert said({"last_seen": "2026-12-16T02:40:43.445309+00:00"}) == "pm.u.com: last answered Dec 15, 9:40 PM"
    assert said({}) == said({"last_seen": "x"}) == said(None) == "pm.u.com: last answer unknown"


def test_main_reads_what_was_open_before_and_hands_it_over():
    src = inspect.getsource(ra.main)
    assert "SQL_OPEN_BEFORE, (minor_hosts, window_start)" in src
    assert "plain=minor_plain, open_before=open_before" in src
    q = " ".join(ra.SQL_OPEN_BEFORE.split())
    assert "first_detected_at <= %s" in q and "severity::text <> 'INFO'" in q
    assert "('detected', 'confirmed', 'open', 'regressed')" in q
