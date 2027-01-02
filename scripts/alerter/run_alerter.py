#!/usr/bin/env python3
"""
run_alerter.py — Daily COMMANDsentry posture digest.

Queries the canonical Postgres data layer for status transitions since the
last successful run, renders an HTML + plaintext digest, and emails it via
Resend. Designed to run as a GitHub Actions cron job.

What triggers an item in the digest:
  - Finding history row with status 'confirmed' / 'open' (passed 2-scan
    confirmation) in the window since last run
  - Finding history row with status 'regressed' in the window
  - Asset whose current_risk is CRITICAL / HIGH / MODERATE-HIGH and that
    we haven't already reported in a previous run (deduped via the runs
    table)

Even if nothing fires, the alerter sends a brief "all clear" so you know
it's alive.

Required env vars:
  SUPABASE_DSN       postgres URL (use direct connection or session pooler)
  SENDGRID_API_KEY   from Walter @ Command's SendGrid account
                       (legacy RESEND_API_KEY still honored as fallback
                       during the 2026-05-28 cutover transition)
  ALERTER_FROM       verified sender for THIS instance. NO DEFAULT.
  ALERTER_FROM_NAME  product display name, e.g. COMMANDsentry / PRODEXsentry.
                       NO DEFAULT — also used for the subject prefix, the
                       HTML footer and the plaintext header.
  ALERTER_TO         comma-separated recipient list. NO DEFAULT.

  These three had Command values as defaults, identically in BOTH scanner
  repos, so an unset env silently sent as/to the wrong tenant. Now unset =>
  the digest refuses to send and warns. Sending nothing beats sending another
  instance's posture from a Command address to a Command inbox.

Optional env vars:
  ALERTER_NAME             default 'daily_digest' — keys the runs table
  ALERTER_FIRST_RUN_HOURS  default 24 — how far back to look on the first
                           ever run (when there's no prior success row)
  ALERTER_PORTAL_URL       per-instance portal link (finding links + footer),
                           e.g. https://commandsentry-portal.netlify.app.
  ALERTER_DASHBOARD_URL    legacy Supabase dashboard link; used only when
                           ALERTER_PORTAL_URL is unset.
  ALERTER_WEEKLY_NAME      default 'weekly_digest' — keys the weekly's runs rows
  ALERTER_PREVIEW_TO       with --preview: send only to these (comma-separated).
                           Each must already be on ALERTER_TO — a test send may
                           narrow the list, never add to it.
  ALERTER_APPROVER         the one address that gets every scheduled digest FIRST
                           (approval.py, Howie 2026-10-26). The others on ALERTER_TO
                           get it only after he presses Send. Unset => a scheduled
                           digest sends nothing at all.

Usage:
  python3 run_alerter.py             # send email + record run
  python3 run_alerter.py --dry-run   # print body + skip Resend + skip DB write
  python3 run_alerter.py --weekly    # the Monday weekly (the seven days before today)
  python3 run_alerter.py --preview   # a TEST SEND: the last 24 hours (or, with
                                     # --weekly, the last seven days), sent now,
                                     # nothing written — the real schedule's
                                     # window is untouched (KB 12 job 3l, Howie
                                     # 2026-10-22 16:54)
  python3 run_alerter.py --send-approved   # digest-send.yml: send every digest
                                     # Howie approved to the others, then record it
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import mailer as _mailer  # noqa: E402 — shared provider-branching send path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "normalize"))
import block_page_signatures as _bps  # noqa: E402 — Obsidian 312: the block-page library
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import digest_daily as _dd  # noqa: E402 — KB 12 job 3l: the daily list (buckets, bar, email-safe HTML)
import digest_weekly as _dw  # noqa: E402 — KB 12 job 3l slice 2: the Monday weekly
import approval as _ap  # noqa: E402 — job 3l: Howie approves before anyone else gets it
import digest_voice as _dv  # noqa: E402 — 3l round 5: the daily in Howie's voice
import digest_slack as _ds  # noqa: E402 — 3l round 5: the #on-call post
import told as _told  # noqa: E402 — job 3s: say it once; the Command daily's 7-day gap
from datetime import datetime, timedelta, timezone
from html import escape, unescape

try:
    import psycopg
except ImportError:
    print(
        "error: psycopg (psycopg3) is required.\n"
        "  install with: pip install --user --break-system-packages 'psycopg[binary]'",
        file=sys.stderr,
    )
    sys.exit(1)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def _env(name: str, default: str | None = None, required: bool = False) -> str | None:
    v = os.environ.get(name, default)
    if required and not v:
        print(f"error: {name} not set", file=sys.stderr)
        sys.exit(2)
    return v


# ---------------------------------------------------------------------------
# DB queries
# ---------------------------------------------------------------------------

SQL_LAST_WINDOW_END = """
SELECT alerter_last_window_end(%s)
"""

# DISTINCT ON (finding_id) — one row per finding per window (same observation-log
# fan-out as SQL_REGRESSED: a re-scanned asset would otherwise emit N identical
# CONFIRMED rows). Inner picks most-recent event; outer applies severity order.
SQL_NEW_CONFIRMED = """
SELECT finding_id, asset_id, title, severity, current_status, source,
       scan_id, event_at, alert_kind
FROM (
  SELECT DISTINCT ON (finding_id)
         finding_id, asset_id, title, severity, current_status, source,
         scan_id, event_at, alert_kind
  FROM v_alerter_changes
  WHERE event_at > %s
    AND event_at <= %s
    AND alert_kind IN ('CONFIRMED', 'CONFIRMED_HIGH')
  ORDER BY finding_id, event_at DESC
) d
ORDER BY
  CASE severity
    WHEN 'CRITICAL'      THEN 1
    WHEN 'HIGH'          THEN 2
    WHEN 'MODERATE-HIGH' THEN 3
    WHEN 'MODERATE'      THEN 4
    WHEN 'LOW'           THEN 5
    WHEN 'INFO'          THEN 6
  END,
  asset_id, finding_id;
"""

# DISTINCT ON (finding_id) — collapse to ONE row per finding per window.
# v_alerter_changes derives from finding_history, which is an OBSERVATION log
# (one row per scan per finding), so an asset scanned N times in a window emits
# N identical REGRESSED rows. The 2026-07-11 digest showed the same
# unimacgraphics.com OCSP_stapling finding 4x (4 heavy re-scans overnight).
# Dedup keeps the most-recent event per finding; outer query preserves display
# order. NOTE: does NOT fix the upstream "regressed re-stamped every scan"
# mislabel (see spec/backlog) — that's an alerter-semantics change for 4.7.
SQL_REGRESSED = """
SELECT finding_id, asset_id, title, severity, current_status, source,
       scan_id, event_at, alert_kind
FROM (
  SELECT DISTINCT ON (finding_id)
         finding_id, asset_id, title, severity, current_status, source,
         scan_id, event_at, alert_kind
  FROM v_alerter_changes
  WHERE event_at > %s
    AND event_at <= %s
    AND alert_kind = 'REGRESSED'
  ORDER BY finding_id, event_at DESC
) d
ORDER BY asset_id, finding_id;
"""

# ---------------------------------------------------------------------------
# NEW findings in the window — added 2026-09-14 (relay 133, rule 9).
#
# ⛔ THE DEFECT THIS CLOSES. The digest's "finding change(s)" number was
# len(confirmed) + len(regressed), both of which read v_alerter_changes. That
# view's outer WHERE (20260711b_...sql:89) admits ONLY rows whose status is
# 'regressed', 'confirmed' or 'open'. A brand-new finding is inserted with
# current_status = 'detected' (run_medium.py:4578, run_light.py:2769) and the
# ON CONFLICT ... ELSE 'detected' branch re-writes 'detected' on every
# re-observation, so it never leaves that state on its own. finding_history
# stamps the FINAL current_status, so the row enters the view NEVER.
#
# The digest was therefore counting TRANSITIONS BETWEEN EXISTING STATES and was
# structurally blind to creation. Measured on the 2026-09-13 15:24 → 2026-09-14
# 17:20 window: 65 findings created, all 65 'detected', 0 rows in
# v_alerter_changes for the entire window. The email said "0 finding change(s)".
#
# This query is the definition 4.7 named in relay 133: creation, read from the
# findings table itself, not inferred from a transition log. It is ADDITIVE —
# the confirmed/regressed queries are untouched, so no existing number moves.
# The headline now names both quantities separately instead of letting one
# stand in for the other.
#
# Same Tier 2 gate as every other digest query: owned + confirmed_live only.
SQL_NEW_FINDINGS_IN_WINDOW = """
SELECT f.finding_id, f.asset_id, f.title, f.severity, f.current_status,
       f.source, f.first_detected_at
FROM findings f
JOIN assets a ON a.asset_id = f.asset_id
WHERE f.first_detected_at >  %s
  AND f.first_detected_at <= %s
  AND a.ownership = 'owned'
  AND a.discovery_status = 'confirmed_live'
ORDER BY
  CASE f.severity
    WHEN 'CRITICAL'      THEN 1
    WHEN 'HIGH'          THEN 2
    WHEN 'MODERATE-HIGH' THEN 3
    WHEN 'MODERATE'      THEN 4
    WHEN 'LOW'           THEN 5
    WHEN 'INFO'          THEN 6
  END,
  f.asset_id, f.finding_id;
"""

# Prodex every-heavy: one line for a newly created, application-proven non-web INFO finding.
SQL_NEW_PROVEN_NONWEB_PORTS = """
SELECT f.finding_id, a.name, f.port, f.params->>'application_proof', f.first_detected_at
FROM findings f JOIN assets a ON a.asset_id=f.asset_id
WHERE f.first_detected_at > %s AND f.first_detected_at <= %s
  AND a.ownership='owned' AND a.discovery_status='confirmed_live'
  AND f.severity='INFO' AND f.source='commandsentry_heavy'
  AND f.params->>'port_sweep'='prodex_all_tcp'
  AND coalesce(f.params->>'application_proof','') NOT IN ('http','https')
  AND f.port IS NOT NULL
ORDER BY a.name, f.port;
"""

# D-031 — the asset block's device class. ⚠ READ FROM device_class_dryrun, the
# LATEST row per asset, because `--write` is still off on both instances: the label
# is a dry-run classification and the digest says so rather than implying it is live.
# A retired asset is excluded from classify entirely (relay 285), so it simply has no
# row here and gets no class line — which is the honest answer, not "unknown".
SQL_ASSET_DEVICE_CLASS = """
SELECT DISTINCT ON (d.asset_id)
       d.asset_id, d.device_class, d.confidence, d.vendor_product
FROM public.device_class_dryrun d
JOIN assets a ON a.asset_id = d.asset_id
WHERE a.ownership = 'owned'
ORDER BY d.asset_id, d.evaluated_at DESC;
"""

SQL_HIGH_RISK_ASSETS_NOW = """
-- Full live set of high-risk assets. The Python alerter diffs this against
-- the previous run's snapshot to surface only newly-elevated ones.
SELECT asset_id, name, organization, current_risk, current_risk_reason,
       updated_at
FROM v_alerter_high_risk_assets
ORDER BY
  CASE current_risk
    WHEN 'CRITICAL'      THEN 1
    WHEN 'HIGH'          THEN 2
    WHEN 'MODERATE-HIGH' THEN 3
  END,
  asset_id;
"""

SQL_PRIOR_HIGH_RISK_SET = """
SELECT alerter_prior_high_risk_set(%s)
"""

# A finding we only GUESS at — "Runs X, version not shown" (digest_words.is_guess; the same
# pattern in SQL) is not counted in the digests and does not set a site's level there
# (Howie, 2026-10-22: "There are risks and there are things that are known, that's all").
# Job 3r takes guesses out of the portal's counts and current_risk too.
GUESS_TITLE_SQL = r"'^\s*Runs .+?, version not shown'"

SQL_OPEN_POSTURE = f"""
-- Note 307 (2026-10-13): "currently open" counts PROBLEMS the way the portal's
-- dashboard does, not finding rows. Until push-307c this was COUNT(*) over
-- findings on owned+confirmed_live assets, which printed HIGH 23 on a day the
-- dashboard said 6: Slider Revolution on 3 sites was 13 rows (apex + www, one
-- row per advisory), and findings nobody had seen in weeks counted the same
-- as fresh ones.
--
-- v_fleet_open_reps (migration 20261013a) is the dashboard's rule in SQL: the
-- portal's scope (owned, not ghost/dark/retired, unverified only for IP and
-- range markers), apex + www merged into one site, the portal's dedup key
-- inside a site, v_open_findings_dedup rows elsewhere. One row per problem.
--
-- "stale" = no scan has seen the problem for 30+ days. The dashboard softens
-- those; the digest says how many there are so the headline number is read
-- for what it is.
--
-- Guesses ("Runs X, version not shown") are left out: the digests count what is known.
SELECT severity::text,
       count(*)                                                                 AS open_now,
       count(*) FILTER (WHERE last_observed_at < now() - interval '30 days')     AS stale_30d
FROM public.v_fleet_open_reps
WHERE title !~* {GUESS_TITLE_SQL}
GROUP BY severity;
"""

# Note 307 — "fixed this period" replaces the "status change(s)" counter. That
# counter read v_alerter_changes, which only ever yields confirmed / regressed
# / open transitions; the scanners write 'detected' and people mark things
# 'remediated', so it printed 0 on the day the Next.js CRITICAL was fixed.
# remediated_at is stamped by the portal's "mark remediated" and by the
# scanner's own closure path, so it is the honest "fixed" clock.
SQL_FIXED_IN_WINDOW = """
SELECT f.finding_id, f.asset_id, f.title, f.severity, f.current_status, f.source,
       f.remediated_at
FROM findings f
JOIN assets a ON a.asset_id = f.asset_id
WHERE f.remediated_at >  %s
  AND f.remediated_at <= %s
  AND f.current_status IN ('remediated', 'validated_remediated')
  AND a.ownership = 'owned'
ORDER BY
  CASE f.severity
    WHEN 'CRITICAL'      THEN 1
    WHEN 'HIGH'          THEN 2
    WHEN 'MODERATE-HIGH' THEN 3
    WHEN 'MODERATE'      THEN 4
    WHEN 'LOW'           THEN 5
    WHEN 'INFO'          THEN 6
  END,
  f.asset_id, f.finding_id;
"""

# ---------------------------------------------------------------------------
# Asset-surface events in the window — added 2026-06-07
#
# The original digest only surfaced finding state transitions and asset risk
# shifts. It was structurally blind to asset_first_seen + asset_went_dark
# events, which is why the 2026-06-07 morning digest reported "0 chng" while
# 4-6 real-time emails about phantom assets had fired the night before.
#
# Both queries apply the same Tier 2 gate as dispatch_event_notifications:
# only confirmed_live + owned assets count. Events for ct_ghost / unverified
# / namesake assets stay in asset_surface_event (audit trail intact) but
# don't surface in the digest, matching the real-time email behavior.
# ---------------------------------------------------------------------------

SQL_NEW_ASSETS_IN_WINDOW = """
SELECT
  e.asset_id,
  a.name,
  a.organization,
  e.observed_at,
  a.current_risk
FROM public.asset_surface_event e
JOIN public.assets a ON a.asset_id = e.asset_id
WHERE e.event_type = 'asset_first_seen'
  AND e.observed_at >  %s
  AND e.observed_at <= %s
  AND a.ownership = 'owned'
  AND a.discovery_status = 'confirmed_live'
  -- ⛔ THE ASSET MUST ACTUALLY BE NEW. Added 2026-09-14, CORRECTED same night
  -- (relay 133 ask 2 / relay 137). This is the load-bearing predicate; the
  -- NOT EXISTS below is only a de-duplicator.
  --
  -- 4.7 wrote the rule in 133: "Either it reads first_observed (and the label
  -- is true) or the label changes to what it measures. No third option."
  -- I shipped a third option first — a NOT EXISTS over earlier
  -- asset_first_seen rows — and executing it against live data showed it
  -- suppressing only 5 of the 14 false announcements. The other 9 survived,
  -- because asset_surface_event only has history back to when its writer went
  -- live (~2026-05-26); an asset first observed BEFORE that has no
  -- asset_first_seen row at all, so "no earlier event" is trivially true while
  -- the asset is four months old.
  --
  -- ⇒ The event-log test asks what the LOG remembers. The label claims
  -- something about the ASSET. Measured on 2026-09-13 15:24 -> 09-14 17:20:
  --     old digest                                   14
  --     NOT EXISTS over earlier events (wrong)         9   still false
  --     assets.first_observed inside the window        0   correct — none were new
  -- Same failure shape as defect ① in this file: reading a derived log
  -- instead of the fact. NULL first_observed is excluded by the comparison,
  -- which is right — an asset with no known first sighting is not evidence of
  -- a new one.
  AND a.first_observed >  %s
  AND a.first_observed <= %s
  -- De-duplication only, NOT the newness test. Two producers can both emit
  -- asset_first_seen for a genuinely new asset inside one window; without this
  -- the panel lists it twice. Keep both predicates: the one above decides
  -- WHETHER the asset is new, this one decides HOW MANY ROWS it gets.
  --
  -- ⛔ FIRST-EVER, NOT FIRST-PER-PRODUCER. Added 2026-09-14 (relay 133).
  --
  -- surface_diff.py:120-138 emits asset_first_seen when "existing_blob is None
  -- (this producer never saw the asset)". That is deliberately PER-PRODUCER —
  -- it is the right semantic for the surface diff, which reasons about one
  -- producer's view. It is the WRONG semantic for a human-facing panel titled
  -- "New assets discovered", which claims first-ever discovery.
  --
  -- The two only agreed while asm_cron was the sole producer. The light-tier
  -- surface write-back (mine, live 2026-09-09T11:53) added a second producer,
  -- and every asset it touches for the first time emits asset_first_seen on an
  -- asset the fleet has known for months. Measured on the 2026-09-13 →
  -- 09-14 window: 14 events, ALL source_tag='scanner_light', assets.first_observed
  -- ranging 2026-03-27 .. 2026-07-19. Not one was new. Corpus check: 45
  -- scanner_light asset_first_seen rows all time, earliest 2026-09-09T11:53 —
  -- zero before the write-back shipped. The producer is the cause.
  --
  -- This predicate does not touch the writer: the per-producer events stay in
  -- asset_surface_event as the audit trail, exactly as the namesake/ct_ghost
  -- rows above do. It only stops the DIGEST from restating a producer's first
  -- look as the fleet's first sighting.
  AND NOT EXISTS (
    SELECT 1 FROM public.asset_surface_event e0
    WHERE e0.asset_id   = e.asset_id
      AND e0.event_type = 'asset_first_seen'
      AND e0.observed_at < e.observed_at
  )
ORDER BY e.observed_at DESC, e.asset_id;
"""

# KB 12 job 3t (D5): hosts that are not responding right now, from the same view the portal's
# banner reads (migration 20261026a). Read SOFT: before that migration, or on any failure, the
# block is simply absent (never a failed send).
SQL_NOT_RESPONDING = """
SELECT r.asset_id, r.last_answer_at, r.reason, r.notice_since, r.leaves_on
  FROM public.v_asset_reachability r
 WHERE r.not_responding
 ORDER BY r.last_answer_at ASC NULLS FIRST, r.asset_id;
"""

# 3l, 2026-11-03 (Howie 12:00 W1, 12:06 W2): what discovery recorded about each silent host,
# so the daily says a machine once and says what is known about a bare address. Per id:
# the addresses a NAME was recorded pointing to (A and AAAA); the OWNED names recorded
# pointing to an ADDRESS; the address's network (asn_org) and reverse-lookup name. Read by
# _read_quiet_where: None on any failure, so the daily folds nothing and claims nothing.
SQL_QUIET_WHERE = """
WITH q AS (SELECT unnest(%s::text[]) AS asset_id),
subs AS (
  SELECT sub FROM public.asset_surface s,
         jsonb_array_elements(CASE WHEN jsonb_typeof(s.surface_data->'subdomains') = 'array'
                                   THEN s.surface_data->'subdomains' ELSE '[]'::jsonb END) sub),
recorded AS (
  SELECT DISTINCT subs.sub->>'name' AS name, x AS address
    FROM subs,
         jsonb_array_elements_text(
           (CASE WHEN jsonb_typeof(subs.sub->'dns'->'a') = 'array' THEN subs.sub->'dns'->'a' ELSE '[]'::jsonb END) ||
           (CASE WHEN jsonb_typeof(subs.sub->'dns'->'aaaa') = 'array' THEN subs.sub->'dns'->'aaaa' ELSE '[]'::jsonb END)) x),
hosts AS (
  SELECT h->>'ip' AS ip, h->>'asn_org' AS org, h->>'reverse_dns' AS ptr
    FROM subs,
         jsonb_array_elements(CASE WHEN jsonb_typeof(subs.sub->'hosts') = 'array' THEN subs.sub->'hosts' ELSE '[]'::jsonb END) h)
SELECT q.asset_id,
       (SELECT array_agg(DISTINCT r.address ORDER BY r.address) FROM recorded r WHERE r.name = q.asset_id) AS addresses,
       (SELECT array_agg(DISTINCT r.name ORDER BY r.name) FROM recorded r
          JOIN public.assets a ON a.asset_id = r.name AND a.ownership = 'owned'
         WHERE r.address = q.asset_id) AS names,
       (SELECT max(h.org) FROM hosts h WHERE h.ip = q.asset_id) AS network,
       (SELECT max(h.ptr) FROM hosts h WHERE h.ip = q.asset_id) AS reverse_name
  FROM q;
"""


def quiet_where_map(rows) -> dict:
    """SQL_QUIET_WHERE rows -> {asset_id: {...}}. PURE."""
    return {r[0]: {"addresses": list(r[1] or []), "names": list(r[2] or []),
                   "network": r[3], "reverse_name": r[4]} for r in rows or []}


# Job 3t (plan v1.2): are the reachability checks running? The view's own 12-hour rule
# (checks_fresh), so the daily and the banner can never disagree about it. One row; on an
# instance with no owned assets, (NULL, NULL) and nothing is said.
SQL_REACH_CHECKS = """
SELECT bool_or(r.checks_fresh), max(r.last_check_at)
  FROM public.v_asset_reachability r;
"""

SQL_DARK_ASSETS_IN_WINDOW = """
SELECT
  e.asset_id,
  a.name,
  a.organization,
  e.observed_at,
  e.prev_value
FROM public.asset_surface_event e
JOIN public.assets a ON a.asset_id = e.asset_id
WHERE e.event_type = 'asset_went_dark'
  AND e.observed_at >  %s
  AND e.observed_at <= %s
  AND a.ownership = 'owned'
  AND a.discovery_status = 'confirmed_live'
ORDER BY e.observed_at DESC, e.asset_id;
"""

# ---------------------------------------------------------------------------
# Assets back online — added 2026-10-10 (note 307).
#
# The digest announced "went dark" and then never said another word about
# the asset. pm.unimacgraphics.com was reported dark on 10-05 and showed up
# with new findings on 10-10 — the email never said it had come back, so the
# reader was left holding two statements that cannot both be true.
#
# DEFINITION: the asset's most recent asset_went_dark event (last 30 days),
# and the FIRST liveness verdict after it in which the host answered, from
# any route (the direct sweep or the VPN re-check). It is reported in the
# window that contains that first answer — once, never again.
#
# Same Tier 2 gate as the dark query (owned + confirmed_live), so a host the
# digest could call dark is a host it can call back.
#
# ⚠ THE WINDOW IS SHIFTED BACK 30 MINUTES (independent review, 2026-10-10).
# A verdict's probed_at is the time its transaction STARTED; it is committed
# minutes later. The discovery sweep and this digest both fire at 12:00 UTC,
# so an answer stamped 12:05 and committed 12:09 is invisible to a digest
# reading at 12:08, and would fall outside the next digest's window: lost.
# Shifted windows still tile with no gap and no overlap, so each comeback is
# reported exactly once, at most 30 minutes late.
#
# Placeholders, in order: window_end, window_end, window_start, window_end.
# (No percent signs in these comments: psycopg would read them as params.)
# ---------------------------------------------------------------------------
SQL_CAME_BACK_IN_WINDOW = """
WITH last_dark AS (
  SELECT DISTINCT ON (e.asset_id) e.asset_id, e.observed_at AS dark_at
    FROM public.asset_surface_event e
   WHERE e.event_type = 'asset_went_dark'
     AND e.observed_at <= %s
     AND e.observed_at >  %s - interval '30 days'
   ORDER BY e.asset_id, e.observed_at DESC
), back AS (
  SELECT d.asset_id, d.dark_at,
         (SELECT min(v.probed_at)
            FROM public.asset_liveness_verdict v
           WHERE v.asset_id = d.asset_id
             AND v.any_port_responded
             AND v.probed_at > d.dark_at) AS back_at
    FROM last_dark d
)
SELECT b.asset_id, a.name, a.organization, b.back_at, b.dark_at
  FROM back b
  JOIN public.assets a ON a.asset_id = b.asset_id
 WHERE b.back_at >  %s - interval '30 minutes'
   AND b.back_at <= %s - interval '30 minutes'
   AND a.ownership = 'owned'
   AND a.discovery_status = 'confirmed_live'
 ORDER BY b.back_at DESC, b.asset_id;
"""

# ---------------------------------------------------------------------------
# Security device enforcement flips — added 2026-10-13 (Obsidian 310).
#
# uat.prodexlabs.com: on 10-12 the heavy tier's differential probe measured
# every attack-payload class passing straight through; on 10-13 it measured
# all of them blocked behind a Google 403 page. The scanner saw the device
# come on within a day and the email said nothing. The only trace was a chip
# on the asset page.
#
# DEFINITION: for each asset, every MEASUREMENT of the differential probe
# (stack_id_waf_differential with a non-null verdict; null = the probe did
# not fire, which is not a measurement), ordered by scan completion. A row is
# reported when its verdict differs from the previous measurement, or when it
# is the asset's first measurement and it is a block. A first-ever
# pass-through is NOT reported here: that is the "No enforcing WAF" (MODERATE since 3b)
# finding's job, and it is already in the new-problems section. Each flip is
# reported once, in the window holding the measurement.
#
# Presence-only, like the probe: it says BLOCKED or PASSED THROUGH and names
# no product. The classifier and the asset page carry the vendor name.
#
# Same gate as dark/back (owned + confirmed_live). Same 30-minute shift as
# the comeback query: the artifact commits at the scan's close-out.
# Placeholders, in order: window_start, window_end.
# (No percent signs in these comments: psycopg would read them as params.)
# ---------------------------------------------------------------------------
SQL_ENFORCEMENT_FLIPS_IN_WINDOW = """
WITH m AS (
  SELECT r.asset_id,
         r.completed_at AS measured_at,
         (a.content_jsonb->>'waf_present_differential')::boolean AS blocked,
         a.content_jsonb->'blocked' AS classes
    FROM public.scan_run_artifacts a
    JOIN public.scan_run r ON r.scan_run_id = a.scan_run_id
   WHERE a.tool_name = 'stack_id_waf_differential'
     AND r.status::text = 'complete'
     AND r.completed_at IS NOT NULL
     AND a.content_jsonb->>'waf_present_differential' IS NOT NULL
), ordered AS (
  SELECT m.*,
         lag(m.blocked)     OVER (PARTITION BY m.asset_id ORDER BY m.measured_at) AS prev_blocked,
         lag(m.measured_at) OVER (PARTITION BY m.asset_id ORDER BY m.measured_at) AS prev_at
    FROM m
)
SELECT o.asset_id, a.name, a.organization, o.measured_at, o.blocked,
       o.prev_blocked, o.prev_at, o.classes
  FROM ordered o
  JOIN public.assets a ON a.asset_id = o.asset_id
 WHERE o.measured_at >  %s - interval '30 minutes'
   AND o.measured_at <= %s - interval '30 minutes'
   AND o.prev_blocked IS DISTINCT FROM o.blocked
   AND (o.blocked OR o.prev_blocked IS NOT NULL)
   AND a.ownership = 'owned'
   AND a.discovery_status = 'confirmed_live'
 ORDER BY o.measured_at DESC, o.asset_id;
"""

# ---------------------------------------------------------------------------
# Unrecognized block pages — added 2026-10-14 (Obsidian 312).
#
# Howie, 2026-10-13: "What if there's a Palo Alto in front of us or a Cisco …"
# The heavy differential probe captures every deny page it receives. The
# block-page library (scripts/normalize/block_page_signatures.py, cited entries
# in artifact_signatures.yaml) names the vendor when the page names itself. When
# a measured block's deny pages match NOTHING in the library, the device is real
# and unnamed — and the right thing is to say so, once, and keep the page: this
# query returns every MEASURED BLOCK in the window with its captured deny
# responses; the Python side runs the library over them and reports the ones
# nobody recognized. Same window shift and ownership gate as the flips above.
# Placeholders, in order: window_start, window_end.
# ---------------------------------------------------------------------------
SQL_MEASURED_BLOCKS_IN_WINDOW = """
SELECT r.asset_id, a.name, a.organization, r.completed_at AS measured_at,
       art.content_jsonb->'details'->'fired' AS fired,
       a.vendor_product, a.vendor_product_confidence
  FROM public.scan_run_artifacts art
  JOIN public.scan_run r ON r.scan_run_id = art.scan_run_id
  JOIN public.assets a ON a.asset_id = r.asset_id
 WHERE art.tool_name = 'stack_id_waf_differential'
   AND r.status::text = 'complete'
   AND r.completed_at IS NOT NULL
   AND (art.content_jsonb->>'waf_present_differential')::boolean IS TRUE
   AND r.completed_at >  %s - interval '30 minutes'
   AND r.completed_at <= %s - interval '30 minutes'
   AND a.ownership = 'owned'
   AND a.discovery_status = 'confirmed_live'
 ORDER BY r.completed_at DESC, r.asset_id;
"""


def unrecognized_block_pages(rows: list[tuple]) -> list[tuple]:
    """Rows from SQL_MEASURED_BLOCKS_IN_WINDOW -> the measured blocks whose captured deny
    pages matched NO library entry: (asset_id, name, organization, measured_at,
    [{cls, status, size}, ...]). A block where at least one page named its vendor is
    not reported here — that name went to the classifier. A block whose denies carried
    no readable body (nothing captured) is not reported either: there is no page to add.

    ⛔ 316 (2026-10-14). The Command digest of 10-14 12:08Z CRASHED here, in 6 seconds:
    the first morning with a measured block inside the window (the apex, 09:13Z) was
    the first time this ran for real, and the digest job installs psycopg only — the
    library reads artifact_signatures.yaml with PyYAML, which was not there. No email
    went out. The job now installs PyYAML (alerter.yml); AND this section can never
    take the digest down again: the library is loaded ONCE, up front, and if it cannot
    be, the section is skipped with one log line and the rest of the email is sent.
    A side section's failure is not a reason to send nothing."""
    out = []
    if not rows:
        return out
    try:
        entries = _bps.load_block_page_entries()
    except Exception as e:  # PyYAML missing, the YAML unreadable, an entry malformed
        print(f"[alerter] block-page library unavailable ({type(e).__name__}: {e}); "
              f"'Block pages not recognized' skipped this run", file=sys.stderr)
        return out
    seen: set = set()
    for r in rows:                      # ordered newest first: one line per asset, its newest block
        if r[0] in seen:
            continue
        seen.add(r[0])
        fired = r[4]
        if isinstance(fired, str):
            try:
                fired = json.loads(fired)
            except ValueError:
                fired = None
        res = _bps.scan_fired(fired if isinstance(fired, list) else [], entries)
        if res["matched"] or not res["unrecognized"]:
            continue
        out.append((r[0], r[1], r[2], r[3], res["unrecognized"]))
    return out


# ---------------------------------------------------------------------------
# KB 12 job 3w (2026-10-30) — Google Cloud Armor, named. Howie 10:03: "Why aren't we
# identifying what the damn thing is?"; 11:12: "once they are identified, yes, they should
# totally be disclosed in the slack communique or in the morning email"; 11:38 "A"; 11:58,
# the words, "Perfect, book it". A measured block is NAMED when (1) its own capture shows
# Cloud Armor's three signs (block_page_signatures.cloud_armor_edge_deny) AND (2) the
# classifier has the asset at Google Cloud Armor, CONFIRMED, which it gives only when an
# earlier, separate deep scan showed the same three signs (device_class_runner). A named
# block is not "unrecognized": it leaves that list and becomes its own good-news line.
# ---------------------------------------------------------------------------
CLOUD_ARMOR = "Google Cloud Armor"


def _confirmed_products(vendor_product, confidence) -> set:
    """The products the classifier holds at 'confirmed' for an asset. Single-vendor shape
    {vendor, product} + the top-level confidence; multi-vendor {"vendors": [...]} carries a
    confidence per entry (the top-level one is "unknown" by design, derive_device_class)."""
    vp = vendor_product
    if isinstance(vp, str):
        try:
            vp = json.loads(vp)
        except ValueError:
            vp = None
    if not isinstance(vp, dict):
        return set()
    if isinstance(vp.get("vendors"), list):
        return {str(e.get("product")) for e in vp["vendors"]
                if isinstance(e, dict) and e.get("product") and e.get("confidence") == "confirmed"}
    return {str(vp["product"])} if vp.get("product") and confidence == "confirmed" else set()


def named_guard(row) -> str | None:
    """'Google Cloud Armor' when this measured block (a SQL_MEASURED_BLOCKS_IN_WINDOW row)
    is Cloud Armor by both tests above, else None. Rows without the two classifier columns
    (older callers) are never named."""
    if len(row) < 7:
        return None
    fired = row[4]
    if isinstance(fired, str):
        try:
            fired = json.loads(fired)
        except ValueError:
            return None
    if not isinstance(fired, list) or not _bps.cloud_armor_edge_deny(fired):
        return None
    return CLOUD_ARMOR if CLOUD_ARMOR in _confirmed_products(row[5], row[6]) else None


def measured_block_pages(rows: list[tuple]) -> list[tuple]:
    """What the daily says about measured blocks: the unrecognized ones, exactly as
    unrecognized_block_pages reports them (5-tuples), then one NAMED 6-tuple per asset whose
    newest block in the window is named (asset_id, name, organization, measured_at, [],
    product). The daily's `unrecognized_pages` carries both; digest_daily tells them apart by
    the sixth field."""
    named, seen = [], set()
    for r in rows or []:                 # newest first: an asset's newest block decides
        if r[0] in seen:
            continue
        seen.add(r[0])
        product = named_guard(r)
        if product:
            named.append((r[0], r[1], r[2], r[3], [], product))
    named_ids = {n[0] for n in named}
    return [u for u in unrecognized_block_pages([r for r in rows or [] if r[0] not in named_ids])] + named


def unrecognized_words(denies: list[dict]) -> str:
    """'HTTP 403 x3, about 134 B' — the shape of the pages nobody recognized."""
    by: dict = {}
    for d in denies:
        by.setdefault(d.get("status"), []).append(d.get("size") or 0)
    parts = []
    for status, sizes in sorted(by.items(), key=lambda kv: str(kv[0])):
        n = len(sizes)
        avg = int(sum(sizes) / n) if n else 0
        parts.append(f"HTTP {status}" + (f" x{n}" if n > 1 else "") + (f", about {avg:,} B" if avg else ""))
    return "; ".join(parts)

# ---------------------------------------------------------------------------
# Watchdog v1 — internal pipeline health checks (added 2026-06-07)
#
# Two checks because they catch DIFFERENT failure classes:
#
#   1. STALENESS (per-asset on the DISCOVERY clock = assets.last_observed):
#      finds confirmed_live + owned assets whose last_observed has aged
#      past the discovery cadence threshold (default 24h since 321; was
#      9h = 6h cron + 3h grace). LEFT JOIN to asset_surface so we can show last_seen
#      alongside, but the WHERE filter is on assets.last_observed —
#      asset_surface might legitimately lag if there's a deep-scan
#      rotation policy.
#
#      Catches: scheduled discovery runs that silently stopped firing
#      (the bug that bit us 2026-06-06 → 2026-06-07: 3 missed crons).
#
#      Does NOT catch: assets WRONGLY DEMOTED to ct_ghost. Once an asset
#      is no longer confirmed_live, it falls out of this WHERE clause,
#      so the bug is invisible to this check. Hence check #2.
#
#   2. CANARY (direct sensor on a known-good allowlist):
#      for every scope_verified apex in data/targets.yml, assert that
#      both the apex AND www.<apex> exist in assets with
#      discovery_status='confirmed_live' AND ownership='owned'. Any
#      that don't are flagged BY NAME.
#
#      Catches: real hosts wrongly demoted to ct_ghost (the 2026-06-06
#      19:55 UTC broken-dnsx-gate misclassification of 4 www aliases).
#      Cheap, reuses the scope_verified allowlist we already maintain.
#
# 321 (2026-10-16) — the FULL-SCAN leg reads public.scan_run (newest complete or degraded
# run), NOT asset_surface.last_seen. The discovery importer upserts asset_surface.last_seen
# on every 6-hourly pass, so that column moved with discovery and "no full scan in 7 days"
# could never fire for a host discovery kept seeing. Howie, 2026-10-16, on ns02.sciimage.com
# printed as "last full scan Oct 16" (its last real scan: 2026-08-27): "To me, it looks like
# an impossibility." Hosts marked assets.not_web_scannable (the nameservers, skipped by the
# weekly sweep on purpose since 4.7 ruling 74) are not counted as behind on full scans, and
# a host known for less than the full-scan window is not overdue for its first one yet.
#
# Per Howie 2026-06-07: a global MAX(last_observed) would have missed
# both the partial-cron-stop and the demotion bug. Two narrow checks
# beat one wide check.
# ---------------------------------------------------------------------------

SQL_STALE_LIVE_ASSETS = """
-- Per-asset check on BOTH clocks. An asset is listed if EITHER clock is overdue.
--
-- Why both: a one-clock check would let "discovery happened but no full scan ever ran"
-- slip through silently — exactly the insite.sciimage.com pattern (HIGH-risk finding,
-- asset present in DB, NEVER deep-scanned by this pipeline). Per Howie 2026-06-07:
-- "the thing that surfaced the gap stops surfacing it without the gap being closed."
--
-- Clocks:
--   seen       = GREATEST(assets.last_observed, assets.last_probe_alive_at)
--                last_observed is asm-discover (6h cron); last_probe_alive_at is the
--                liveness probe (Obsidian 161 / 4.7 Q6). Migration 20260724a: "freshness
--                consumers compose (last_observed OR last_probe_alive_at)". 320: a host the
--                probe proved alive is not a host we lost sight of. seen_via names the winner.
--   full scan  = newest public.scan_run with status complete or degraded (321).
--                NOT asset_surface.last_seen: import_asm_to_surface.py upserts that column
--                on every discovery pass, so it moved with discovery (ns02.sciimage.com read
--                "last full scan Oct 16" on 2026-10-16; its last real scan was 2026-08-27).
--                Degraded counts, as in enqueue-fleet.yml: a degraded run still collected
--                and persisted findings. Failed and running do not.
--
-- Not counted as behind on full scans:
--   * assets.not_web_scannable: skipped by the weekly sweep on purpose (4.7 ruling 74,
--     the nameservers). Still listed if we stop SEEING them; the row says why there is
--     no recent full scan (skipped = true).
--   * a host known for less than the full-scan window (first_observed, else created_at)
--     that has not had its first full scan yet: it is not overdue yet.
--
-- Thresholds passed in by caller; defaults are 24h seen (321: a nameserver an outside
-- source lists about 2 passes in 3 was flagged at 9h) and 192h full scan (321: 8 days.
-- The weekly sweep rescans a host once its last scan is older than 7 days, so on-schedule
-- rescans land just past 168h: measured over 45 days, median 168.2h, 97 in 100 within 170h,
-- Command and Prodex alike. At 168h every host on schedule would read "behind" for an
-- hour or two each week. One day of grace.)
--
-- IMPORTANT: scoped to assets whose apex_domain is in the scope_verified allowlist.
-- Without that scope, manually-added or non-scope_verified assets (commandmi.com,
-- edelivery-bessemer.com, netlify.app) would false-positive forever.
--
-- Columns 0-8 keep their 320 positions (the renderers index 5, 6 and 7); 9 is new.
-- deep_scan_last_seen / hours_since_deep_scan now carry the scan_run clock.
-- 10 (job 4x, 2026-11-05): assets.last_alive_at, the last sweep that saw a live service, so
-- a host that has been silent for months says so instead of reading as news (ns02.sciimage.com
-- read "last seen Nov 3 (41 hours ago)" on 11-05; it had not answered since Jul 24).
WITH c AS (
  SELECT a.asset_id,
         a.last_observed,
         a.last_alive_at,
         a.last_probe_alive_at,
         GREATEST(a.last_observed, a.last_probe_alive_at)        AS seen_at,
         CASE WHEN a.last_probe_alive_at IS NOT NULL
               AND (a.last_observed IS NULL OR a.last_probe_alive_at > a.last_observed)
              THEN 'probe' ELSE 'discovery' END                  AS seen_via,
         COALESCE(a.not_web_scannable, false)                    AS skipped,
         COALESCE(a.first_observed, a.created_at)                AS known_since,
         (SELECT max(r.completed_at)
            FROM public.scan_run r
           WHERE r.asset_id = a.asset_id
             AND r.status IN ('complete', 'degraded'))           AS scanned_at
  FROM public.assets a
  WHERE a.ownership = 'owned'
    AND a.discovery_status = 'confirmed_live'
    AND a.apex_domain = ANY(%(apexes)s)
), f AS (
  SELECT c.*,
         (c.seen_at IS NULL OR c.seen_at < (now() - (%(disc_h)s::int * interval '1 hour')))   AS discovery_stale,
         (NOT c.skipped AND c.scanned_at IS NULL
          AND (c.known_since IS NULL
               OR c.known_since < (now() - (%(deep_h)s::int * interval '1 hour'))))            AS never_scanned,
         (NOT c.skipped AND c.scanned_at IS NOT NULL
          AND c.scanned_at < (now() - (%(deep_h)s::int * interval '1 hour')))                  AS scan_stale
  FROM c
)
SELECT
  f.asset_id,
  f.seen_at                                                AS last_observed,
  f.scanned_at                                             AS deep_scan_last_seen,
  EXTRACT(EPOCH FROM (now() - f.seen_at))/3600.0           AS hours_since_discovery,
  EXTRACT(EPOCH FROM (now() - f.scanned_at))/3600.0        AS hours_since_deep_scan,
  f.discovery_stale,
  f.never_scanned                                          AS never_deep_scanned,
  f.scan_stale                                             AS deep_scan_stale,
  f.seen_via,
  f.skipped,
  f.last_alive_at
FROM f
WHERE f.discovery_stale OR f.never_scanned OR f.scan_stale
ORDER BY
  -- Worst cases first: never fully scanned, then the oldest sighting
  f.never_scanned DESC,
  f.seen_at NULLS FIRST,
  f.asset_id;
"""

SQL_CANARY_VIOLATIONS = """
-- Canary tripwire on the scope_verified allowlist. For every host the
-- caller passes in, assert it exists in assets as confirmed_live + owned.
-- Returns one row per FAILED assertion (missing, wrong status, or wrong
-- ownership). The expected list is built in Python from data/targets.yml
-- so the SQL stays generic.
WITH expected(asset_id) AS (
  SELECT unnest(%s::text[])
)
SELECT
  e.asset_id,
  COALESCE(a.discovery_status, 'MISSING') AS actual_status,
  COALESCE(a.ownership,        'MISSING') AS actual_ownership,
  a.last_observed
FROM expected e
LEFT JOIN public.assets a ON a.asset_id = e.asset_id
-- #34 Gate #1: `dns_only` is an ACCEPTABLE state for a scope_verified host,
-- not a violation. The canary exists to catch hosts WRONGLY demoted to
-- ct_ghost (the 2026-06-06 broken-dnsx misclassification). A resolve-but-
-- no-service host correctly classified `dns_only` (e.g. sciimage.com apex —
-- NS/MX only, web lives on ftp/vpn subdomains) is NOT a regression; flagging
-- it would just re-create the false-positive we're removing. Both
-- confirmed_live and dns_only are "known + correctly classified."
-- FORWARD NOTE (revisit when the Tier-3 DNS heartbeat lands): today nothing
-- demotes confirmed_live → dns_only except the one-time #34 backfill (no
-- downgrade in the asm-discover upsert). If Tier-3 ever demotes a host that
-- USED to serve, a canary host transitioning confirmed_live → dns_only would
-- mean "lost a service it used to have" — at that point decide whether that
-- transition deserves its own notice, distinct from a host that was always
-- dns_only (sciimage). Until Tier-3 exists, accepting dns_only masks nothing.
WHERE COALESCE(a.discovery_status, 'MISSING') NOT IN ('confirmed_live', 'dns_only')
   OR COALESCE(a.ownership,        'MISSING') <> 'owned'
ORDER BY e.asset_id;
"""


def _load_targets_yml(targets_yml_path: str) -> dict | None:
    """Shared loader for load_canary_hosts + load_scope_verified_apexes.
    Returns None on any parse/read failure (callers degrade gracefully)."""
    try:
        import yaml  # PyYAML — already a dep of the importer
    except ImportError:
        print(
            "warn: PyYAML not installed — canary + staleness scope disabled. "
            "Install with: pip install --user --break-system-packages pyyaml",
            file=sys.stderr,
        )
        return None
    try:
        with open(targets_yml_path, "r") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        print(f"warn: {targets_yml_path} not found — watchdog scope disabled",
              file=sys.stderr)
        return None


def load_canary_hosts(targets_yml_path: str = "data/targets.yml") -> list[str]:
    """Build the canary host list from data/targets.yml. Auto-derives
    apex + www.<apex> for every scope_verified apex, with two per-target
    overrides:

      canary_no_www: true       — skip the www auto-derivation
                                  (e.g. sciimage.com has no www in DNS)
      canary_extras: [api, vpn] — additional subdomains to assert
                                  (e.g. add vpn.<apex>)

    Returns sorted unique list. Empty list disables the canary check.
    """
    doc = _load_targets_yml(targets_yml_path)
    if doc is None:
        return []
    hosts: set[str] = set()
    for t in (doc.get("targets") or []):
        if t.get("type") != "apex" or not t.get("scope_verified"):
            continue
        apex = t.get("value")
        if not apex:
            continue
        hosts.add(apex)
        if not t.get("canary_no_www"):
            hosts.add(f"www.{apex}")
        for sub in (t.get("canary_extras") or []):
            hosts.add(f"{sub}.{apex}")
    return sorted(hosts)


def load_scope_verified_apexes(targets_yml_path: str = "data/targets.yml") -> list[str]:
    """Just the apex strings (no www, no extras) — used to scope the
    staleness check to assets whose apex_domain is something discovery
    actually runs against. Without this scope, manually-added or
    non-scope_verified assets (like commandsentry-portal.netlify.app)
    false-positive every run."""
    doc = _load_targets_yml(targets_yml_path)
    if doc is None:
        return []
    apexes: set[str] = set()
    for t in (doc.get("targets") or []):
        if t.get("type") != "apex" or not t.get("scope_verified"):
            continue
        apex = t.get("value")
        if apex:
            apexes.add(apex)
    return sorted(apexes)

# ---------------------------------------------------------------------------
# KB 12 job 3l (2026-10-22) — four small reads for the daily list. Each is read in
# its own savepoint and FAILS SOFT: without it the email loses one decoration, never
# the send. Same gate as every digest query: owned + confirmed_live.
# ---------------------------------------------------------------------------

# Every live site's rating now (assets.current_risk) and at the window's start, rebuilt
# from findings: since job 3m a rating IS the worst open finding, so the past one is the
# worst finding open at that moment, INFO ignored. Closed for good (no clock of its own,
# so never counted): false_positive, wont_fix, accepted_risk, closed_reclassified,
# detector_retired — the same closed set v_open_findings_dedup uses. Remediated ones count
# until their remediated_at. Builder, 2026-10-22 16:15 ET, the rebuild at now() against
# assets.current_risk: Command 51 of 51 equal, Prodex 29 of 29 (with false_positive alone
# the four nameservers read MODERATE against UNKNOWN — the retired-detector rows).
# ever_found splits "not rated": never scanned vs everything resolved.
def _worst_known_at(t: str) -> str:
    """The one rule (job 3m) for a site's worst finding at time `t`, guesses left out."""
    return f"""(SELECT f.severity::text
          FROM public.findings f
         WHERE f.asset_id = a.asset_id
           AND f.current_status::text NOT IN ('false_positive', 'wont_fix', 'accepted_risk',
                                              'closed_reclassified', 'detector_retired')
           AND NOT (f.current_status::text IN ('remediated', 'validated_remediated')
                    AND f.remediated_at IS NULL)
           AND f.severity::text <> 'INFO'
           AND f.title !~* {GUESS_TITLE_SQL}
           AND f.first_detected_at <= {t}
           AND (f.remediated_at IS NULL OR f.remediated_at > {t})
         ORDER BY CASE f.severity::text WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                  WHEN 'MODERATE-HIGH' THEN 3 WHEN 'MODERATE' THEN 4 ELSE 5 END
         LIMIT 1)"""


# A site with an open guess is rated by the same rule as the rebuild, at now(), from its
# other findings; every other site keeps the portal's current_risk.
SQL_SITE_RATINGS = f"""
SELECT a.asset_id,
       CASE WHEN EXISTS (SELECT 1 FROM public.findings g
                          WHERE g.asset_id = a.asset_id
                            AND g.current_status::text IN ('detected', 'confirmed', 'open', 'regressed')
                            AND g.title ~* {GUESS_TITLE_SQL})
            THEN {_worst_known_at("now()")}
            ELSE a.current_risk::text END AS rating_now,
       EXISTS (SELECT 1 FROM public.findings f0 WHERE f0.asset_id = a.asset_id) AS ever_found,
       {_worst_known_at("%(t)s")} AS rating_then
  FROM public.assets a
 WHERE a.ownership = 'owned'
   AND a.discovery_status = 'confirmed_live'
 ORDER BY a.asset_id
"""

# KB 12 job 4 (push B): which names are one site, from the evidence (site_members through
# v_site_of, migration 20261025b). Only the names that move: every other asset is its own site.
SQL_SITE_MAP = """
SELECT asset_id, site_asset_id
  FROM public.v_site_of
 WHERE asset_id <> site_asset_id
 ORDER BY asset_id
"""


def _read_site_map(conn):
    """[(asset_id, site_asset_id)] from v_site_of, or None when it cannot be read (the view
    missing before migration 20261025b, or any error): None keeps the digest's old name
    rule, so a failed read never un-merges a site."""
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_SITE_MAP)
                return c2.fetchall()
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  site map read failed ({exc!r}) — sites fold by the old name rule")
        return None


# Certificates about to expire: the newest open "TLS certificate expiring soon — expires
# < N days (k)" per host. The digest works out today's days-left from k and when the
# check last looked. ⛔ ONLY WHILE THE LATEST DEEP SCAN STILL SEES IT: the certificate
# check runs in the deep scan (testssl), and a renewed certificate leaves its old warning
# open — commandcompanies.com's "< 30 days (28)" was last seen 2026-09-22 and four deep
# scans since (Oct 3, 10, 14, 22) never repeated it; the first render of this digest
# called it "expired". A deep scan finished after the warning's last sighting retires it
# here (10 minutes of slack: the observing scan finishes when it writes the finding).
SQL_CERTS_EXPIRING = """
SELECT DISTINCT ON (f.asset_id) f.asset_id, f.title, f.last_observed_at,
       c.not_after, c.not_before, c.name, c.fingerprint
  FROM public.findings f
  JOIN public.assets a ON a.asset_id = f.asset_id
  LEFT JOIN LATERAL (
       -- the newest deep scan that recorded an end date. A host answering on two addresses
       -- lists its certificate once per address: the soonest end date counts.
       SELECT min(e->>'finding') FILTER (WHERE e->>'id' = 'cert_notAfter')          AS not_after,
              min(e->>'finding') FILTER (WHERE e->>'id' = 'cert_notBefore')         AS not_before,
              min(e->>'finding') FILTER (WHERE e->>'id' = 'cert_commonName')        AS name,
              min(e->>'finding') FILTER (WHERE e->>'id' = 'cert_fingerprintSHA256') AS fingerprint
         FROM public.scan_run r2
         JOIN public.scan_run_artifacts a2 ON a2.scan_run_id = r2.scan_run_id
        CROSS JOIN LATERAL jsonb_array_elements(
              CASE WHEN jsonb_typeof(a2.content_jsonb) = 'array' THEN a2.content_jsonb ELSE '[]'::jsonb END) e
        WHERE r2.asset_id = f.asset_id
          AND a2.tool_name = 'testssl.sh'
        GROUP BY r2.scan_run_id, r2.completed_at
       HAVING count(*) FILTER (WHERE e->>'id' = 'cert_notAfter') > 0
        ORDER BY r2.completed_at DESC NULLS LAST
        LIMIT 1) c ON true
 WHERE a.ownership = 'owned'
   AND a.discovery_status = 'confirmed_live'
   AND f.current_status::text IN ('detected', 'confirmed', 'open', 'regressed')
   AND position('TLS certificate expiring soon' in f.title) = 1
   AND f.last_observed_at IS NOT NULL
   AND NOT EXISTS (
         SELECT 1 FROM public.scan_run r
          WHERE r.asset_id = f.asset_id
            AND r.intensity::text = 'heavy'
            AND r.status::text IN ('complete', 'degraded')
            AND r.completed_at > f.last_observed_at + interval '10 minutes')
 ORDER BY f.asset_id, f.last_observed_at DESC
"""

# Each listed host's previous finished deep scan before the window — for "its first deep
# scan since Jul 23" (the 10-22 question: why do long-scanned boxes have "new" findings).
SQL_PREV_DEEP_SCANS = """
SELECT ids.asset_id,
       (SELECT max(r.completed_at)
          FROM public.scan_run r
         WHERE r.asset_id = ids.asset_id
           AND r.intensity::text = 'heavy'
           AND r.status::text IN ('complete', 'degraded')
           AND r.completed_at < %s) AS prev_deep
  FROM unnest(%s::text[]) AS ids(asset_id)
"""

# Each listed finding's remediation (the fix line when no plain-words family covers it), its
# description and CVEs (a WordPress plugin advisory is judged against its own affected range
# and its risk is read from it — digest_words.advisory), and its three page sections with
# who wrote them (own_words: a finding the scanner worded itself says those words here too).
SQL_FINDING_HINTS = """
SELECT finding_id, remediation, description, cve, description_synth, description_source, impact
  FROM public.findings WHERE finding_id = ANY(%s::text[])
"""


# What was already open on these hosts when the window began (2027-01-02): a minor problem that
# was there then is not news, whatever id the scanner filed it under this time. One that was
# fixed and came back is not in here: its old row is closed.
SQL_OPEN_BEFORE = """
SELECT asset_id, title
  FROM public.findings
 WHERE asset_id = ANY(%s::text[])
   AND first_detected_at <= %s
   AND severity::text <> 'INFO'
   AND current_status::text IN ('detected', 'confirmed', 'open', 'regressed')
"""


def hints_and_details(rows) -> tuple[dict, dict]:
    """SQL_FINDING_HINTS rows -> ({id: remediation}, {id: (description, [cve])})."""
    hints, details = {}, {}
    for r in rows or []:
        hints[r[0]] = r[1]
        details[r[0]] = (r[2] if len(r) > 2 else "", list(r[3] or []) if len(r) > 3 else [])
    return hints, details


# The longest "what it means" and fix a card carries in a finding's own words. Longer text
# is a page, not a card: that finding keeps its family's stock words.
OWN_WORDS_MAX = (400, 200)


def own_words(rows) -> dict:
    """SQL_FINDING_HINTS rows -> {finding_id: (what, fix)} for the findings whose three page
    sections the scanner wrote itself, in code: description_source 'scanner' with "what is
    this", the flaws section and the fix all filled. That is the test the AI description
    job (scanner_wrote_all_three) and the finding page use; a parser's row has no sections,
    and a person's rejection empties them. Today it is a sign-in's out-of-date finding
    (scanner/signin_flaws.py), in wording Howie approved 2026-11-12. The daily email and
    #on-call say those two sentences, not the family's stock ones (Howie 2026-11-12 18:40:
    "b"). Each is one line; anything longer than OWN_WORDS_MAX is left out. PURE."""
    out = {}
    for r in rows or []:
        if len(r) < 7 or r[5] != "scanner":
            continue
        if not all(isinstance(t, str) and t.strip() for t in (r[4], r[1], r[6])):
            continue
        what, fix = " ".join(r[4].split()), " ".join(r[1].split())
        if len(what) > OWN_WORDS_MAX[0] or len(fix) > OWN_WORDS_MAX[1]:
            continue
        out[r[0]] = (what, fix)
    return out

# KB 12 job 3l slice 2 — the weekly's day columns: finished scans of owned hosts per
# local day and intensity (deep = heavy; quick = light and medium).
SQL_WEEK_SCANS = """
SELECT (r.completed_at AT TIME ZONE %(tz)s)::date AS day, r.intensity::text, count(*)
  FROM public.scan_run r
  JOIN public.assets a ON a.asset_id = r.asset_id
 WHERE a.ownership = 'owned'
   AND r.status::text IN ('complete', 'degraded')
   AND r.completed_at >= %(s)s
   AND r.completed_at <  %(e)s
 GROUP BY 1, 2
"""

# The weekly's "This week, do": every open serious problem, from v_fleet_open_reps — the
# portal dashboard's rule (one row per problem, apex + www as one site, closed statuses
# out), the same view the footer's "open right now" counts read (SQL_OPEN_POSTURE). Not
# v_open_findings_dedup: that view keeps closed rows (its status is "detected" only when
# a member is open) — the first draft of this query listed five false positives.
SQL_OPEN_SERIOUS = """
SELECT f.finding_id, r.scope_id, f.title, f.severity::text, f.current_status::text,
       f.source::text, f.last_observed_at, f.description, f.cve, f.first_detected_at
  FROM public.v_fleet_open_reps r
 CROSS JOIN LATERAL unnest(r.member_finding_ids) AS m(fid)
  JOIN public.findings f ON f.finding_id = m.fid
 WHERE r.severity::text IN ('CRITICAL', 'HIGH', 'MODERATE-HIGH')
   AND f.severity::text IN ('CRITICAL', 'HIGH', 'MODERATE-HIGH')
 ORDER BY CASE f.severity::text WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 ELSE 3 END,
          r.scope_id, f.finding_id
"""

# Job 3r — the weekly's "Overdue": OUT-OF-DATE findings (a version we saw, older than the fix
# for a published flaw: WordPress advisories, JavaScript library advisories, the advisory
# watch's out-of-date rows, a hand assessment's outdated plugin) on the MODERATE rung, first
# seen more than 30 days ago and still open. Same set as the dashboard (members of
# v_fleet_open_reps); digest_words.is_out_of_date picks the out-of-date ones by identity and
# title (the heavy writer stores no tags), so this reads only the sources that write them.
SQL_OPEN_OUT_OF_DATE = """
SELECT f.finding_id, r.scope_id, f.title, f.severity::text, f.current_status::text,
       f.source::text, f.first_detected_at, f.description, f.cve
  FROM public.v_fleet_open_reps r
 CROSS JOIN LATERAL unnest(r.member_finding_ids) AS m(fid)
  JOIN public.findings f ON f.finding_id = m.fid
 WHERE f.severity::text IN ('MODERATE', 'MODERATE-HIGH')
   AND f.source::text IN ('commandsentry_light', 'advisory_watch', 'wpscan', 'manual_named')
   AND f.first_detected_at < now() - interval '30 days'
 ORDER BY f.first_detected_at, r.scope_id, f.finding_id
"""

# Job 3s — the weekly's firewall gaps: open members of v_fleet_open_reps whose identity is a
# heavy-scan WAF finding (no firewall in front, not blocking, partial), MODERATE or worse.
# SQL_OPEN_SERIOUS leaves the MODERATE ones out; the weekly tells each once, then reminds.
# Same 10 columns as SQL_OPEN_SERIOUS (first_detected_at last). No parameters.
SQL_OPEN_FIREWALL_GAPS = """
SELECT f.finding_id, r.scope_id, f.title, f.severity::text, f.current_status::text,
       f.source::text, f.last_observed_at, f.description, f.cve, f.first_detected_at
  FROM public.v_fleet_open_reps r
 CROSS JOIN LATERAL unnest(r.member_finding_ids) AS m(fid)
  JOIN public.findings f ON f.finding_id = m.fid
 WHERE position(':commandsentry_heavy:waf-' in f.finding_id) > 0
   AND f.severity::text IN ('CRITICAL', 'HIGH', 'MODERATE-HIGH', 'MODERATE')
 ORDER BY f.first_detected_at, r.scope_id, f.finding_id
"""

# Job 3s (plan v3 Design 6) — firewall case 1 when the fleet has at least one CONFIRMED web
# firewall (Howie, D1: "it's all the same companies"). Read fails → treated as case 1.
SQL_FLEET_HAS_WAF = """
SELECT EXISTS (SELECT 1 FROM public.assets
                WHERE device_class::text = 'waf' AND device_class_confidence::text = 'confirmed')
"""

# Job 3s — the record of what was told (migration 20261023c, public.digest_told).
SQL_TOLD_READ = """
SELECT finding_id, first_told_at, last_full_at, last_full_severity, last_full_in,
       reminders, closed_seen_at
  FROM public.digest_told
"""

# Every non-dry, non-preview run, sent or not: a told finding that is closed now is marked
# seen-closed (once per telling), so its return is a CAME BACK card. The four open statuses
# are the ones v_fleet_open_reps admits.
SQL_TOLD_MARK_CLOSED = """
UPDATE public.digest_told t
   SET closed_seen_at = now(), updated_at = now()
  FROM public.findings f
 WHERE f.finding_id = t.finding_id
   AND f.current_status::text NOT IN ('detected', 'confirmed', 'open', 'regressed')
   AND (t.closed_seen_at IS NULL OR t.closed_seen_at <= t.last_full_at)
"""

# After a send that worked, one row per finding behind a card rendered in full. A finding
# told again keeps its first_told_at; `reminders` counts the full tellings after the first.
SQL_TOLD_RECORD = """
INSERT INTO public.digest_told AS t
       (finding_id, first_told_at, last_full_at, last_full_severity, last_full_in, reminders, updated_at)
VALUES (%s, now(), now(), %s, %s, 0, now())
ON CONFLICT (finding_id) DO UPDATE
   SET last_full_at = now(), last_full_severity = EXCLUDED.last_full_severity,
       last_full_in = EXCLUDED.last_full_in, reminders = t.reminders + 1, updated_at = now()
"""

SQL_INSERT_RUN_START = """
INSERT INTO meta_alerter_runs (alerter_name, window_start, window_end, status)
VALUES (%s, %s, %s, 'started')
RETURNING id
"""

SQL_FINALIZE_RUN = """
UPDATE meta_alerter_runs
   SET finished_at   = now(),
       new_confirmed = %s,
       new_regressed = %s,
       new_high_risk = %s,
       email_sent    = %s,
       status        = %s,
       error_message = %s,
       reported_high_risk_assets = %s
 WHERE id = %s
"""


# ---------------------------------------------------------------------------
# Email rendering
# ---------------------------------------------------------------------------

SEV_COLOR = {
    "CRITICAL":      "#a51c30",
    "HIGH":          "#dc3545",
    "MODERATE-HIGH": "#fd7e14",
    "MODERATE":      "#ffc107",
    "LOW":           "#6c757d",
    "INFO":          "#9ca3af",
}


def _sev_pill(sev: str) -> str:
    color = SEV_COLOR.get(sev, "#6c757d")
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:'
        f'10px;background:{color};color:white;font-size:11px;font-weight:600;'
        f'letter-spacing:0.4px;">{escape(sev)}</span>'
    )


# Note 307 — INFO is inventory (headers seen, technologies seen, paths that
# exist), not a problem. The headline counts problems; inventory gets its own
# number so it is neither hidden nor mistaken for risk. Element 3 of every
# finding row is severity (SQL_NEW_FINDINGS_IN_WINDOW, SQL_NEW_CONFIRMED,
# SQL_REGRESSED, SQL_FIXED_IN_WINDOW all select it fourth).
def split_problems_inventory(rows: list[tuple]) -> tuple[list[tuple], list[tuple]]:
    problems = [r for r in rows if (r[3] if len(r) > 3 else None) != "INFO"]
    inventory = [r for r in rows if (r[3] if len(r) > 3 else None) == "INFO"]
    return problems, inventory


def posture_from_rows(rows: list[tuple]) -> dict:
    """SQL_OPEN_POSTURE rows (severity, open_now, stale_30d) -> the digest's baseline dict.

    Every key is present even when a severity has no row, so the renderers never KeyError
    on a quiet fleet. problems_* exclude INFO; info_* is inventory on its own."""
    by = {str(sev): (int(n or 0), int(st or 0)) for sev, n, st in rows}
    get = lambda k: by.get(k, (0, 0))  # noqa: E731
    out = {
        "critical_open": get("CRITICAL")[0],
        "high_open":     get("HIGH")[0],
        "mod_high_open": get("MODERATE-HIGH")[0],
        "moderate_open": get("MODERATE")[0],
        "low_open":      get("LOW")[0],
        "info_open":     get("INFO")[0],
    }
    out["problems_open"] = (out["critical_open"] + out["high_open"] + out["mod_high_open"]
                            + out["moderate_open"] + out["low_open"])
    out["problems_stale_30d"] = sum(get(k)[1] for k in ("CRITICAL", "HIGH", "MODERATE-HIGH", "MODERATE", "LOW"))
    out["info_stale_30d"] = get("INFO")[1]
    return out


def _count_overlap(new_findings, confirmed, regressed) -> int:
    """How many findings appear in BOTH the creation count and the transition count.

    ⛔ THE TWO NUMBERS ARE NOT ADDABLE, and the overlap is large — not a corner
    case. A finding is created 'detected'; if it is re-observed and settles to
    'confirmed' before the window closes, it is BOTH new AND a status change,
    and it is counted once in each. Measured over the most recent 1000
    v_alerter_changes rows (2026-09-14): 254 of 570 transition events — 44.6% —
    fired within 24h of their finding's creation, i.e. inside one typical
    digest window.

    A reader who adds "N new + M status changes" therefore over-counts by
    roughly the size of this intersection. Rather than disclaim that vaguely,
    the digest states the intersection, so the arithmetic is reconcilable:
    distinct findings touched = N + M - overlap.

    Element 0 of every row is finding_id (SQL_NEW_FINDINGS_IN_WINDOW,
    SQL_NEW_CONFIRMED and SQL_REGRESSED all select it first). Guarded so a
    future column reorder degrades to 0 rather than to a wrong number.
    """
    try:
        created = {r[0] for r in new_findings}
        changed = {r[0] for r in confirmed} | {r[0] for r in regressed}
    except (IndexError, TypeError):
        return 0
    return len(created & changed)


# ══ 152 PUSH 2 — THE RENDER HALF (P1-P5 + D-031). Relay 304 ══════════════════
# Howie's words on digest #130: "formatting is kind of crappy". Every finding was
# real and every count was true — and bcbsma appeared SIXTEEN TIMES because the
# table repeated the asset on every row. These helpers are PURE so the layout is
# testable without matching HTML strings: the bug in a digest is almost never a
# broken tag, it is a decision about what to group, merge, collapse or say.

_SEV_ORDER = {"CRITICAL": 1, "HIGH": 2, "MODERATE-HIGH": 3,
              "MODERATE": 4, "LOW": 5, "INFO": 6}

# D-031: what produced this finding, in words a reader can act on. `source` is the
# finding's own enum — never guessed from the title.
_TIER_LABEL = {
    "light": "light scan", "medium": "medium scan", "heavy": "deep scan",
    "asm": "discovery", "importer": "discovery",
}


def scan_tier_label(source: str | None) -> str:
    """D-031: the tier that produced a finding, in English.

    ⚠ READ FROM `source`, NEVER INFERRED FROM THE TITLE. A title is prose; the
    source column is the fact. Unknown sources render as the raw value rather than
    a guess — "unknown" in a digest is information, an invented tier is not."""
    if not source:
        return "unknown tier"
    key = str(source).strip().lower()
    for prefix, label in _TIER_LABEL.items():
        if key == prefix or key.startswith(prefix + "_") or key.startswith(prefix + "-"):
            return label
        # The scanners' own finding_source_t values: commandsentry_light /
        # commandsentry_medium / commandsentry_heavy. Until note 307 these
        # rendered raw ("commandsentry_medium") because only the prefix form
        # was known.
        if key.endswith("_" + prefix):
            return label
    return key


# P3: two tools, one fact. naabu says the port is open; fingerprintx names the
# service on it. They are one sentence about the host, rendered as two rows since
# the digest existed.
# ⛔ RENDER-SIDE ONLY. `finding_id` embeds the tool and is load-bearing for
# identity, dedupe and close-out — a parser-level merge would change what a
# finding IS. 4.7's instruction, and the reason this lives here and not there.
_PORT_FINDING_RE = re.compile(r"^(?:open-port|service)-(\d{1,5})(?:-(tcp|udp))?$",
                              re.IGNORECASE)


def _port_of(check_name: str | None) -> str | None:
    m = _PORT_FINDING_RE.match((check_name or "").strip())
    return m.group(1) if m else None


def merge_service_inventory(rows: list[tuple], check_names: dict | None = None) -> list[tuple]:
    """P3 — collapse per-port rows into ONE service-inventory row per asset.

    Input rows are (finding_id, asset_id, title, severity, status, source, first_seen).
    `check_names` maps finding_id -> check_name when the caller has it; without it
    the port is read from the title, which is the shape the digest already renders.

    ⚠ The merged row keeps the WORST severity of its inputs and the FIRST finding_id,
    so the link still lands somewhere true. Nothing is dropped silently: the count in
    the title says how many rows became one."""
    out, ports = [], {}
    for r in rows:
        fid, asset = r[0], r[1]
        name = (check_names or {}).get(fid) or ""
        port = _port_of(name) or _port_of(_check_name_from_title(r[2]))
        if port is None:
            out.append(r)
            continue
        slot = ports.setdefault(asset, {"ports": set(), "rows": [], "first": r})
        slot["ports"].add(port)
        slot["rows"].append(r)
    for asset, slot in ports.items():
        rs = slot["rows"]
        worst = min((r[3] for r in rs), key=lambda s: _SEV_ORDER.get(s, 9))
        listed = ", ".join(f"{p}/tcp" for p in sorted(slot["ports"], key=int))
        first = slot["first"]
        out.append((first[0], asset,
                    f"Service inventory: {listed}  ({len(rs)} rows merged)",
                    worst, first[4], first[5], first[6]))
    return out


def _check_name_from_title(title: str | None) -> str:
    """The digest renders titles, not check names. `open-port-53` appears in the
    title for these rows; this pulls it back out without guessing at anything else."""
    m = re.search(r"\b((?:open-port|service)-\d{1,5}(?:-(?:tcp|udp))?)\b", title or "")
    return m.group(1) if m else ""


def split_info(rows: list[tuple]) -> tuple[list[tuple], list[tuple]]:
    """P4 — (shown in full, collapsed to one line). INFO is inventory: worth keeping,
    not worth a row each. ⚠ The SUBJECT COUNT STILL COUNTS THEM (152) — collapsing a
    row in the body must never change the number in the header, or the digest starts
    disagreeing with itself."""
    full = [r for r in rows if (r[3] or "").upper() != "INFO"]
    info = [r for r in rows if (r[3] or "").upper() == "INFO"]
    return full, info


def group_by_asset(rows: list[tuple]) -> list[tuple]:
    """P1 — [(asset_id, worst_severity, [rows])], worst asset first, findings inside
    each asset worst first. One asset header instead of sixteen repetitions."""
    by: dict = {}
    for r in rows:
        by.setdefault(r[1], []).append(r)
    blocks = []
    for asset, rs in by.items():
        rs = sorted(rs, key=lambda r: (_SEV_ORDER.get((r[3] or "").upper(), 9), r[2] or ""))
        blocks.append((asset, (rs[0][3] or "").upper(), rs))
    blocks.sort(key=lambda b: (_SEV_ORDER.get(b[1], 9), b[0]))
    return blocks


def vendor_product_label(vendor: str | None, product: str | None) -> str:
    """Vendor + product, without saying the vendor twice.

    ⛔ THE DIGEST HAS PRINTED "Google Cloud Google Cloud Armor" SINCE D-031
    (relay 346). The join was `f"{vendor + ' ' if vendor else ''}{product}"`,
    which is right whenever the product name does not already begin with the
    vendor name — and wrong whenever it does:

        Google Cloud  + Google Cloud Armor  -> "Google Cloud Google Cloud Armor"
        Cloudflare    + Cloudflare          -> "Cloudflare Cloudflare"
        Fortinet      + FortiWeb            -> "Fortinet FortiWeb"          fine

    ⚠ IT WAS PRODEX-ONLY, AND THAT IS WHY THREE WEEKS OF DIGESTS DID NOT SHOW
    IT. Command's estate is Fortinet/FortiWeb, which reads correctly; Prodex is
    Google Cloud Armor. The digest reads were Command-heavy, so the string was
    wrong on an instance nobody was reading closely. Rule 9 step 3 on the
    PORTAL — the same construction, inherited faithfully — is what surfaced it.

    The rule: if the product already names the vendor, the vendor is noise.

    ⛔ The portal carries the identical rule in JS (vendorProductLabel), and
    both are pinned to the SAME fixtures — the real Prodex row among them — so
    the digest string and the chip cannot drift apart silently.
    """
    v = (vendor or "").strip()
    p = (product or "").strip()
    if not p:
        return v
    if not v:
        return p
    # Case-insensitive: the registry is not consistent about capitalisation and
    # a case difference is not a second vendor.
    return p if p.lower().startswith(v.lower()) else f"{v} {p}"


def asset_class_line(asset_id: str, classes: dict | None) -> str:
    """D-031 — the asset's device class, confidence and vendor PRODUCT.

    ⚠ SOURCE STATED, because it is the dry-run table until `--write` flips it onto
    `assets`: the line says "(dry-run classification)" rather than implying the label
    is live. ⚠ An asset with no classification gets NO CLASS — not "unknown", which
    would read as a verdict we never made."""
    row = (classes or {}).get(asset_id)
    if not row:
        return ""
    cls = row.get("device_class")
    if not cls:
        return ""
    conf = row.get("confidence") or "unknown confidence"
    product = (row.get("vendor_product") or {}).get("product")
    vendor = (row.get("vendor_product") or {}).get("vendor")
    bits = [f"{cls}/{conf}"]
    if product:
        bits.append(vendor_product_label(vendor, product))
    return "  ·  ".join(bits) + "  (dry-run classification)"


# P5 / D-031: "new" means DISCOVERED IN THIS WINDOW, not "new to you". Howie ran
# assets for weeks that the digest still called new.
NEW_ASSETS_HEADING = "Assets discovered in this window"


def enforcement_words(blocked: bool, prev_blocked) -> tuple[str, str]:
    """PURE. The verdict words for one enforcement flip and their colour.
    blocked=True  -> "BLOCKED" (green): a device in front is denying attack payloads.
    blocked=False -> "PASSED THROUGH" (red): they reached the application; the
                     'No enforcing WAF' finding (MODERATE since 3b) carries the detail.
    prev_blocked is None on a first measurement (only a first BLOCK is reported)."""
    if blocked:
        return ("BLOCKED" if prev_blocked is None else "NOW BLOCKED"), "#1a7f37"
    return "NOW PASSING THROUGH", "#b42318"



def _ago(hours) -> str:
    """'3 hours ago' / '2 days ago' / '20 days ago' for a float of hours."""
    if hours is None:
        return "?"
    h = float(hours)
    if h < 1.5:
        return "about an hour ago"
    if h < 48:
        return f"{int(round(h))} hours ago"
    return f"{int(round(h / 24))} days ago"


def _day(dt) -> str:
    """'Oct 9' — a reader's date, not a log timestamp."""
    return f"{dt:%b} {dt.day}"


def stale_row_words(r) -> tuple[str, str, str]:
    """320 (2026-10-15) — one row of "we may have lost sight of these", in words a reader
    does not have to decode.

    Howie, on the shipped 'disc=2026-09-25 12:23 UTC (479.7h) deep=…' line: "I, as the
    main creator of this with you, am completely confused" — and he wants the people who
    read these mails not to be. So no clock names (discovery / probe / deep scan), no
    column names, no hours-with-decimals: when we last saw it, when we last fully scanned
    it. Returns (asset_id, seen_sentence, scan_sentence). The red/`!` marking is the
    renderer's. Accepts the 10-tuple from SQL_STALE_LIVE_ASSETS (321) and the older 9- and
    8-tuples. seen_via (which of our two checks saw it last) stays in the row for us; the
    reader does not need it.

    321 (2026-10-16): the scan date is a real full scan (scan_run), and a host we skip on
    purpose (not a website: the nameservers) says so instead of showing a date or being
    called behind.
    """
    aid, lo, ls, hrs_disc, hrs_deep, disc_stale, never_ds, deep_ds = r[:8]
    skipped = bool(r[9]) if len(r) > 9 else False
    alive = r[10] if len(r) > 10 else None
    seen = "never seen by our checks" if lo is None else f"last seen {_day(lo)} ({_ago(hrs_disc)})"
    if skipped:
        scan = "not given full scans on purpose: it isn't a website"
    elif never_ds:
        scan = "never had a full scan"
    elif ls is None:
        scan = "first full scan not due yet"
    else:
        scan = f"last full scan {_day(ls)} ({_ago(hrs_deep)})"
    # 4x: no answer to Sentry's checks for a month or more before Sentry last saw it named:
    # say so, it is not news. Sentry's words, not a claim about the host: on 11-05 ns02's
    # address answered a DNS question while Sentry's own check had had nothing since Jul 24.
    # It leads the second half, so the renderer's ", overdue" stays on the sighting it marks.
    # 30 days exactly counts (code review 10:17, minor 3: "a month or more" means >=).
    if alive is not None and lo is not None and lo - alive >= timedelta(days=30):
        scan = f"Sentry's checks have had no answer from it since {_day(alive)}; {scan}"
    return aid, seen, scan


STALE_INTRO = ("Sentry looks for every host it knows about every 6 hours, and gives each website "
               "a full scan about once a week. Below: what has fallen behind on that. "
               "A gap in our own checking, not a problem found on the hosts.")


def _span(hours) -> str:
    """24 -> 'a day', 168 -> '7 days', 9 -> '9 hours'."""
    h = int(hours)
    if h == 24:
        return "a day"
    return f"{h // 24} days" if h % 24 == 0 else f"{h} hours"


def stale_overdue_note(discovery_stale_hours, deepscan_stale_hours) -> str:
    """What the red / '!' marks, in words."""
    return (f"not seen in {_span(discovery_stale_hours)}, no full scan in "
            f"{_span(deepscan_stale_hours)}, or never")


def _digest_model(*, window_start, window_end, new_findings, confirmed, regressed,
                  high_risk, new_assets, dark_assets, stale_assets, canary_violations,
                  baseline, came_back=None, fixed=None, enforcement_flips=None,
                  unrecognized_pages=None, sites=None, certs=None, prev_deep=None,
                  hints=None, brand=None, discovery_stale_hours=24,
                  deepscan_stale_hours=192, details=None, told=None,
                  not_responding=None, reach_checks=None, quiet_where=None,
                  gaps_to_approver=False, port_notices=None, own=None,
                  plain=None, open_before=None) -> dict:
    """KB 12 job 3l — every part of the old email, sorted into Do today / Worth a ticket /
    Off your plate by digest_daily.build_model. The stale-host wording stays this file's
    (stale_row_words, note 320)."""
    return _dd.build_model(
        window_start=window_start, window_end=window_end, new_findings=new_findings,
        confirmed=confirmed, regressed=regressed, high_risk=high_risk,
        new_assets=new_assets, dark_assets=dark_assets, stale_assets=stale_assets,
        canary_violations=canary_violations, baseline=baseline, came_back=came_back,
        fixed=fixed, enforcement_flips=enforcement_flips,
        unrecognized_pages=unrecognized_pages, sites=sites, certs=certs,
        prev_deep=prev_deep, hints=hints, brand=brand if brand is not None else _dd.load_brand(),
        stale_words=stale_row_words, stale_intro=STALE_INTRO,
        stale_note=stale_overdue_note(discovery_stale_hours, deepscan_stale_hours),
        details=details, told=told, not_responding=not_responding,
        reach_checks=reach_checks, quiet_where=quiet_where, gaps_to_approver=gaps_to_approver,
        port_notices=port_notices, own=own, plain=plain, open_before=open_before,
    )


def ours_notes(items) -> list[str]:
    """Job 4x: Sentry's own gaps, whole, for the approver's strip only: each card's title and
    explanation, every line, and its note, one string per row of the strip. Code review
    2026-11-05 10:17, must-fix 1: the first cut (the voice path's words since 10-25) kept the
    title and three lines, so the explanation, the note and any fourth host never reached
    Howie, though the plan says his box keeps them. PURE."""
    out = []
    for so in items or []:
        body = (so.get("body") or "").strip()
        out.append("Sentry's own, for you only: " + (so.get("title") or "") + (". " + body if body else ""))
        out += ["- " + str(ln) for ln in so.get("lines") or []]
        if so.get("note"):
            out.append(so["note"])
    return out


def render_html(
    *,
    window_start: datetime,
    window_end: datetime,
    new_findings: list[tuple],
    confirmed: list[tuple],
    regressed: list[tuple],
    high_risk: list[tuple],
    new_assets: list[tuple],
    dark_assets: list[tuple],
    stale_assets: list[tuple],
    canary_violations: list[tuple],
    discovery_stale_hours: int,
    deepscan_stale_hours: int,
    baseline: dict,
    dashboard_url: str,
    product_name: str,
    device_classes: dict | None = None,
    came_back: list[tuple] | None = None,
    fixed: list[tuple] | None = None,
    enforcement_flips: list[tuple] | None = None,
    unrecognized_pages: list[tuple] | None = None,
    sites: list[tuple] | None = None,
    certs: list[tuple] | None = None,
    prev_deep: dict | None = None,
    hints: dict | None = None,
    brand: dict | None = None,
    not_responding: list[tuple] | None = None,
) -> str:
    """The daily digest as a to-do list (KB 12 job 3l, design D). Howie, 2026-10-22:
    "This entire email needs to be simplified and redesigned" … "Let's have it be
    colorful." Every part of the old email has a home (plan 2026-10-22 1530, D1); the
    layout lives in digest_daily.py. `dashboard_url` is the portal link (main passes
    ALERTER_PORTAL_URL, note 307)."""
    model = _digest_model(
        window_start=window_start, window_end=window_end, new_findings=new_findings,
        confirmed=confirmed, regressed=regressed, high_risk=high_risk,
        new_assets=new_assets, dark_assets=dark_assets, stale_assets=stale_assets,
        canary_violations=canary_violations, baseline=baseline, came_back=came_back,
        fixed=fixed, enforcement_flips=enforcement_flips,
        unrecognized_pages=unrecognized_pages, sites=sites, certs=certs,
        prev_deep=prev_deep, hints=hints, brand=brand,
        discovery_stale_hours=discovery_stale_hours, deepscan_stale_hours=deepscan_stale_hours,
        not_responding=not_responding)
    return _dd.render_html(model, portal_url=dashboard_url, product_name=product_name)


def render_text(
    *,
    window_start: datetime,
    window_end: datetime,
    new_findings: list[tuple],
    confirmed: list[tuple],
    regressed: list[tuple],
    high_risk: list[tuple],
    new_assets: list[tuple],
    dark_assets: list[tuple],
    stale_assets: list[tuple],
    canary_violations: list[tuple],
    discovery_stale_hours: int,
    deepscan_stale_hours: int,
    baseline: dict,
    product_name: str,
    device_classes: dict | None = None,
    came_back: list[tuple] | None = None,
    fixed: list[tuple] | None = None,
    enforcement_flips: list[tuple] | None = None,
    unrecognized_pages: list[tuple] | None = None,
    sites: list[tuple] | None = None,
    certs: list[tuple] | None = None,
    prev_deep: dict | None = None,
    hints: dict | None = None,
    brand: dict | None = None,
    portal_url: str = "",
    not_responding: list[tuple] | None = None,
) -> str:
    """Plain-text twin of render_html: the same buckets, finding ids kept (plain text is
    what gets grepped and pasted into a ticket, note 152 P2)."""
    model = _digest_model(
        window_start=window_start, window_end=window_end, new_findings=new_findings,
        confirmed=confirmed, regressed=regressed, high_risk=high_risk,
        new_assets=new_assets, dark_assets=dark_assets, stale_assets=stale_assets,
        canary_violations=canary_violations, baseline=baseline, came_back=came_back,
        fixed=fixed, enforcement_flips=enforcement_flips,
        unrecognized_pages=unrecognized_pages, sites=sites, certs=certs,
        prev_deep=prev_deep, hints=hints, brand=brand,
        discovery_stale_hours=discovery_stale_hours, deepscan_stale_hours=deepscan_stale_hours,
        not_responding=not_responding)
    return _dd.render_text(model, portal_url=portal_url, product_name=product_name)


# ---------------------------------------------------------------------------
# SendGrid
# ---------------------------------------------------------------------------
#
# MIGRATED 2026-05-28 from Resend (Decision D-031). See Obsidian
# COMMANDsentry note 47 for the verification record + rationale. Same
# shape as the prior Resend function so the call site needs minimal edits.

def send_via_sendgrid(
    *,
    api_key: str,
    from_addr: str,
    from_name: str,
    to_addrs: list[str],
    subject: str,
    html: str,
    text: str,
    inline_images: list | None = None,
) -> dict:
    """Delegates to scripts/common/mailer.py — provider chosen by MAIL_PROVIDER
    (4.7 M1, Obsidian 164).

    Name kept for the call site's sake; this is no longer SendGrid-specific.
    It was, hardcoded, in BOTH repos — which is why Prodex (iCloud SMTP, never
    SendGrid) had no working scanner mail transport at all. `api_key` is now
    ignored; the mailer reads SENDGRID_API_KEY itself when that provider is
    selected. Raises on failure to preserve this function's existing contract.
    """
    ok, detail = _mailer.send_email(
        to_addrs=to_addrs, subject=subject, html=html, text=text,
        from_addr=from_addr, from_name=from_name, inline_images=inline_images,
    )
    if not ok:
        raise RuntimeError(f"mail send failed [{_mailer.describe_config()}]: {detail}")
    return {"id": detail, "status_code": 202}


# ---------------------------------------------------------------------------
# KB 12 job 3l slice 2 — the test send and the weekly
# ---------------------------------------------------------------------------

WEEKLY_NAME_DEFAULT = "weekly_digest"
PREVIEW_HOURS = 24
PREVIEW_PREFIX = "Preview: "


# ---------------------------------------------------------------------------
# 2026-12-03 — ONE MORNING EMAIL A DAY, however many things start this job
# ---------------------------------------------------------------------------
# GitHub's timer skipped the 12:00 UTC digest on Dec 2 and Dec 3 in both repos. The portal's
# tick now starts alerter.yml when today's digest is missing, a second cron backs up the
# first, and GitHub's own run may still come late. --once-a-day is what keeps that to one
# email: it builds nothing if today's digest of this kind was already built (or sent by a
# run that writes no approval row) since 11:00 UTC, and the weekly waits for the daily.
# Three failed builds in a day also count as done: tomorrow's email covers the day.
# Every scheduled run and every run the tick starts passes it; a run by hand does not.
ONCE_A_DAY_START_HOUR_UTC = 11
ONCE_A_DAY_MAX_FAILED = 3

SQL_ONCE_BUILT = """
SELECT count(*) FILTER (WHERE status <> 'failed'), count(*) FILTER (WHERE status = 'failed')
  FROM public.digest_pending
 WHERE kind = %s AND built_at >= %s
"""

SQL_ONCE_SENT_RUNS = """
SELECT count(*) FROM meta_alerter_runs
 WHERE alerter_name = %s AND status = 'success' AND window_end >= %s
"""


def once_a_day_since(now: datetime) -> datetime:
    """The most recent 11:00 UTC at or before `now` (the portal's tick uses the same boundary)."""
    start = now.astimezone(timezone.utc).replace(hour=ONCE_A_DAY_START_HOUR_UTC, minute=0,
                                                 second=0, microsecond=0)
    return start if start <= now else start - timedelta(days=1)


def _once_done(cur, kind: str, name: str, since: datetime) -> bool:
    cur.execute(SQL_ONCE_BUILT, (kind, since))
    built, failed = cur.fetchone()
    cur.execute(SQL_ONCE_SENT_RUNS, (name, since))
    (runs,) = cur.fetchone()
    return bool(built) or bool(runs) or int(failed or 0) >= ONCE_A_DAY_MAX_FAILED


def once_a_day_skip(conn, *, weekly: bool, name: str, daily_name: str,
                    now: datetime) -> str | None:
    """Why this run should build nothing, or None to go ahead.

    A read that fails goes ahead (the old behaviour: one email too many beats none)."""
    since = once_a_day_since(now)
    try:
        with conn.cursor() as cur:
            if weekly and not _once_done(cur, "daily", daily_name, since):
                return "today's daily has not been built yet; the weekly waits for it"
            kind = "weekly" if weekly else "daily"
            if _once_done(cur, kind, name, since):
                return f"today's {kind} was already built (since {since:%Y-%m-%d %H:%M} UTC); nothing to do"
        return None
    except Exception as e:  # noqa: BLE001 — the guard must never stop a digest on its own
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        print(f"::warning::once-a-day check could not read the database ({type(e).__name__}); "
              f"building the digest as before", file=sys.stderr)
        return None


def preview_recipients(to_addrs: list[str], preview_raw: str | None) -> tuple[list[str], str]:
    """Who a test send goes to. Empty ALERTER_PREVIEW_TO -> the instance's own list.
    Otherwise ONLY NARROWING: every address must already be on ALERTER_TO, compared
    case-insensitively — a test send cannot carry one company's posture to an address
    the real digest would not reach. Returns (recipients, refusal); a refusal sends
    nothing."""
    want = [a.strip() for a in (preview_raw or "").split(",") if a.strip()]
    if not want:
        return list(to_addrs), ""
    allowed = {a.lower() for a in to_addrs}
    extra = [a for a in want if a.lower() not in allowed]
    if extra:
        return [], (f"ALERTER_PREVIEW_TO names {', '.join(extra)}, not on ALERTER_TO — "
                    f"a test send may narrow the list, never add to it")
    return want, ""


def preview_subject(subject: str) -> str:
    """'Preview: [COMMANDsentry] Command, Thursday: …' — a test send says so first."""
    return PREVIEW_PREFIX + subject


def _coverage_reads(cur) -> tuple[list, list, int, int]:
    """Watchdog v1 — pipeline health checks (added 2026-06-07), shared by the daily and
    the weekly. Returns (stale_assets, canary_violations, discovery_stale_hours,
    deepscan_stale_hours).

    Two clocks, two thresholds, single alarm if EITHER is stale:
      ALERTER_DISCOVERY_STALE_HOURS (default 24h since 321; was 9h = 6h cron + 3h.
        ns02.sciimage.com, listed by an outside source about 2 passes in 3 and
        sometimes missed twice running, read as "lost sight" at 9h)
      ALERTER_DEEPSCAN_STALE_HOURS  (default 192h = 8 days since 321; the weekly
        sweep rescans just past 7 days, so 168h flagged hosts on schedule)
    Per Howie 2026-06-07: a discovery-only check lets the
    "discovery touched it but no deep scan ever ran" pattern
    slip through silently (insite.sciimage.com — HIGH risk,
    73d since last deep-scan, would have gone invisible after
    the next discovery run touched it)."""
    discovery_stale_hours = int(_env("ALERTER_DISCOVERY_STALE_HOURS", default="24") or "24")
    deepscan_stale_hours  = int(_env("ALERTER_DEEPSCAN_STALE_HOURS",  default="192") or "192")
    targets_yml = _env("ALERTER_TARGETS_YML", default="data/targets.yml") or "data/targets.yml"
    scope_apexes = load_scope_verified_apexes(targets_yml)

    stale_assets = []
    if scope_apexes:
        cur.execute(SQL_STALE_LIVE_ASSETS, {
            "apexes": scope_apexes,
            "disc_h": discovery_stale_hours,
            "deep_h": deepscan_stale_hours,
        })
        stale_assets = cur.fetchall()

    canary_hosts = load_canary_hosts(targets_yml)
    canary_violations = []
    if canary_hosts:
        cur.execute(SQL_CANARY_VIOLATIONS, (canary_hosts,))
        canary_violations = cur.fetchall()
    return stale_assets, canary_violations, discovery_stale_hours, deepscan_stale_hours


def _soft_read(conn, label, sql, params=None):
    """A decoration read in its own savepoint: a failure costs that decoration only,
    never the send."""
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(sql, params)
                return c2.fetchall()
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  {label} read failed ({exc!r}) — digest renders without it")
        return []


def _read_quiet_where(conn, not_responding):
    """SQL_QUIET_WHERE as quiet_where_map, or None when it cannot be read: unlike a
    decoration (_soft_read's []), an empty answer here would let the daily say "none of our
    names point here" without having looked. {} when nobody is silent."""
    ids = sorted({r[0] for r in not_responding or []})
    if not ids:
        return {}
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_QUIET_WHERE, (ids,))
                return quiet_where_map(c2.fetchall())
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  quiet hosts' names read failed ({exc!r}) — each keeps its own line")
        return None


def _read_told(conn):
    """{finding_id: row} from public.digest_told, or None when it cannot be read (the table
    missing before migration 20261023c, or any error): None means today's email, unfiltered."""
    cols = ("finding_id", "first_told_at", "last_full_at", "last_full_severity",
            "last_full_in", "reminders", "closed_seen_at")
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_TOLD_READ)
                return {r[0]: dict(zip(cols, r)) for r in c2.fetchall()}
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  told record read failed ({exc!r}) — digest tells everything, as before 3s")
        return None


def _told_mark_closed(conn) -> int:
    """Mark told findings that are closed now. Own savepoint, then commit; never fatal."""
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_TOLD_MARK_CLOSED)
                n = c2.rowcount
        conn.commit()
        return n if n and n > 0 else 0
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  told record mark-closed failed ({exc!r}) — carrying on")
        return 0


def _told_record(conn, records) -> int:
    """Record (finding_id, severity, where) for every card told in full. Call ONLY after a
    send that worked, never on a test send or a dry run. Own savepoint; never fatal."""
    if not records:
        return 0
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.executemany(SQL_TOLD_RECORD, [(f, sev or "", where) for f, sev, where in records])
        conn.commit()
        return len(records)
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  told record write failed ({exc!r}) — these will be told again next time")
        return 0


def _read_slack_told(conn):
    """{finding_id: row} from public.slack_told, or None when it cannot be read (the table
    missing before migration 20261027a): None means everything is untold."""
    cols = ("finding_id", "first_told_at", "last_full_at", "reminders", "closed_seen_at")
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_SLACK_TOLD_READ)
                return {r[0]: dict(zip(cols, r)) for r in c2.fetchall()}
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  slack record read failed ({exc!r}) — the nudge treats everything as untold")
        return None


def _slack_told_mark_closed(conn) -> int:
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.execute(SQL_SLACK_TOLD_MARK_CLOSED)
                n = c2.rowcount
        conn.commit()
        return n if n and n > 0 else 0
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  slack record mark-closed failed ({exc!r}) — carrying on")
        return 0


def _slack_told_record(conn, records) -> int:
    """(finding_id, severity) for every nudge member in a post that worked. Never fatal."""
    if not records:
        return 0
    try:
        with conn.transaction():
            with conn.cursor() as c2:
                c2.executemany(SQL_SLACK_TOLD_RECORD, [(f,) for f, *_rest in records])
        conn.commit()
        return len(records)
    except Exception as exc:                       # pragma: no cover - live only
        print(f"  slack record write failed ({exc!r}) — these will be nudged again")
        return 0


def _post_slack(webhook: str, payload: dict, *, post=None) -> tuple[bool, str]:
    """ONE POST to the incoming webhook. (ok, note): the note is a fixed message plus the HTTP
    status only, never an exception's text (which can carry the URL: plan v2 M4)."""
    if not webhook:
        return False, "no webhook set"
    body = json.dumps(payload).encode("utf-8")
    try:
        if post is not None:
            code = int(post(webhook, body))
        else:
            req = urllib.request.Request(webhook, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                code = int(r.status)
    except urllib.error.HTTPError as e:            # pragma: no cover - live only
        return False, f"Slack answered HTTP {int(e.code)}"
    except Exception as e:
        return False, f"the post failed before Slack answered ({type(e).__name__})"
    return (code == 200), ("posted" if code == 200 else f"Slack answered HTTP {code}")


def _voice_on() -> bool:
    return (_env("ALERTER_VOICE", default="") or "").strip().lower() == "howie"


def _slack_on() -> bool:
    return (_env("ALERTER_SLACK", default="") or "").strip().lower() in ("on", "true", "1", "yes")


# 2026-12-03, Howie 09:56: "I want the emails to have valuable content, not repetitive garbage.
# ... I don't need to be told that water is wet over and over and over again." Asked at 10:05
# whether old open problems that have not changed belong in the daily, he chose "Changes only".
# Neither daily lists them any more: not the Command daily's "still open" lines (it had cycled
# through ~75 old items three a day, and came back to the first three on Dec 3) and not the
# Prodex daily's "Still sitting there" (the same three lines every morning, Nov 25 - Dec 3).
# The daily says what changed; the Monday weekly and the portal list everything open. This
# replaces his earlier ask (Nov) for "the two or three worst open things" every morning.
DAILY_LISTS_OLD_OPEN = False


def _still_open_picks(open_items, changed_ids, now, told):
    """The two or three worst open things that are not today's news (Howie, 09:00), worst then
    oldest; `recent` marks one first seen inside two weeks, whose date may be said."""
    picks = []
    for it in open_items:
        if (it.get("severity") or "").upper() not in _ds.MODERATE_PLUS:
            continue
        if any(f in changed_ids for f in it.get("finding_ids", [])):
            continue
        picks.append(it)
    picks = _ds.merge_items(picks)                      # the two header items are one line (16:32)
    for it in picks:
        it["recent"] = bool(it.get("since") is not None and now - it["since"] <= timedelta(days=14))
    picks.sort(key=lambda g: (_ds.SEV_RANK.get((g.get("severity") or "").upper(), 9), g.get("since") or now, g.get("title", "")))
    return picks[:_dv.STILL_OPEN_MAX]


# KB 12, the Command daily (Howie 2026-11-09 08:23; 13 - Digests, Command daily 3): every day, the
# two or three worst open problems that are not today's news, one sentence each, in Sentry's own
# voice. Only what a scan confirmed: the hand-entered findings (source manual_named, entered last
# spring) stay out until the re-check confirms them, and a row no scan has seen in STILL_FRESH_DAYS
# is not called open today. Not the web firewall items: they have their own 30/90-day cadence in
# the weekly (3s, Oct 22 20:01: "might get sick of hearing it"). A problem named here is not
# named here again for told.STILL_GAP_DAYS (7). Nudges stay in the weekly (Overdue, 30 days).
STILL_FRESH_DAYS = 30

# The saved plain words (4u) for the findings behind the lines; switched-off rows carry none.
SQL_PLAIN_WHAT = """
SELECT finding_id, plain_what FROM public.findings
 WHERE finding_id = ANY(%s) AND plain_what IS NOT NULL AND plain_rejected_at IS NULL
"""


def _still_open_daily(open_rows, names, changed_ids, now, told, quiet_hosts=frozenset()):
    """The Command daily's 'still open' picks. PURE: `open_rows` are SQL_OPEN_PROBLEMS rows."""
    fresh_since = now - timedelta(days=STILL_FRESH_DAYS)
    rows = [r for r in open_rows or []
            if (r[5] or "") != "manual_named"
            and r[1] not in quiet_hosts
            and r[6] is not None and r[6] >= fresh_since]
    picks = []
    for it in _open_items(rows, names, now):
        if (it.get("severity") or "").upper() not in _ds.MODERATE_PLUS:
            continue
        if any(f in changed_ids for f in it.get("finding_ids", [])):
            continue
        if _told.is_firewall(it):
            continue
        if _told.named_lately(it, told or {}, now):
            continue
        picks.append(it)
    picks.sort(key=lambda g: (_ds.SEV_RANK.get((g.get("severity") or "").upper(), 9), g.get("since") or now,
                              g.get("title", "")))
    return picks[:_dd.STILL_OPEN_MAX]


def _open_items(rows, names, now):
    """group_problems over the open Moderate+ rows, each item with `since` = its earliest
    first sighting (column 9)."""
    first = {r[0]: r[9] for r in rows if len(r) > 9 and r[9] is not None}
    details = {r[0]: (r[7] if len(r) > 7 else "", list(r[8] or []) if len(r) > 8 else []) for r in rows}
    items = _dd.group_problems([r for r in rows if not _dd.dw_words.is_guess(r[2])], names, details=details)
    for g in items:
        seen = [first[f] for f in g.get("finding_ids", []) if f in first]
        g["since"] = min(seen) if seen else None
    return items


def _weekly_model(conn, *, now, brand, gaps_to_approver=False):
    """Every read the weekly needs, then digest_weekly.build_weekly. The week is the seven
    whole local days before today; `opened` / `closed` run on to now so a rating that
    moved in Monday's early hours is still explained."""
    window_start, window_end, days = _dw.week_window(now, brand)
    _dd.set_site_map(_read_site_map(conn))          # job 4: sites from the evidence
    with conn.cursor() as cur:
        cur.execute(SQL_NEW_FINDINGS_IN_WINDOW, (window_start, now))
        opened = cur.fetchall()
        cur.execute(SQL_FIXED_IN_WINDOW, (window_start, now))
        closed = cur.fetchall()
        cur.execute(SQL_OPEN_POSTURE)
        baseline = posture_from_rows(cur.fetchall())
        stale_assets, canary_violations, disc_h, deep_h = _coverage_reads(cur)
    tz = brand.get("tz") or "America/New_York"
    sites = _soft_read(conn, "site ratings", SQL_SITE_RATINGS, {"t": window_start})
    scans = _soft_read(conn, "scans by day", SQL_WEEK_SCANS, {"tz": tz, "s": window_start, "e": window_end})
    certs = _soft_read(conn, "expiring certificates", SQL_CERTS_EXPIRING)
    open_serious = _soft_read(conn, "open serious problems", SQL_OPEN_SERIOUS)
    gaps = _soft_read(conn, "open firewall gaps", SQL_OPEN_FIREWALL_GAPS)
    waf = _soft_read(conn, "fleet firewall", SQL_FLEET_HAS_WAF)
    fleet_has_waf = bool(waf[0][0]) if waf else True
    told = _read_told(conn)
    hint_ids = sorted({r[0] for r in list(open_serious) + list(gaps) if r[0]})
    hints, _d = hints_and_details(_soft_read(conn, "remediation hints", SQL_FINDING_HINTS, (hint_ids,))) \
        if hint_ids else ({}, {})
    details = {r[0]: (r[7] if len(r) > 7 else "", list(r[8] or []) if len(r) > 8 else []) for r in open_serious}
    overdue = _soft_read(conn, "overdue out-of-date findings", SQL_OPEN_OUT_OF_DATE)
    return _dw.build_weekly(
        now=now, window_start=window_start, window_end=window_end, days=days,
        sites=sites, opened=opened, closed=closed, scans=scans, certs=certs,
        open_serious=open_serious, hints=hints, details=details, stale_assets=stale_assets,
        canary_violations=canary_violations, stale_words=stale_row_words,
        stale_intro=STALE_INTRO, stale_note=stale_overdue_note(disc_h, deep_h),
        baseline=baseline, brand=brand, overdue=overdue, gaps=gaps, told=told,
        fleet_has_waf=fleet_has_waf, gaps_to_approver=gaps_to_approver,
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# KB 12 job 3l (2026-10-26) — Howie approves before anyone else gets it (approval.py)
# ---------------------------------------------------------------------------
# public.digest_pending, migration 20261026c. One row per digest built: exactly what the
# others will receive, who they are, and the hash of the Send button's token.

# A digest that is being sent right now has not written its runs row yet; the next daily
# starts after it all the same, so nothing is told twice.
SQL_PENDING_SENDING_END = """
SELECT max(window_end) FROM public.digest_pending WHERE alerter_name = %s AND status = 'sending'
"""

# Building a digest retires the older one of its kind that never went out (an approval
# counts until the next email is built): the new one covers what it did.
SQL_PENDING_SUPERSEDE = """
UPDATE public.digest_pending SET status = 'superseded'
 WHERE kind = %s AND status IN ('awaiting', 'approved')
"""

SQL_PENDING_INSERT = """
INSERT INTO public.digest_pending
       (kind, alerter_name, expires_at, window_start, window_end, subject, html, text_body,
        recipients, fingerprint, token_hash, finalize)
VALUES (%s, %s, now() + make_interval(hours => %s), %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
RETURNING id
"""

SQL_PENDING_FAILED = """
UPDATE public.digest_pending SET status = 'failed', error = %s WHERE id = %s
"""

# One approved digest at a time, oldest first; SKIP LOCKED so two senders never take the same.
SQL_PENDING_CLAIM = """
UPDATE public.digest_pending d
   SET status = 'sending', attempts = d.attempts + 1
 WHERE d.id = (SELECT p.id FROM public.digest_pending p
                WHERE p.status = 'approved'
                ORDER BY p.built_at, p.id
                LIMIT 1
                FOR UPDATE SKIP LOCKED)
RETURNING d.id, d.kind, d.alerter_name, d.window_start, d.window_end, d.subject, d.html,
          d.text_body, d.recipients, d.fingerprint, d.finalize, d.attempts
"""

SQL_PENDING_SENT = """
UPDATE public.digest_pending SET status = 'sent', sent_at = now(), error = NULL WHERE id = %s
"""

SQL_PENDING_RETRY = """
UPDATE public.digest_pending SET status = %s, error = %s WHERE id = %s
"""

# ── 3l round 5 (2026-10-27): the daily in Howie's voice, and the Slack half ────────────
# Every open Moderate+ problem, member by member, with its first sighting: the daily's
# "Still sitting there" picks and the Slack nudge both read this (same 10 columns as
# SQL_OPEN_SERIOUS, first_detected_at last). No parameters.
SQL_OPEN_PROBLEMS = """
SELECT f.finding_id, r.scope_id, f.title, f.severity::text, f.current_status::text,
       f.source::text, f.last_observed_at, f.description, f.cve, f.first_detected_at
  FROM public.v_fleet_open_reps r
 CROSS JOIN LATERAL unnest(r.member_finding_ids) AS m(fid)
  JOIN public.findings f ON f.finding_id = m.fid
 WHERE f.severity::text IN ('CRITICAL', 'HIGH', 'MODERATE-HIGH', 'MODERATE')
 ORDER BY CASE f.severity::text WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
               WHEN 'MODERATE-HIGH' THEN 3 ELSE 4 END, f.first_detected_at, r.scope_id, f.finding_id
"""

# The text of the last digest of this kind that actually went out: "don't reuse yesterday's
# sentences" (plan v2 m5). None on the first run.
SQL_PENDING_LAST_SENT_TEXT = """
SELECT text_body FROM public.digest_pending
 WHERE kind = %s AND status = 'sent'
 ORDER BY sent_at DESC NULLS LAST, id DESC LIMIT 1
"""

# A Slack half that failed since the last post: Howie's copy says so (plan v2 M3).
SQL_PENDING_SLACK_LAST_FAILED = """
SELECT built_at, slack_error, slack_payload FROM public.digest_pending
 WHERE kind = %s AND slack_status = 'failed'
   AND built_at > coalesce((SELECT max(slack_posted_at) FROM public.digest_pending
                             WHERE kind = %s AND slack_status = 'posted'), '-infinity'::timestamptz)
 ORDER BY built_at DESC LIMIT 1
"""

SQL_PENDING_INSERT_V2 = """
INSERT INTO public.digest_pending
       (kind, alerter_name, expires_at, window_start, window_end, subject, html, text_body,
        recipients, fingerprint, token_hash, finalize,
        slack_payload, slack_status, slack_token_hash, slack_finalize)
VALUES (%s, %s, now() + make_interval(hours => %s), %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb,
        %s::jsonb, %s, %s, %s::jsonb)
RETURNING id
"""

# Retiring the older daily retires its Slack half too (a click on an old button then answers
# "superseded", and the page says so).
SQL_PENDING_SLACK_SUPERSEDE = """
UPDATE public.digest_pending SET slack_status = 'superseded'
 WHERE kind = %s AND slack_status IN ('awaiting', 'approved')
"""

# One approved post at a time, oldest first; the claim is the ONE attempt it ever gets.
SQL_PENDING_SLACK_CLAIM = """
UPDATE public.digest_pending d
   SET slack_status = 'posting', slack_attempts = d.slack_attempts + 1
 WHERE d.id = (SELECT p.id FROM public.digest_pending p
                WHERE p.slack_status = 'approved'
                ORDER BY p.built_at, p.id
                LIMIT 1
                FOR UPDATE SKIP LOCKED)
RETURNING d.id, d.kind, d.slack_payload, d.slack_finalize
"""

SQL_PENDING_SLACK_POSTED = """
UPDATE public.digest_pending SET slack_status = 'posted', slack_posted_at = now(), slack_error = NULL
 WHERE id = %s
"""

SQL_PENDING_SLACK_FAILED = """
UPDATE public.digest_pending SET slack_status = 'failed', slack_error = %s WHERE id = %s
"""

# A post that was claimed and never finished (the runner died): failed, never retried — a
# webhook returns no message id, so a second POST could post twice and nobody could tell
# (plan v2 M3). The items ride in the next post; Howie's copy says so.
SQL_PENDING_SLACK_STALE = """
UPDATE public.digest_pending
   SET slack_status = 'failed',
       slack_error = 'not sure it posted: the post was started and never finished'
 WHERE slack_status = 'posting'
   AND coalesce(slack_approved_at, built_at) < now() - interval '10 minutes'
RETURNING id
"""

# 3l-R: an email that was claimed and never finished is retried once (a duplicate email is
# recoverable; a duplicate public post is not).
# A send that was started and never finished (the runner died between 'sending' and 'sent')
# may or may not have gone out, and a daily sent twice to Sean and Keanu is worse than one
# missed (the next daily covers it), so it is marked failed, never put back (Qwen, code review
# 12:02, M-C6: the first build re-approved it once).
SQL_PENDING_EMAIL_STALE = """
UPDATE public.digest_pending
   SET status = 'failed',
       error = 'not sure it sent: the send was started and never finished'
 WHERE status = 'sending'
   AND coalesce(approved_at, built_at) < now() - interval '30 minutes'
RETURNING id, status
"""

# The channel's own record (migration 20261027a); same shape as the email's told record.
SQL_SLACK_TOLD_READ = """
SELECT finding_id, first_told_at, last_full_at, reminders, closed_seen_at FROM public.slack_told
"""

SQL_SLACK_TOLD_MARK_CLOSED = """
UPDATE public.slack_told t
   SET closed_seen_at = now(), updated_at = now()
  FROM public.findings f
 WHERE f.finding_id = t.finding_id
   AND f.current_status::text NOT IN ('detected', 'confirmed', 'open', 'regressed')
   AND (t.closed_seen_at IS NULL OR t.closed_seen_at <= t.last_full_at)
"""

SQL_SLACK_TOLD_RECORD = """
INSERT INTO public.slack_told AS t (finding_id, first_told_at, last_full_at, reminders, updated_at)
VALUES (%s, now(), now(), 0, now())
ON CONFLICT (finding_id) DO UPDATE
   SET last_full_at = now(), reminders = t.reminders + 1, updated_at = now()
"""


def _gate_and_send(conn, *, kind, name, subject, html, text, window_start, window_end,
                   finalize, approver, others, from_addr, from_name, api_key, portal_url,
                   brand, slack_payload=None, slack_records=(), notes=(), slack_on=False) -> int:
    """Store the others' email (and, round 5, the Slack post) and send the approver's copy.
    Writes no runs row and no told record: those are written when it actually goes out
    (_send_approved). Each half has its own one-time token and its own status."""
    token = _ap.new_token()
    hours = _ap.WEEKLY_EXPIRES_HOURS if kind == "weekly" else _ap.daily_expires_hours()
    s_token = _ap.new_token() if slack_payload else None
    with conn.cursor() as cur:
        cur.execute(SQL_PENDING_SUPERSEDE, (kind,))
        if slack_on:
            cur.execute(SQL_PENDING_SLACK_SUPERSEDE, (kind,))
            cur.execute(SQL_PENDING_INSERT_V2, (
                kind, name, hours, window_start, window_end, subject, html, text, others,
                _ap.fingerprint(subject, html, text), _ap.token_hash(token),
                json.dumps(finalize, default=str),
                json.dumps(slack_payload) if slack_payload else None,
                "awaiting" if slack_payload else "none",
                _ap.token_hash(s_token) if s_token else None,
                json.dumps({"records": [list(r) for r in slack_records]}, default=str),
            ))
        else:
            cur.execute(SQL_PENDING_INSERT, (
                kind, name, hours, window_start, window_end, subject, html, text, others,
                _ap.fingerprint(subject, html, text), _ap.token_hash(token),
                json.dumps(finalize, default=str),
            ))
        pending_id = cur.fetchone()[0]
    conn.commit()
    slack = None
    if slack_on:
        slack = {"channel": "#on-call", "wired": bool(_env("SLACK_ONCALL_WEBHOOK", default="")),
                 "payload_text": _ds.preview_text(slack_payload),
                 "url": _ap.slack_url(portal_url, s_token) if s_token else ""}
    a_subject, a_html, a_text = _ap.approver_copy(
        subject, html, text, url=_ap.approve_url(portal_url, token), others=others, kind=kind,
        slack=slack, notes=list(notes) or None)
    try:
        send_via_sendgrid(api_key=api_key, from_addr=from_addr, from_name=from_name,
                          to_addrs=approver, subject=a_subject, html=a_html, text=a_text,
                          inline_images=_dd.inline_images(brand))
    except Exception as e:
        with conn.cursor() as cur:
            cur.execute(SQL_PENDING_FAILED, (f"approval copy: {str(e)[:1800]}", pending_id))
        conn.commit()
        print(f"{kind} digest: the approval copy did not send ({e}); nobody else gets it",
              file=sys.stderr)
        return 1
    # No addresses and never the token in the log: these repos' Actions logs are public.
    print(f"{kind} digest: approval copy sent; waiting for approval to send it to "
          f"{len(others)} other recipient(s) (digest_pending id {pending_id})")
    return 0


def _send_approved(conn, *, from_addr, from_name, api_key) -> int:
    """digest-send.yml: every approved digest, oldest first, to its stored recipients,
    byte for byte; then its runs row and its told record, as a scheduled send writes them."""
    brand = _dd.load_brand()
    sent_n, failed_n = 0, 0
    # Round 5: rows claimed by a runner that died. Neither is retried (a webhook can't tell us
    # whether the post landed; a mail API that was never answered may have sent). Each sweep
    # is its own transaction, so one failing (the slack columns not there yet) leaves the other.
    for label, sql in (("digest", SQL_PENDING_EMAIL_STALE), ("slack post", SQL_PENDING_SLACK_STALE)):
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                for row in cur.fetchall():
                    print(f"{label} {row[0]}: started and never finished; failed, not retried", file=sys.stderr)
            conn.commit()
        except Exception as exc:                   # pragma: no cover - live only
            conn.rollback()
            print(f"  stale {label} sweep skipped ({type(exc).__name__})")
    while True:
        with conn.cursor() as cur:
            cur.execute(SQL_PENDING_CLAIM)
            row = cur.fetchone()
        conn.commit()
        if not row:
            break
        (pid, kind, name, w_start, w_end, subject, html, text, recipients, fp, finalize,
         attempts) = row
        finalize = finalize or {}
        if _ap.fingerprint(subject, html, text) != fp:
            with conn.cursor() as cur:
                cur.execute(SQL_PENDING_RETRY, ("failed", "stored email changed after it was built", pid))
            conn.commit()
            print(f"{kind} digest {pid}: stored email changed after it was built; not sent",
                  file=sys.stderr)
            failed_n += 1
            continue
        try:
            send_via_sendgrid(api_key=api_key, from_addr=from_addr, from_name=from_name,
                              to_addrs=list(recipients), subject=subject, html=html, text=text,
                              inline_images=_dd.inline_images(brand))
        except Exception as e:
            again = attempts < _ap.MAX_SEND_ATTEMPTS
            with conn.cursor() as cur:
                cur.execute(SQL_PENDING_RETRY, ("approved" if again else "failed", str(e)[:1800], pid))
            conn.commit()
            print(f"{kind} digest {pid}: send failed (attempt {attempts}"
                  f"{', will try again' if again else ', giving up'}): {e}", file=sys.stderr)
            failed_n += 1
            if again:
                break          # the next tick tries again; don't spin on a broken mailer
            continue
        counts = finalize.get("counts") or [0, 0, 0]
        with conn.cursor() as cur:
            cur.execute(SQL_INSERT_RUN_START, (name, w_start, w_end))
            run_id = cur.fetchone()[0]
            cur.execute(SQL_FINALIZE_RUN, (int(counts[0]), int(counts[1]), int(counts[2]), True,
                                           "success", None, list(finalize.get("high_risk_ids") or []),
                                           run_id))
            cur.execute(SQL_PENDING_SENT, (pid,))
        conn.commit()
        _told_record(conn, [tuple(r) for r in (finalize.get("told_full") or [])])
        print(f"{kind} digest {pid}: sent to {len(recipients)} recipient(s)")
        sent_n += 1
    posted_n, pfailed_n = _post_approved(conn)
    if not (sent_n or failed_n or posted_n or pfailed_n):
        print("nothing approved to send")
    return 1 if (failed_n or pfailed_n) else 0


def _post_approved(conn, *, post=None) -> tuple[int, int]:
    """Round 5: every approved Slack post, oldest first, ONE attempt each; then its record."""
    webhook = _env("SLACK_ONCALL_WEBHOOK", default="") or ""
    posted_n, failed_n = 0, 0
    while True:
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(SQL_PENDING_SLACK_CLAIM)
                    row = cur.fetchone()
        except Exception as exc:                   # before migration 20261027a
            conn.rollback()
            print(f"  slack claim skipped ({type(exc).__name__})")
            return 0, 0
        conn.commit()
        if not row:
            break
        pid, kind, payload, s_finalize = row
        if isinstance(payload, str):
            payload = json.loads(payload)
        ok, note = _post_slack(webhook, payload or {}, post=post)
        with conn.cursor() as cur:
            if ok:
                cur.execute(SQL_PENDING_SLACK_POSTED, (pid,))
            else:
                cur.execute(SQL_PENDING_SLACK_FAILED, (note, pid))
        conn.commit()
        if ok:
            recs = ((s_finalize or {}).get("records") if isinstance(s_finalize, dict) else None) or []
            _slack_told_record(conn, [tuple(r) for r in recs])
            print(f"{kind} slack post {pid}: posted")
            posted_n += 1
        else:
            print(f"{kind} slack post {pid}: not posted ({note}); not retried", file=sys.stderr)
            failed_n += 1
    return posted_n, failed_n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="render email but skip Resend + DB writes")
    ap.add_argument("--html-out", default="",
                    help="with --dry-run: also write the full HTML here (to look at it)")
    ap.add_argument("--weekly", action="store_true",
                    help="the Monday weekly: the seven days before today (KB 12 job 3l)")
    ap.add_argument("--preview", action="store_true",
                    help="a test send: last 24 h (7 days with --weekly), sent now, nothing "
                         "written; ALERTER_PREVIEW_TO may narrow the recipients")
    ap.add_argument("--once-a-day", action="store_true",
                    help="build nothing if today's digest of this kind was already built since "
                         "11:00 UTC (scheduled runs and the portal's tick; 2026-12-03)")
    ap.add_argument("--send-approved", action="store_true",
                    help="digest-send.yml: send every digest Howie approved to the others, then "
                         "record it (approval.py)")
    args = ap.parse_args()

    dsn          = _env("SUPABASE_DSN", required=True)
    # Migrated 2026-05-28: RESEND_API_KEY → SENDGRID_API_KEY. Fall back to
    # the legacy var name during the transition so an unset SENDGRID_API_KEY
    # in CI doesn't break the digest before secrets are updated.
    #
    # 319 (2026-10-14): NOT required any more. The first Prodex digest died
    # here with "error: RESEND_API_KEY not set" — Prodex sends over SMTP and
    # has no SendGrid/Resend key at all, and `api_key` is ignored by the send
    # path (the mailer reads its own provider's settings; see send_via_
    # sendgrid's docstring). Whether THIS instance can send is the mailer's
    # startup check (check_config / warn_if_unconfigured, 4.7 M5), which knows
    # the provider; a SendGrid-only demand up here is the cross-instance bug
    # 4.7 M1 removed from the send path, surviving in the preamble.
    api_key      = (
        _env("SENDGRID_API_KEY", required=False)
        or _env("RESEND_API_KEY", required=False)
        or ""
    )
    # PER-INSTANCE IDENTITY — NO CROSS-TENANT DEFAULTS (2026-07-29).
    #
    # These defaulted to Command's sender AND, worse, to a
    # hschneider@commandcompanies.com RECIPIENT — identically in both scanner
    # repos. Dormant only because no Prodex workflow invokes this digest yet;
    # the day one does, Prodex fleet posture would be mailed from a Command
    # address to a Command inbox. A default is exactly what makes that silent.
    #
    # Unset => empty, and the send path below treats "no recipients" as a
    # no-op. Sending nothing beats sending another tenant's posture to the
    # wrong people.
    from_addr    = _env("ALERTER_FROM", default="")
    from_name    = _env("ALERTER_FROM_NAME", default="")
    to_raw       = _env("ALERTER_TO", default="")
    to_addrs     = [a.strip() for a in (to_raw or "").split(",") if a.strip()]
    if args.preview:
        to_addrs, refusal = preview_recipients(to_addrs, _env("ALERTER_PREVIEW_TO", default=""))
        if refusal:
            print(f"::error::{refusal}", file=sys.stderr)
            return 1
    # A test send and a dry run write nothing: no runs row, so the real schedule's window
    # (alerter_last_window_end) and the high-risk dedup set are exactly as they were.
    record       = not (args.dry_run or args.preview)
    _mailer.warn_if_unconfigured(os.environ.get("INSTANCE_NAME", ""))  # 4.7 M5
    name         = _env("ALERTER_NAME", default="daily_digest") or "daily_digest"
    if args.weekly:
        name     = _env("ALERTER_WEEKLY_NAME", default=WEEKLY_NAME_DEFAULT) or WEEKLY_NAME_DEFAULT
    first_hours  = int(_env("ALERTER_FIRST_RUN_HOURS", default="24") or "24")
    dashboard_url= _env("ALERTER_DASHBOARD_URL", default="")
    # Note 307 — links go to the PORTAL (finding pages, the footer), not to the
    # raw database. ALERTER_PORTAL_URL is set per repo in alerter.yml; the old
    # Supabase link is the fallback only so an unset var cannot break a send.
    portal_url   = (_env("ALERTER_PORTAL_URL", default="") or "").rstrip("/") or dashboard_url

    if args.send_approved:
        # The stored digests carry their own recipients; only the sender identity is needed.
        if not (from_addr and from_name):
            print("::warning::ALERTER_FROM / ALERTER_FROM_NAME not set — refusing to send "
                  "approved digests rather than send as another instance.", file=sys.stderr)
            return 0
        with psycopg.connect(dsn, autocommit=False) as conn:
            return _send_approved(conn, from_addr=from_addr, from_name=from_name, api_key=api_key)

    if not args.dry_run and not (from_addr and from_name and to_addrs):
        _missing = [n for n, v in (("ALERTER_FROM", from_addr),
                                   ("ALERTER_FROM_NAME", from_name),
                                   ("ALERTER_TO", to_addrs)) if not v]
        print(f"::warning::{', '.join(_missing)} not set — refusing to send the digest "
              f"rather than send as/to another instance. Set them per repo.",
              file=sys.stderr)
        return 0

    # Job 3l (Howie, 2026-10-26): every real digest goes to the approver first; the others get
    # it only after he presses Send. A dry run and a test send are unchanged (a test send is
    # his own, by hand). No approver set = a real digest sends nothing at all.
    approver, others = [], []
    if record:
        approver, others = _ap.split_recipients(to_addrs, _env("ALERTER_APPROVER", default="") or "")
        if not approver:
            print("::warning::ALERTER_APPROVER not set — refusing to send the digest: it goes to "
                  "the approver first, and to the others only after approval.", file=sys.stderr)
            return 0
    gate = bool(record and others)

    with psycopg.connect(dsn, autocommit=False) as conn:
        if args.once_a_day and record:
            why = once_a_day_skip(conn, weekly=args.weekly, name=name,
                                  daily_name=_env("ALERTER_NAME", default="daily_digest") or "daily_digest",
                                  now=datetime.now(tz=timezone.utc))
            if why:
                print(f"once a day: {why}")
                return 0
        if args.weekly:
            return _run_weekly(conn, args=args, record=record, name=name, to_addrs=to_addrs,
                               api_key=api_key, from_addr=from_addr, from_name=from_name,
                               portal_url=portal_url, gate=gate, approver=approver, others=others)
        with conn.cursor() as cur:
            # Resolve the window
            cur.execute(SQL_LAST_WINDOW_END, (name,))
            row = cur.fetchone()
            last_end: datetime | None = row[0] if row else None
            window_end = datetime.now(tz=timezone.utc)
            window_start = last_end or (window_end - timedelta(hours=first_hours))
            if args.preview:
                # A test send covers the last day, whatever the schedule last covered.
                window_start = window_end - timedelta(hours=PREVIEW_HOURS)
            if gate:
                # Job 3l: the window starts where the last email that WENT OUT ended (so a
                # skipped day rolls into this one), or after one being sent right now.
                cur.execute(SQL_PENDING_SENDING_END, (name,))
                sending_end = cur.fetchone()[0]
                if sending_end and sending_end > window_start:
                    window_start = sending_end

            # Open the run row early so we can finalize it in any branch. Job 3l: an approval
            # digest writes its runs row when it actually goes out (_send_approved).
            run_id: int | None = None
            if record and not gate:
                cur.execute(SQL_INSERT_RUN_START, (name, window_start, window_end))
                run_id = cur.fetchone()[0]
                conn.commit()

            # Pull the changes
            cur.execute(SQL_NEW_FINDINGS_IN_WINDOW, (window_start, window_end))
            new_findings = cur.fetchall()
            cur.execute(SQL_NEW_CONFIRMED, (window_start, window_end))
            confirmed = cur.fetchall()
            cur.execute(SQL_REGRESSED, (window_start, window_end))
            regressed = cur.fetchall()

            # Live high-risk asset set + prior reported set for dedup
            cur.execute(SQL_HIGH_RISK_ASSETS_NOW)
            live_high_risk = cur.fetchall()
            cur.execute(SQL_PRIOR_HIGH_RISK_SET, (name,))
            prior_row = cur.fetchone()
            prior_set: set[str] = set(prior_row[0]) if prior_row and prior_row[0] else set()

            # Surface only newly-elevated assets in the digest
            high_risk = [r for r in live_high_risk if r[0] not in prior_set]
            # The snapshot we persist for next run's dedup = full current set
            current_high_risk_ids = sorted({r[0] for r in live_high_risk})

            # Note 307 — counted as the portal counts them (v_fleet_open_reps).
            cur.execute(SQL_OPEN_POSTURE)
            baseline = posture_from_rows(cur.fetchall())
            cur.execute(SQL_FIXED_IN_WINDOW, (window_start, window_end))
            fixed = cur.fetchall()

            # Asset-surface events in window (added 2026-06-07 — closes the
            # "0 chng while real-time emails fire" gap). Same Tier 2 gate as
            # dispatch_event_notifications: only confirmed_live + owned.
            # FOUR params: the event window, then the asset's own first_observed
            # window. Same two values twice — they are deliberately separate
            # placeholders so the two questions stay visibly distinct in the SQL
            # ("did an event fire in the window" vs "is the asset itself new").
            cur.execute(
                SQL_NEW_ASSETS_IN_WINDOW,
                (window_start, window_end, window_start, window_end),
            )
            new_assets = cur.fetchall()
            cur.execute(SQL_DARK_ASSETS_IN_WINDOW, (window_start, window_end))
            dark_assets = cur.fetchall()
            # Note 307 — the other half of "went dark": say when it came back.
            cur.execute(SQL_CAME_BACK_IN_WINDOW,
                        (window_end, window_end, window_start, window_end))
            came_back = cur.fetchall()
            # Obsidian 310 — a security device starting (or stopping) to block.
            cur.execute(SQL_ENFORCEMENT_FLIPS_IN_WINDOW, (window_start, window_end))
            enforcement_flips = cur.fetchall()
            # Obsidian 312 — a measured block whose deny page the library does not know;
            # 3w — and a block named Google Cloud Armor (its own good-news line).
            cur.execute(SQL_MEASURED_BLOCKS_IN_WINDOW, (window_start, window_end))
            unrecognized_pages = measured_block_pages(cur.fetchall())

            # Watchdog v1 — pipeline health checks (added 2026-06-07); the two clocks
            # and why they are what they are: _coverage_reads.
            stale_assets, canary_violations, discovery_stale_hours, deepscan_stale_hours = \
                _coverage_reads(cur)

            # D-031 — the per-asset device class, latest row per asset.
            # ⚠ FAILS SOFT, DELIBERATELY: a digest that does not send because a
            # decoration query failed is worse than a digest without the decoration.
            # An empty map renders no class lines at all, which is the same as an
            # unclassified fleet and reads honestly either way.
            device_classes: dict = {}
            try:
                cur.execute(SQL_ASSET_DEVICE_CLASS)
                for _aid, _cls, _conf, _vp in cur.fetchall():
                    device_classes[_aid] = {"device_class": _cls, "confidence": _conf,
                                            "vendor_product": _vp or {}}
            except Exception as exc:                       # pragma: no cover - live only
                print(f"  device-class read failed ({exc!r}) — digest renders without class lines")
                device_classes = {}

        # KB 12 job 3l — the daily list's four extra reads, each in its own savepoint so a
        # failure costs that decoration only (the bar, the certificates, "first deep scan
        # since", the "Do:" line), never the send.
        def _soft(label, sql, params=None):
            return _soft_read(conn, label, sql, params)
        _dd.set_site_map(_read_site_map(conn))      # job 4: sites from the evidence
        not_responding = _soft("not responding", SQL_NOT_RESPONDING)   # job 3t (D5)
        quiet_where = _read_quiet_where(conn, not_responding)          # 3l W1/W2 (2026-11-03)
        reach_checks = (_soft("reachability checks", SQL_REACH_CHECKS) or [None])[0]
        sites = _soft("site ratings", SQL_SITE_RATINGS, {"t": window_start})
        certs = _soft("expiring certificates", SQL_CERTS_EXPIRING)
        listed = sorted({r[1] for r in list(new_findings) + list(regressed) + list(confirmed)})
        prev_deep = dict(_soft("previous deep scans", SQL_PREV_DEEP_SCANS, (window_start, listed))) if listed else {}
        hint_ids = sorted({r[0] for r in list(new_findings) + list(regressed) + list(confirmed)})
        hint_rows = _soft("remediation hints", SQL_FINDING_HINTS, (hint_ids,)) if hint_ids else []
        hints, details = hints_and_details(hint_rows)
        own = own_words(hint_rows)
        # the minor line: what was already there, and the portal's plain words
        minor_rows = [r for r in list(new_findings) + list(regressed) if (r[3] or "").upper() == "LOW"]
        minor_hosts = sorted({r[1] for r in minor_rows})
        open_before = _soft("already open", SQL_OPEN_BEFORE, (minor_hosts, window_start)) if minor_hosts else []
        minor_plain = (dict(_soft("plain words (minor)", SQL_PLAIN_WHAT, (sorted({r[0] for r in minor_rows}),)))
                       if minor_rows else {})
        brand = _dd.load_brand()
        # Job 3s — say it once: mark told findings now closed (real runs only, sent or not),
        # then read the record; None (no table yet) = today's email.
        if record:
            _told_mark_closed(conn)
        told = _read_told(conn)

        # Render — KB 12 job 3l: one model, two renderings, one subject. The subject says
        # what you will do ("2 checks and 1 ticket"); "(!) Coverage gap." leads when Sentry
        # has lost sight of hosts; the [name] prefix stays for mail filters.
        new_problems, new_inventory = split_problems_inventory(new_findings)
        port_notices = _soft("new proven non-web ports", SQL_NEW_PROVEN_NONWEB_PORTS,
                             (window_start, window_end))
        model = _digest_model(
            window_start=window_start, window_end=window_end,
            new_findings=new_findings, confirmed=confirmed, regressed=regressed,
            high_risk=high_risk, new_assets=new_assets, dark_assets=dark_assets,
            stale_assets=stale_assets, canary_violations=canary_violations,
            baseline=baseline, came_back=came_back, fixed=fixed,
            enforcement_flips=enforcement_flips, unrecognized_pages=unrecognized_pages,
            sites=sites, certs=certs, prev_deep=prev_deep, hints=hints, brand=brand,
            discovery_stale_hours=discovery_stale_hours, deepscan_stale_hours=deepscan_stale_hours,
            details=details, told=told, not_responding=not_responding,
            reach_checks=reach_checks, quiet_where=quiet_where, gaps_to_approver=gate,
            port_notices=port_notices, own=own, plain=minor_plain, open_before=open_before,
        )
        # KB 12, the Command daily: its own "still open" lines, in Sentry's voice (the voice path,
        # Prodex, has its own "Still sitting there" below). Off since 2026-12-03: DAILY_LISTS_OLD_OPEN.
        if not _voice_on() and DAILY_LISTS_OLD_OPEN:
            quiet_hosts = {r[0] for r in (not_responding or [])}
            rows_ = _soft("open problems (still open)", SQL_OPEN_PROBLEMS)
            names_ = {r[0] for r in sites} | {r[1] for r in rows_}
            changed_ = {f for i in model["do"] + model["ticket"] for f in i.get("finding_ids", [])}
            picks = _still_open_daily(rows_, names_, changed_, window_end, told, quiet_hosts)
            ids_ = sorted({f for i in picks for f in i.get("finding_ids", [])})
            plain = dict(_soft("plain words", SQL_PLAIN_WHAT, (ids_,))) if ids_ else {}
            model = _dd.with_still_open(model, picks, plain)
        subject = _dd.subject(model, from_name)
        html = _dd.render_html(model, portal_url=portal_url, product_name=from_name)
        text = _dd.render_text(model, portal_url=portal_url, product_name=from_name)

        # ── 3l round 5: the voice and the Slack half (Prodex: ALERTER_VOICE / ALERTER_SLACK) ──
        slack_payload, slack_records, notes = None, [], []
        # Job 4x: Sentry's own gaps go to the approver's strip only (model["ours"], set when
        # gated); the voice path's own coverage items, if any, join them.
        sentry_only = list(model.get("ours") or []) + [i for i in model["do"] if i.get("kind") == "coverage"]
        if gate:
            notes += ours_notes(sentry_only)
        voice_on, slack_on = _voice_on(), _slack_on()
        if voice_on or slack_on:
            open_rows = _soft("open problems", SQL_OPEN_PROBLEMS)
            # Howie 2026-10-28 09:37: "If valor is gone then no need to report its
            # vulnerabilities." A host on the not-responding roster drops out of the still and
            # nudge picks; if it answers again, its findings come back with it.
            quiet = {r[0] for r in (not_responding or [])}
            open_rows = [r for r in open_rows if r[1] not in quiet]
            names = {r[0] for r in sites} | {r[1] for r in open_rows}
            open_items = _open_items(open_rows, names, window_end)
            changed_ids = {f for i in model["do"] + model["ticket"] for f in i.get("finding_ids", [])}
            still = (_still_open_picks(open_items, changed_ids, window_end, told)
                     if voice_on and DAILY_LISTS_OLD_OPEN else [])
            selection = {"changed": [], "nudge": []}
            if slack_on:
                if record:
                    _slack_told_mark_closed(conn)
                selection = _ds.select(model, open_items, _read_slack_told(conn), window_end,
                                       quiet_news=_ds.quiet_news(not_responding, window_start, window_end))
            fct = _dv.facts(model, still_open=still, slack=selection, sentry_only=sentry_only,
                            company=brand.get("short_name", ""), day=f"{model['local_end']:%A, %B %-d}")
            out, reason, draft, replaced = None, "", None, []
            problems, filled, wording = [], [], []
            if voice_on:
                prev = _soft("previous digest text", SQL_PENDING_LAST_SENT_TEXT, ("daily",))
                prev_text = prev[0][0] if prev and prev[0] and prev[0][0] else ""
                try:
                    raw = _dv.write(fct, api_key=_env("ANTHROPIC_API_KEY", default="") or "", previous_text=prev_text)
                    # 4j (Howie 2026-11-02 09:39): only a fact a line gets wrong sets that line
                    # aside; wording is logged and never refuses; a missing entry gets the
                    # backup's line instead of sending the morning to the backup.
                    out, replaced, filled, dropped, wording, problems = _dv.settle(raw, fct, portal_url=portal_url)
                    if wording:
                        print("voice: wording kept as written (never refuses): " + "; ".join(wording[:6]))
                    if dropped:
                        print("voice: entries dropped (unknown, misplaced or twice): " + "; ".join(dropped[:6]))
                    if filled:
                        draft = raw
                        n_ = len(filled)
                        notes.append(f"The model left out {'one line' if n_ == 1 else str(n_) + ' lines'}; the backup's "
                                     f"{'line is' if n_ == 1 else 'lines are'} used there ("
                                     + "; ".join(_dv._PLACE.get(lb.split(' ')[0], lb) for lb, _w in filled) + ").")
                    if problems:
                        # Howie 10-28 08:31: one bad line replaced, the rest of the writer's prose
                        # kept; the whole fallback only when that cannot be done. The refused
                        # draft is kept in the private pending row (finalize.voice.draft) and the
                        # offending lines are quoted in Howie's note, in plain words.
                        draft = raw
                        reason = "the check refused it: " + "; ".join(problems[:4])
                        if out is not None:
                            print(f"voice: repaired, {len(replaced)} line(s) from the fallback ({'; '.join(r[0] for r in replaced)})")
                            n_ = len(replaced)
                            notes.append(f"{'One line' if n_ == 1 else str(n_) + ' lines'} of the model's draft {'was' if n_ == 1 else 'were'} "
                                         f"set aside today and replaced with the backup's; the rest is the model's. "
                                         + " ".join(_dv.plain_reasons(replaced, fct)))
                except _dv.VoiceError as e:
                    reason = str(e)
            if out is None:
                out = _dv.fallback(fct)
                if voice_on:
                    if draft is not None:
                        why_ = _dv.plain_reasons([(pr.split(": ", 1)[0], "", pr.split(": ", 1)[1]) for pr in problems[:3]], fct)
                        notes.append("The model's draft was set aside today and this is the backup version, written from the same facts. "
                                     + " ".join(w.split(" It said:")[0] for w in why_))
                    else:
                        notes.append(f"The model did not answer today ({reason}); this is the backup version, written from the same facts.")
                    print(f"voice: fallback ({reason})")
                # Qwen M-C1: the fallback is checked too. It is deterministic and the facts are
                # cleaned on the way in, so this should never fire; if it does, Howie's copy
                # says so before he approves anything (the fallback still goes to him: the
                # alternative is no daily at all).
                fb_problems = _dv.blocking(_dv.check(out, fct, portal_url=portal_url))
                if fb_problems:
                    notes.append("The fallback itself tripped the check (" + "; ".join(fb_problems[:3])
                                 + "). Read it before approving.")
                    print("voice: the fallback tripped the check: " + "; ".join(fb_problems[:3]), file=sys.stderr)
            if voice_on:
                subject = _dv.subject(out, fct, product_name=from_name, local_end=model["local_end"])
                html = _dv.render_html(out, fct, brand=brand, logo_cid=_dd.LOGO_CID, local_end=model["local_end"],
                                       portal_url=portal_url, product_name=from_name, fallback_reason=reason)
                text = _dv.render_text(out, fct, brand=brand, local_end=model["local_end"],
                                       portal_url=portal_url, product_name=from_name)
                if not gate:      # gated: already in `notes` above (job 4x)
                    notes += ours_notes(sentry_only)
            if slack_on:
                slack_payload = _ds.payload(out, selection, product_name=from_name,
                                            day_label=f"{model['local_end']:%A, %B %-d}")
                member_sev = {r[0]: (r[3] or "").upper() for r in open_rows}
                slack_records = _ds.records(selection, member_sev)
                last_failed = _soft("last failed slack post", SQL_PENDING_SLACK_LAST_FAILED, ("daily", "daily"))
                if last_failed and last_failed[0]:
                    was = _ds.preview_text(last_failed[0][2] if isinstance(last_failed[0][2], dict) else None)
                    notes.append(f"The last #on-call post may not have gone out ({last_failed[0][1] or 'unknown'}). "
                                 f"Today's draft does not repeat it; if you want it posted by hand, this is what it said: "
                                 + (was.replace("\n", " / ") if was else "(no text kept)"))
            model["voice"] = {"ok": voice_on and not reason, "reason": reason, "slack": bool(slack_payload),
                              "repaired": [r[0] for r in replaced], "draft": draft,
                              "filled": [lb for lb, _w in filled], "wording": wording[:6]}
        if args.preview:
            subject = preview_subject(subject)
            if slack_on or notes:
                # a test send shows the #on-call draft and the notes on top, with no buttons
                subject, html, text = _ap.preview_copy(
                    subject, html, text, notes=notes,
                    slack=({"channel": "#on-call", "payload_text": _ds.preview_text(slack_payload)} if slack_on else None))

        if args.dry_run:
            print(">> DRY RUN — would send to:", ", ".join(to_addrs))
            print(">> Subject:", subject)
            print(">> From:", from_addr)
            print()
            print("===== PLAINTEXT =====")
            print(text)
            print()
            print("===== HTML (first 800 chars) =====")
            print(html[:800])
            print("... (truncated)")
            if slack_on:
                print("===== SLACK (#on-call) =====")
                print(_ds.preview_text(slack_payload) or "(nothing for #on-call today)")
            for n_ in notes:
                print(f">> note for the approver: {n_}")
            if args.html_out:
                with open(args.html_out, "w", encoding="utf-8") as f:
                    f.write(html.replace(f"cid:{_dd.LOGO_CID}", "logo.png"))
                print(f">> full HTML written to {args.html_out} (logo as logo.png beside it)")
            return 0

        if gate:
            return _gate_and_send(
                conn, kind="daily", name=name, subject=subject, html=html, text=text,
                window_start=window_start, window_end=window_end,
                finalize={"counts": [len(confirmed), len(regressed), len(high_risk)],
                          "high_risk_ids": current_high_risk_ids,
                          "told_full": model.get("told_full") or [],
                          "voice": model.get("voice") or {}},
                approver=approver, others=others, from_addr=from_addr, from_name=from_name,
                api_key=api_key, portal_url=portal_url, brand=brand,
                slack_payload=slack_payload, slack_records=slack_records, notes=notes,
                slack_on=slack_on)

        # Send + finalize
        status = "success"
        err: str | None = None
        sent = False
        try:
            resp = send_via_sendgrid(
                api_key=api_key, from_addr=from_addr, from_name=from_name,
                to_addrs=to_addrs,
                subject=subject, html=html, text=text,
                inline_images=_dd.inline_images(brand),
            )
            # SendGrid returns 202 with X-Message-Id header. Treat HTTP 202
            # as the success signal — message-id can be empty in rare cases
            # but the API accepted the request for delivery either way.
            sent = resp.get("status_code") == 202 or bool(resp.get("id"))
        except Exception as e:
            status = "error"
            err = str(e)[:1900]

        if run_id is not None:
            with conn.cursor() as cur:
                cur.execute(SQL_FINALIZE_RUN, (
                    len(confirmed), len(regressed), len(high_risk),
                    sent, status, err, current_high_risk_ids, run_id,
                ))
            conn.commit()
        # Job 3s — only what was actually sent in full, only on a real run.
        if record and sent:
            _told_record(conn, model.get("told_full") or [])

        if status == "error":
            print(f"alerter failed: {err}", file=sys.stderr)
            return 1
        print(f"alerter ok: new_problems={len(new_problems)} new_inventory={len(new_inventory)} fixed={len(fixed)} "
              f"confirmed={len(confirmed)} regressed={len(regressed)} high_risk={len(high_risk)} sent={sent}"
              f"{' (test send, nothing recorded)' if args.preview else ''}")
        return 0


def _run_weekly(conn, *, args, record, name, to_addrs, api_key, from_addr, from_name,
                portal_url, gate=False, approver=(), others=()) -> int:
    """KB 12 job 3l slice 2 — the Monday weekly. A real run records one runs row under
    ALERTER_WEEKLY_NAME (its own name: the daily's window is never touched); a dry run
    or a test send records nothing."""
    brand = _dd.load_brand()
    now = datetime.now(tz=timezone.utc)
    if record:                                     # job 3s: real runs only, sent or not
        _told_mark_closed(conn)
    model = _weekly_model(conn, now=now, brand=brand, gaps_to_approver=gate)   # job 4x
    subject = _dw.weekly_subject(model, from_name)
    if args.preview:
        subject = preview_subject(subject)
    html = _dw.render_weekly_html(model, portal_url=portal_url, product_name=from_name)
    text = _dw.render_weekly_text(model, portal_url=portal_url, product_name=from_name)

    if args.dry_run:
        print(">> DRY RUN (weekly) — would send to:", ", ".join(to_addrs))
        print(">> Subject:", subject)
        print(">> From:", from_addr)
        print()
        print("===== PLAINTEXT =====")
        print(text)
        if args.html_out:
            with open(args.html_out, "w", encoding="utf-8") as f:
                f.write(html.replace(f"cid:{_dd.LOGO_CID}", "logo.png"))
            print(f">> full HTML written to {args.html_out} (logo as logo.png beside it)")
        return 0

    if gate:                                       # job 3l: to the approver first
        return _gate_and_send(
            conn, kind="weekly", name=name, subject=subject, html=html, text=text,
            window_start=model["window_start"], window_end=model["window_end"],
            finalize={"counts": [0, 0, 0], "high_risk_ids": [],
                      "told_full": model.get("told_full") or []},
            approver=list(approver), others=list(others), from_addr=from_addr,
            from_name=from_name, api_key=api_key, portal_url=portal_url, brand=brand,
            notes=ours_notes(model.get("ours")))                              # job 4x

    run_id = None
    if record:
        with conn.cursor() as cur:
            cur.execute(SQL_INSERT_RUN_START, (name, model["window_start"], model["window_end"]))
            run_id = cur.fetchone()[0]
        conn.commit()

    status, err, sent = "success", None, False
    try:
        resp = send_via_sendgrid(
            api_key=api_key, from_addr=from_addr, from_name=from_name, to_addrs=to_addrs,
            subject=subject, html=html, text=text, inline_images=_dd.inline_images(brand),
        )
        sent = resp.get("status_code") == 202 or bool(resp.get("id"))
    except Exception as e:
        status, err = "error", str(e)[:1900]

    if run_id is not None:
        with conn.cursor() as cur:
            cur.execute(SQL_FINALIZE_RUN, (0, 0, 0, sent, status, err, [], run_id))
        conn.commit()
    if record and sent:                            # job 3s: only what was sent in full
        _told_record(conn, model.get("told_full") or [])

    if status == "error":
        print(f"weekly failed: {err}", file=sys.stderr)
        return 1
    print(f"weekly ok: sites={model['sites_total']} up={model['moves']['n_up']} "
          f"down={model['moves']['n_down']} closed={model['n_closed']} sent={sent}"
          f"{' (test send, nothing recorded)' if args.preview else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
