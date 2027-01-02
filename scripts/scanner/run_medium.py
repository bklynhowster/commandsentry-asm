#!/usr/bin/env python3
"""
run_medium.py — Phase 4a M6/M7b Medium tier scanner

Consumes a scan descriptor (produced by poll_queue.py), runs the Medium
tier check suite against the asset, writes findings + raw artifacts to
Supabase, and closes out the scan_run.

MEDIUM TIER PHILOSOPHY (refined 2026-05-30):
  • Active checks — nuclei, nikto, ffuf — quiet-tuned so we don't
    trip target WAFs as the PRIMARY defense.
  • Runs from inside Mullvad VPN egress (scanner.yml wraps the
    invocation with vpn_bringup.sh + vpn_teardown.sh for Medium+).
  • Builds on top of Light — assumes Light already ran or will run
    independently. Medium does NOT re-do TLS cert / header / DNS /
    common-paths checks.

AGGRESSIVE ROTATION LAYER (new in this version):
  Mullvad's atomic region-swap is effectively free (1-2s, verified
  drill #10). We leverage it to rotate egress IP between tool chunks,
  so each chunk runs from a different exit IP. This means:
    - Single-IP WAF reputation never accumulates enough to ban us
    - If a chunk DOES get banned mid-flight, the next chunk's already
      on a new IP — bounded loss
    - Rotation cost ~1-2s × ~10 rotations = 10-20s overhead in a
      15-min scan (<3%)

  Four protection layers against WAF bans:
    1. Pre-chunk healthcheck (curl baseline before scanner starts)
    2. Small chunks (30-50 URLs each) so mid-chunk ban damage is bounded
    3. Rewind window — when ban detected, mark recent N seconds of
       'completed' URLs as suspect for re-scan on the next chunk
    4. Kill + rotate + requeue — bounded recovery, finding-upsert
       handles dedup automatically

CHECKS RUN (in order):
  1. wafw00f      — WAF pre-check, gates intrusive nuclei templates
  2. nuclei       — chunked, quiet (-rate-limit 30 -c 5)
  3. ffuf         — chunked, quiet (-rate 50 -p 0.1-0.3), top dirs
  4. nikto        — single pass, no chunking (incompatible)

USAGE:
  python scripts/scanner/run_medium.py /tmp/scan_descriptor.json

ENVIRONMENT:
  SUPABASE_DSN — required (or pass --dsn)

EXIT CODES:
  0 — scan ran (findings written, scan_run closed). Findings may be 0.
  1 — fatal error (DB unreachable, descriptor invalid, etc.). scan_run
      is marked 'failed' before exit.
  3 — WAF block cascade detected and no rotation recovered. scan_run
      marked 'failed' with explicit error_message.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.parse
import os
import random
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Scanner degradation primitives — fail-closed on "we didn't actually scan."
# See SPEC_SCANNER_DEGRADATION_HARDENING.md. 2026-06-12.
from tool_evidence import Evidence  # noqa: E402  (4.7 83-87 — spec 220)
from phase_source import source_for_tier, MEDIUM  # noqa: E402  (spec 190/191 Q1: declared-tier source)
from canonical_host import (  # noqa: E402  (4.7 77-82 — shared decision module)
    USE_CANONICAL,
    resolve_canonical_host,
)
import software_inventory  # noqa: E402  (302 step 1)
from enforcement_mechanism import is_fortinet_vendor  # noqa: E402  (rule 4b: evidence-based FortiGate routing)
from tech_detect import (  # noqa: E402  (4.7 ⑭′ — shared with run_light)
    merge_tech_detection,
    parse_httpx_rows,
    tech_detection_meets_yield_floor,
    tech_rows_from_artifacts,
)
from degradation import (
    COVERAGE_COMPLETE,
    classify_cut_reason,
    phase_cut_reason,
    COVERAGE_PARTIAL_MINIMAL,
    COVERAGE_PARTIAL_SIGNIFICANT,
    COVERAGE_UNKNOWN,
    DegradedRunError,
    MAX_BAN_EVENTS,
    wall_clock_degradation,
    MAX_HEALTHCHECK_FAILURES,
    POST_ROTATE_SETTLE_ATTEMPTS,
    POST_ROTATE_SETTLE_DELAY_S,
    PROBE_HTTP,
    PROBE_REFUSED,
    PROBE_RESET,
    PROBE_TIMEOUT,
    PRE_ROTATE_RETRY_ATTEMPTS,
    PRE_ROTATE_RETRY_DELAY_S,
    VALIDATION_TARGETS,
    ASSET_UNREACHABLE_ALL_EXITS,
    assert_tool_status_invariant,
    assert_validate_mode_target_allowed,
    scan_unreached_reason,
    parse_fallback_regions,
    select_start_backups,
    cap_aware_append_ban,
    cap_aware_append_healthcheck_failure,
    delta_close_eligible,
    egress_failure_reason,
    healthcheck_with_retry,
    is_tool_output_degraded,
)
from finding_history_writer import write_finding_history_for_scan_run

# U7 alive clock — shared liveness SSOT (scripts/db/asset_liveness.py), psycopg-free.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "db"))
from asset_liveness import bump_alive_clock, resurrect_if_dark  # noqa: E402

# ─── 4.7 I1 — nikto header classifier SSOT ──────────────────────────────
# Lives in the normalize package so BOTH parser paths (cs_parsers/nikto.py and
# this one) share one boundary. Fail-open: if the import ever breaks, nikto
# findings simply don't get the class-collapse key (current behaviour) — the
# scanner must never crash on a classifier import issue.
try:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "normalize"))
    from cs_parsers.nikto import classify_nikto_header, extract_header_disclosure
except Exception:  # pragma: no cover
    def classify_nikto_header(_n, _v):
        return ("actionable", None)
    def extract_header_disclosure(_t):
        return None


# ─── Lazy import psycopg ────────────────────────────────────────────────
def _import_deps() -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
        from psycopg.types.json import Json
    except ImportError:
        print(
            "error: psycopg (psycopg3) required.\n"
            "  pip install --user --break-system-packages 'psycopg[binary]'",
            file=sys.stderr,
        )
        sys.exit(2)
    return psycopg, dict_row, Json


# ─── Constants ──────────────────────────────────────────────────────────

# Real-browser user agents rotated per tool invocation. Picked from
# Cloudflare's published UA distribution to look like ordinary traffic.
REAL_BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
]

def pick_ua() -> str:
    if STEALTH_UA:
        # Pin the single Chrome/131 UA — match the Mac stringent script
        # exactly so FortiGate sees identical fingerprint across requests.
        return STEALTH_FIXED_UA
    return random.choice(REAL_BROWSER_UAS)


# Tool budgets (per-chunk, not whole-scan).
NUCLEI_RATE_LIMIT = 30
NUCLEI_CONCURRENCY = 5
NUCLEI_TIMEOUT_S = 15
# ⛔ D-056 (2026-09-29, Howie, ABSOLUTE — "I do not want to try any kind of
# authentication-type attacks"): no default-credential logins, no password
# guessing, no auth-bypass probes, no token spraying, no template that logs in
# first — on any asset, at any tier. FOUND VIOLATED 2026-10-07 in Prodex's own
# load-balancer and Cloud IDS logs for the 17:47 prod heavy: nuclei's library
# sent default-login POSTs (Jellyfin /Users/authenticatebyname, JBoss jbpm
# j_security_check, Lutron "login=lutron&password=lutron", MagnusBilling, ...)
# and an auth-bypass check the IDS named. D-056's 09-29 audit read OUR probe
# code and never read this library — so every heavy scan on both instances had
# been doing it.
#
# Tags measured against nuclei-templates (2026-10-07): this list removes all
# 307 templates under http/default-logins/ plus the auth-bypass, credential-
# stuffing, token-spray and log-in-first ("authenticated") families. The three
# ids are login attacks the library does NOT tag as such (an XML-RPC password
# bruteforcer tagged only "fuzz", a "Default Login" CVE, a weak-password-
# recovery takeover).
#
# ⚠ KNOWN LIMIT, STATED NOT HIDDEN: a tag denylist over an externally-maintained
# library FAILS OPEN — a future login template that is mistagged runs until
# someone adds it here (spec 221 ruling ③ made the same point about FortiGate).
# The fail-closed fix is a content check of the listed templates before the run.
NUCLEI_AUTH_EXCLUDE_TAGS = (
    "default-login,default-logins,"
    "auth-bypass,authbypass,auth-bupass,login-bypass,authorization-bypass,authz-bypass,"
    "creds-stuffing,token-spray,authenticated,login-check,hardcoded-credentials,"
    "default-jwt,default-secret,broken-auth")
NUCLEI_AUTH_EXCLUDE_IDS = "wordpress-xmlrpc-brute-force,CVE-2025-26793,CVE-2025-47646"


def nuclei_exclusion_args(waf_detected: bool) -> list:
    """The ONE place nuclei exclusions are built. The scan command and the
    coverage-cursor listing both call this, so the corpus the cursor slices is
    exactly the corpus the run is allowed to fire. D-056 applies in BOTH
    branches — a WAF verdict must never re-admit a login attack."""
    base = "intrusive,dos,fuzz" if waf_detected else "dos"
    return ["-exclude-tags", base + "," + NUCLEI_AUTH_EXCLUDE_TAGS,
            "-exclude-id", NUCLEI_AUTH_EXCLUDE_IDS]


# ⛔ D-056, FAIL-CLOSED (2026-10-08, Howie: "make sure that there are no
# credentials in any scans" — and no bypass tricks or guessing either). The tag
# list above fails OPEN: 51 templates TITLED "Authentication Bypass" /
# "Hardcoded Credentials" carried none of its tags and ran in every heavy. So
# before nuclei is pointed at a target, every template it would run is READ by
# nuclei_auth_guard.py, and nuclei runs ONLY with `-t <the allowed list>` —
# never a bare -severity/-tags filter over the whole library. If the list cannot
# be produced, the chunk is REFUSED (recorded degraded, nothing sent). There is
# no fall-back to the full corpus: that fall-back is exactly how the denylist
# was the only thing standing between the library and the target.
NUCLEI_GUARD_REFUSED_RC = 97          # sentinel: nuclei was NOT run
NUCLEI_GUARD_REFUSED_REASON = "d056_guard_refused"

# ⛔ D-056, DETECTION ONLY (Howie, 2026-10-09). After #49, Prodex's load-balancer
# log still showed exploit checks with login tricks reaching demo.prodexlabs.com:
# a content check over a ~4,500-check library kept missing some. Howie's ruling:
# nuclei runs only checks that LOOK (exposed files, misconfiguration, technology
# and panel detection, TLS, DNS) and never sends exploit checks. See
# nuclei_auth_guard.DETECTION_DIRS. A CODE constant on purpose, not an env var:
# turning exploit checks back on is a reviewed change, not a setting.
NUCLEI_DETECTION_ONLY = True
NUCLEI_POLICY_SKIP_RC = 96            # sentinel: nothing left to run by policy
NUCLEI_POLICY_SKIP_REASON = "d056_detection_only"

# ⛔ D-056 for nikto, LOOK ONLY (Howie, 2026-10-09). run_nikto ran `-Tuning x6`
# with nikto's default plugins: login-bypass, injection and command-execution
# tests, a plugin that tries default passwords on any login prompt, one that
# uploads and deletes a file, and the Shellshock attack (61 requests in demo's
# 10-08/09 load-balancer log). nikto now runs only what nikto_look_only.py
# allows, every time. There is no switch back to the full set.
NIKTO_PROGRAM_DIR = "/opt/nikto/program"      # docker/Dockerfile clones nikto to /opt/nikto
NIKTO_GUARD_REFUSED_REASON = "d056_nikto_guard_refused"
# NOT a switch for nikto — run_nikto never reads it. It records that nikto's
# retired attack tests can no longer re-check the findings they made, so the
# open -> remediated delta-close must stay OFF, exactly as for detection-only
# nuclei. Setting it False while nikto is look-only would false-remediate.
NIKTO_LOOK_ONLY = True


def delta_close_on() -> bool:
    """May close_out mark not-re-observed findings remediated? Only when no
    tool is running a reduced set of checks under D-056."""
    return not (NUCLEI_DETECTION_ONLY or NIKTO_LOOK_ONLY)


def close_out_eligible(tool_status: dict) -> bool:
    """delta_close_eligible, except that a chunk skipped by D-056 detection-only
    does not count against the scan. Used for the close_out steps that act only
    on findings this scan DID re-observe (settle-regressed, regress-on-observed,
    finding-history). The open -> remediated close itself is separately OFF
    while NUCLEI_DETECTION_ONLY is on. Any other skip or a degradation still
    makes the scan ineligible."""
    # Match on the skip REASON, not the whole entry: close_out decorates entries
    # (cut_class, planned/actual chunk counts) before it asks.
    return delta_close_eligible({k: v for k, v in (tool_status or {}).items()
                                 if not (isinstance(v, dict) and v.get("skipped") == NUCLEI_POLICY_SKIP_REASON)})


def d056_screen_templates(severity_filter: str, tag_filter, waf_detected: bool):
    """(allowed_lines, refused, refusal, policy_skip).

    refusal is None when nuclei may run. policy_skip is set (and refusal None)
    when detection-only leaves this chunk nothing to run: that is a decision,
    not a failure, so the chunk is recorded skipped rather than degraded.

    Lists the chunk's corpus with the SAME flags as the run (so the denylist
    still applies first), keeps only detection checks, then reads every one.
    Any failure here is a refusal, never a pass.
    """
    try:
        import nuclei_auth_guard as _guard
    except Exception as e:  # noqa: BLE001 — a missing guard must refuse, not crash
        return [], [], f"the D-056 guard could not be loaded ({e!r})", None
    _tl = ["nuclei", "-tl", "-silent", "-severity", severity_filter]
    if tag_filter:
        _tl += ["-tags", tag_filter]
    _tl += nuclei_exclusion_args(waf_detected)   # same corpus as the run
    try:
        _rc, _out, _err = run_cmd(_tl, timeout=NUCLEI_CORPUS_WALL_S)
    except Exception as e:  # noqa: BLE001
        return [], [], f"nuclei -tl could not run ({e!r})", None
    if _rc != 0:
        return [], [], f"nuclei -tl failed (rc={_rc})", None
    # Only lines naming a template FILE are templates. nuclei also prints an
    # informational "Listing available ... templates for <dir>" line on stdout
    # (measured in production 2026-10-09); counted as a template it made a
    # 2-template chunk look 50% unreadable and refused it.
    _listed, _not_templates = _guard.template_lines((_out or "").splitlines())
    try:
        _outside = _guard.outside_corpus(_listed, nuclei_templates_dir())
        if _outside:
            return [], [], (f"{len(_outside)} listed template(s) are outside the corpus "
                            f"the guard reads — the guard is not looking where nuclei looks"), None
        if NUCLEI_DETECTION_ONLY:
            _listed, _exploit = _guard.detection_only(_listed, nuclei_templates_dir())
            if _exploit:
                log(f"  D-056 detection-only: {len(_exploit)} exploit check(s) not run; "
                    f"{len(_listed)} detection check(s) go to the guard")
            if not _listed and _exploit:
                return [], [], None, (f"detection-only: all {len(_exploit)} listed "
                                      f"template(s) are exploit checks")
        _allowed, _refused = _guard.screen(_listed, nuclei_templates_dir())
        _why = _guard.refusal_reason(len(_listed), _allowed, _refused)
    except Exception as e:  # noqa: BLE001
        return [], [], f"the D-056 guard raised ({e!r})", None
    return _allowed, _refused, _why, None

# 4.7 ruling ⑮ (2026-08-31), shipped 2026-09-01 UNGATED per ruling ㉑.
#
# 180 → 400. Measured on runs #2637/#2640/#2645/#2649, per chunk:
#     critical,high            9%   CUT   (7255 units — needs ~1909s, see ⑰′)
#     medium:cve              44%   CUT   → completes at 400s
#     medium:exposure,config  40%   CUT   → completes at 400s
#     medium:wordpress,cms    90%   CUT   → completes at 400s  ← 92/90/90 three runs
#     medium:php / tech      100%   ok    (29 and 10 units — seconds, not coverage)
#
# 400s completes THREE of the four cut chunks. Completing chunks exit early, so
# this is a ceiling not a cost: 30d baseline avg run is 917s against the 1800s
# cumulative ceiling, leaving ~880s of headroom.
#
# ⚠ The seconds above are derived by dividing nuclei's COUNTER units by its
# counter-units/sec. Those units cancel, so the seconds are real. Do NOT redo
# this arithmetic with a network req/s figure — nuclei's `requests` is ~3x
# actual sends (measured: 148 real vs 457 counted). Real contact is ~2.4 req/s
# against a configured cap of 5, which is why ruling ㉑ dropped ⑱′'s gate: the
# ban-exposure this was gated on was sized against a rate we never sent.
NUCLEI_CHUNK_WALL_S = 400

# ── nuclei corpus pre-warm (4.7 ruling 2026-09-10) ──────────────────────────
# nuclei downloads its template corpus on FIRST INVOCATION, into
# $HOME/nuclei-templates. MEASURED in the production image (toolchain-inventory
# run #4): ~21s, and HOME is /root at image-BUILD time but /github/home at RUN
# time — so docker/Dockerfile's pre-pull lands where nuclei never looks and is
# dead weight. Before this phase existed, the first nuclei call in a container
# was BASE_CHUNKS[0] — `critical,high` — so that download was spent INSIDE
# NUCLEI_CHUNK_WALL_S on the one chunk measured ~30s short of completing.
# ~21s of a ~30s shortfall.
#
# ⚠ ITS OWN TIMEOUT, deliberately NOT NUCLEI_CHUNK_WALL_S: a hanging GitHub
# fetch must not eat a chunk's budget or the cumulative one.
# ⚠ `or "..."` NOT `os.environ.get(k, "...")`. The two-arg form returns the
# default ONLY when the key is ABSENT. A GitHub Actions variable that EXISTS
# with an EMPTY value returns "", and int("") raises ValueError — at MODULE
# IMPORT, not inside the phase. That does not degrade a scan, it breaks EVERY
# scan on BOTH instances. Recorded trap: defaults differ by arrival path.
NUCLEI_CORPUS_WALL_S = int(os.environ.get("NUCLEI_CORPUS_WALL_S") or "180")
NUCLEI_CORPUS_FETCH_RETRIES = int(
    os.environ.get("NUCLEI_CORPUS_FETCH_RETRIES") or "2")

# ⛔ THIS IS AN *INPUT* FLOOR — "did we load a plausible corpus at all" — and it
# is NOT ruling 85's OUTPUT floor ("nuclei ran but did little"), which stays
# OPEN and SEPARATE. Do not let one absorb the other.
#
# An input floor needs no calibration: 13,203 templates against 0 or 200 is a
# bound that can be set today. It is stated as a LOOSE FLOOR, NOT a target.
# ⚠ Do NOT tighten it toward the observed count — that turns it into a
# per-corpus-version maintenance burden and starts failing the honest case,
# which is exactly how ㉟ went wrong.
# Observed 2026-09-10, production image, `nuclei -tl`: 13203.
# ⛔ THIS IS THE EMERGENCY ROLLBACK KNOB, so the empty-string trap matters most
# here: "define the variable, clear its value" is the natural way to reach for a
# rollback under pressure, and with the two-arg form that bricks every scan on
# both instances at import time instead of relaxing the floor.
NUCLEI_CORPUS_MIN_TEMPLATES = int(
    os.environ.get("NUCLEI_CORPUS_MIN_TEMPLATES") or "6000")
NUCLEI_URLS_PER_CHUNK = 40     # ~30-50s of work per chunk

# ── nuclei -stats (increment 2a, 4.7 ruling ⑭) — SHIPS DARK ─────────────────
# DEFAULT OFF, and the reason is a specific abort risk, not general caution.
#
# -stats writes progress to STDERR. is_tool_output_degraded() scans stderr for
# 7 reachability patterns ("i/o timeout", "connection refused", "connection
# reset", …) and returns a slug once STDERR_DEGRADED_MATCH_THRESHOLD (3) match.
# On the nuclei path a non-None b1_reason calls mark_tool_degraded AND RAISES
# DegradedRunError — which ABORTS THE SCAN. So if nuclei's stats output happens
# to report errored requests using any of those phrases three times, enabling
# -stats would start aborting scans on WAF-fronted targets. That is a bigger
# failure than the one we are instrumenting for.
#
# I have not seen nuclei's -stats output (cannot run nuclei in this sandbox),
# and guessing is what this whole workstream exists to stop. So: flag it off,
# turn it on for ONE observation run, read the persisted artifact, and only then
# decide whether the b1 stderr scan needs to exclude stats lines (increment 2b).
#
# ── DEFAULT FLIPPED ON, 2026-08-31 (increment 2b) ───────────────────────────
# The abort risk above was measured, not assumed away. Across the full logs of
# runs #2637 and #2640, with -stats armed on every chunk: ZERO matches on all
# seven reachability patterns. nuclei's stats output is JSON whose only
# error-ish field is a COUNT (`"errors":"0"`), which contains none of the
# vocabulary is_tool_output_degraded looks for. No stderr filter is needed.
# Set NUCLEI_STATS_ENABLED=false to turn it back off if that ever changes.
# ⚠ EMPTY MEANS "UNSET", NOT "FALSE". The workflow passes this env var on every
# run, so `os.environ.get(..., "true")` would NEVER see its default — a set-but-
# empty value returns "" and the flag reads False. That is exactly how the first
# 2b draft shipped a "default ON" that was off on every cron and every manual
# run with the box unchecked. Distinguish absent/empty (use the default) from an
# explicit "false" (honour the operator unchecking it).
_stats_env = os.environ.get("NUCLEI_STATS_ENABLED", "").strip().lower()
NUCLEI_STATS_ENABLED = (_stats_env in ("1", "true", "yes")) if _stats_env else True
NUCLEI_STATS_INTERVAL_S = int(os.environ.get("NUCLEI_STATS_INTERVAL_S") or "5")
# Yield floor (4.7 ⑲/④). Below this many requests a cut chunk is BROKEN, not
# partial. Generous on purpose: observed rps on real cut chunks is 4-7 and the
# smallest legitimately-complete chunk seen is 10 requests (medium:tech, #2637),
# so 5 sits under every real run and over zero. Calibrate from observed data.
NUCLEI_YIELD_MIN_REQUESTS = int(os.environ.get("NUCLEI_YIELD_MIN_REQUESTS") or "5")

NIKTO_PAUSE_S = 1
NIKTO_WALL_S = 600

FFUF_RATE = 50
FFUF_DELAY_RANGE = "0.1-0.3"
FFUF_CHUNK_WALL_S = 60
FFUF_WORDS_PER_CHUNK = 25

# Mid-scan ban-detection / rewind tuning.
REWIND_SECONDS = 30             # rewind window for soft-ban paranoia
MAX_REQUESTS_TOTAL = 8000        # hard ceiling across all tools
BAN_HTTP_CODES = {403, 429, 503, 521, 522, 523}  # WAF/CDN ban signals (status-only)

# ─── Cloud Armor block detection (2026-07-06) ───────────────────────────
# GCP Cloud Armor blocks with HTTP 400 + a generic Google body, NOT 403 — so a
# status-only set can't see it. Verified on prosalud: <script>/<img onerror>/
# single-encoded traversal all came back 400 (not 403). A bare 400 is a normal
# bad-request, so the tell is 400 AND the body signature TOGETHER — never status
# alone (that would false-positive on legit malformed requests). This is the
# detection primitive the P2 no-VPN gate + WAF-block accounting consume; pure.
ARMOR_BLOCK_SIGNATURE = "your client has issued a malformed or illegal request"


def is_armor_block(status_code: int, body: str | None) -> bool:
    """True iff a response is a Google Cloud Armor block: HTTP 400 AND the Google
    'malformed or illegal request' body. Status alone is NOT enough — Armor's 400
    is indistinguishable from a legit 400 without the body. Pure — tested."""
    return status_code == 400 and ARMOR_BLOCK_SIGNATURE in (body or "").lower()


def response_is_waf_blocked(status_code: int, body: str | None = None) -> bool:
    """Canonical 'did a WAF block this response?' predicate. True for the classic
    ban codes (BAN_HTTP_CODES) OR a Cloud Armor 400+signature block. Body is
    optional — omit it and only the status-code signals fire (Armor cannot be
    detected without the body, by design). Pure — tested."""
    return status_code in BAN_HTTP_CODES or is_armor_block(status_code, body)


# ─── ADR-001 — Validated-SHA key (convergent edition) ───────────────────
#
# Allowlist of (intensity, scanner_version) pairs whose emissions get
# stamped validation_status='validated'. Stored in the Postgres table
# public.scanner_validations, NOT here in the runner code.
#
# WHY THE TABLE INSTEAD OF AN IN-CODE DICT:
# Earlier draft (commit eebc45a, reverted before push 2026-06-08)
# tried VALIDATED_VERSIONS as an in-code set. That never converges:
# the commit that ADDS a SHA to the in-code list is itself a new commit
# with a new SHA. When that new commit runs, GITHUB_SHA = its_own_sha,
# which is NOT in the allowlist (only the old proven SHA is). So every
# future run writes 'unvalidated' — backfill stamps one run, then
# nothing validates again. Silent no-op.
#
# Moving the allowlist out of hashed code breaks the self-reference:
# validating a SHA is an INSERT, not a commit. HEAD doesn't move. The
# running SHA can validate itself. Real code changes still produce new
# SHAs that run 'unvalidated' until proven AND explicitly INSERTed —
# auto-invalidation is preserved.
#
# Schema: scripts/db/migrations/20260608a_scanner_validations.sql

def get_scanner_version() -> str:
    """Return the runner's git SHA from GITHUB_SHA env (GH Actions
    populates this on every workflow run) or 'unknown' if absent.
    Always full 40-char SHA — never abbreviate, the table-match
    is exact-string."""
    return os.environ.get("GITHUB_SHA") or "unknown"


def derive_validation_status(conn, intensity: str, sha: str) -> str:
    """Query public.scanner_validations. Returns 'validated' iff a row
    exists for (intensity, sha) AND that row is NOT retracted; else
    'unvalidated'.

    NEVER returns 'legacy' — that's reserved for rows that existed
    before migration 20260607a backfilled them.

    Trust-layer fix Part 2 (2026-06-13): added `retracted_at IS NULL`
    filter. Before this column existed (migration 20260613a), retraction
    was a notes-edit; this query would still return 'validated' for
    findings stamped with a retracted SHA. After the migration +
    this filter, the invariant is enforced AT WRITE TIME — no validated
    row can be stamped under a retracted SHA, and any subsequent
    re-emit demotes via UPSERT_FINDING_SQL's derive-on-write semantics.

    Fails loud if the table is missing (migration 20260608a not
    applied). Better to error than silently stamp everything
    'unvalidated' on a misconfigured deploy."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM public.scanner_validations "
            "WHERE intensity = %s "
            "  AND scanner_version = %s "
            "  AND retracted_at IS NULL",
            (intensity, sha),
        )
        return "validated" if cur.fetchone() else "unvalidated"

# Rotation regions are now loaded DYNAMICALLY from /etc/wireguard/*.conf
# at script startup. Pool size went from 12 → 205 after Howie's "All
# cities / All servers" Mullvad download 2026-05-31 — way more rotation
# headroom + no code edits needed when the pool changes.
#
# Earlier reasoning preserved for the record:
# - Threshold probe #82 showed bans hit at every rate tested
# - Cross-IP propagation burned Chicago without scanning it
# - Phoenix is on Tzulo ASN; most others are M247 / DataPacket
# - With 205 IPs we can rotate per-chunk (and eventually per-N-requests)
#   without ever waiting for cooldowns
def _load_rotation_regions(conf_dir: str = "/etc/wireguard",
                           shuffle: bool = True) -> list[str]:
    """Discover the rotation pool from .conf files in conf_dir.

    Returns the region names (filename without .conf), SHUFFLED by
    default so each scan uses a different subset of the (large) pool.
    Falls back to the original 5-region pool if the dir is missing.

    `shuffle=False` gives sorted/deterministic order (useful for tests).
    """
    try:
        names = sorted(p.stem for p in Path(conf_dir).glob("*.conf"))
        if names:
            if shuffle:
                random.shuffle(names)
            return names
    except Exception:
        pass
    # Fallback for local dev / when /etc/wireguard isn't populated
    return ["us-nyc", "us-chi", "us-atl", "us-dal", "us-lax"]

ROTATION_REGIONS = _load_rotation_regions()

# ─── Threshold probe mode ───────────────────────────────────────────────
# When THRESHOLD_PROBE_MODE=true in env, the scan runs in calibration mode:
# nuclei uses a per-chunk rate ladder (instead of fixed NUCLEI_RATE_LIMIT),
# and after each chunk completes we run a healthcheck on the SAME egress
# IP (before rotating) to detect whether that rate triggered a ban. nikto
# and ffuf are skipped — we're isolating the nuclei rate variable.
#
# Output: ctx.threshold_probe_results list with per-chunk
#   {chunk, rate, egress_ip, pre_chunk_code, post_chunk_code,
#    matches, rc, banned}
# logged to scan_metadata artifact for analysis.
#
# Fire via:  -e THRESHOLD_PROBE_MODE=true ./scripts/scanner/run_medium.py ...
# Or set as a step env var in scanner.yml's "Run Medium tier" step.
THRESHOLD_PROBE_MODE = os.environ.get("THRESHOLD_PROBE_MODE", "").lower() in ("true", "1", "yes")

# When THRESHOLD_PROBE_SAFE_ONLY=true (only meaningful WITH probe mode on),
# all 5 chunks use the `medium,tech` template tag — the one chunk that
# survived scans #82 + #87 without banning its IP. Confirms that the
# template content is the trigger, not rate or fingerprint. If all 5
# chunks come back HTTP 200 post-chunk, we have the smoking gun.
THRESHOLD_PROBE_SAFE_ONLY = os.environ.get("THRESHOLD_PROBE_SAFE_ONLY", "").lower() in ("true", "1", "yes")

# Per-chunk rate ladder when probe mode is active. Brackets the current
# default (30) below and above so a single scan maps the threshold curve.
THRESHOLD_PROBE_RATE_LADDER = [5, 15, 30, 50, 100]

# ─── Patient mode ──────────────────────────────────────────────────────
# Mirrors Howie's Mac runbook (RUNBOOK-CCC-Triple-Scan-2026-05-12) which
# runs the FULL nuclei template battery against FortiGate-protected targets
# and survives via patience: rate-limit 10, 5-sec delays between phases,
# wait 30 min before rotating egress when banned. Scans take 60-90 min
# but stay alive.
#
# Hypothesis: bans are velocity-driven, not source-IP-class-driven.
# Test by replicating the Mac tuning in cloud and seeing if broad-template
# scans survive on Mullvad IPs.
PATIENT_MODE = os.environ.get("PATIENT_MODE", "").lower() in ("true", "1", "yes")

# Seconds to sleep after a post-chunk healthcheck shows BANNED, before
# rotating to the next region. Mac runbook = 1800 (30 min). Tunable
# for faster experiments. Only used when PATIENT_MODE is true.
PATIENT_BAN_COOLDOWN_S = int(os.environ.get("PATIENT_BAN_COOLDOWN_S") or "1800")

# Seconds to sleep between chunks regardless of ban state. Mac runbook
# uses 5s between phases. Only used when PATIENT_MODE is true.
PATIENT_INTER_CHUNK_DELAY_S = int(os.environ.get("PATIENT_INTER_CHUNK_DELAY_S") or "5")

# Rate-limit override when PATIENT_MODE is true. Matches Mac runbook.
PATIENT_RATE_LIMIT = int(os.environ.get("PATIENT_RATE_LIMIT") or "10")

# ─── Softened rate (Plan A2 + B, 2026-05-31 PM) ────────────────────────
# Gentler nuclei rate for non-FortiGate targets that nevertheless have a
# WAF or are running WordPress. FortiGate gets full PATIENT (cooldowns
# + rotation recovery). These targets just need slower probing so the
# WAF doesn't silently 403-filter scanner-shaped requests.
#
# Origin: Scan B (CMI) 2026-05-31 PM. Default rate 30 against Pressable
# (which has generic WAF — 403s on attack strings, doesn't ban IPs).
# 0 new findings on a site with 44 known existing findings. Mac runbook
# uses --rate-limit 2 + per-phase delays against the same target and
# finds the WP plugin CVEs cleanly. Cloud rate of 5 is a defensive
# middle ground between cloud's broken 30 and Mac's gentle 2.
SOFTENED_RATE_LIMIT = int(os.environ.get("SOFTENED_RATE_LIMIT") or "5")

# ─── Stealth UA mode (advisor-brief audit fallout, 2026-05-31 PM) ──────
# Mirrors the Mac stringent script line 94: "Browser-like headers —
# looks authenticated, not like a scanner." Pins User-Agent to a single
# Chrome/131 string (vs our randomized pool) and drops nuclei rate to 2
# (vs PATIENT's 10, vs default 30). Step 1 of the two-step diagnostic
# test — Howie's refinement of my one-step proposal so we can isolate
# UA-vs-rate-vs-content as the surviving lever instead of flipping
# multiple variables at once.
STEALTH_UA = os.environ.get("STEALTH_UA", "").lower() in ("true", "1", "yes")
STEALTH_RATE_LIMIT = int(os.environ.get("STEALTH_RATE_LIMIT") or "2")
# Pinned UA matches the Mac runbook test-stringent-retest-2026-05-14.sh
# line 95 exactly. If we want to vary later, env-override-able.
STEALTH_FIXED_UA = os.environ.get(
    "STEALTH_FIXED_UA",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

# ─── Crawl-first mode (step 2 of the two-step diagnostic) ──────────────
# When true, runs katana to crawl the target FIRST, captures the URL
# list, then invokes nuclei with -list against the crawled URLs instead
# of -u target. Skips template-driven path enumeration entirely — the
# scanner never requests /wp-login, /admin, /.env, etc. unless katana
# discovered them via real links. This is what the Mac stringent script
# actually does (line: `Pass 1: critical+high only, rps=2, c=1, against
# 529 URLs`). Composable with STEALTH_UA — typical use is both together.
CRAWL_FIRST_MODE = os.environ.get("CRAWL_FIRST_MODE", "").lower() in ("true", "1", "yes")
# katana depth cap. Mac uses default (3). Bound it to keep crawl quick.
CRAWL_DEPTH = int(os.environ.get("CRAWL_DEPTH") or "3")
# katana wall (seconds). Crawl runs once at scan start, so budget enough.
CRAWL_WALL_S = int(os.environ.get("CRAWL_WALL_S") or "300")
# Spec 221 ruling ①: crawl-empty is DEGRADED, never a silent fall-back to
# path-enum. The crawl must yield at least this many URLs or the run degrades.
# Start conservative (floor=1 → only a truly-empty crawl degrades); tighten from
# OBSERVED healthy-crawl yields once the viability canary calibrates it — better
# to under-DEGRADE a thin-but-real crawl than over-DEGRADE a small legit site.
CRAWL_MIN_URLS = int(os.environ.get("CRAWL_MIN_URLS") or "1")
# Match the regions for which we've shipped WireGuard configs in the
# vpn-tools GH release. Add more by generating + uploading more confs.

# Small high-signal wordlist for ffuf — top dirs that high-signal but
# don't look like obvious vuln-scanner fingerprints (no /wp-admin, no
# /.git — Light already covers those).
FFUF_WORDS = [
    "api", "v1", "v2", "graphql", "rest",
    "admin", "console", "manager", "dashboard", "panel",
    "config", "settings", "uploads", "files", "download",
    "backup", "logs", "tmp", "test", "dev",
    "staging", "internal", "private", "old", "new",
    "beta", "demo", "docs", "swagger", "openapi",
    "health", "status", "ping", "monitor", "metrics",
    "actuator", "trace", "env", "info", "version",
    "login", "logout", "register", "auth", "oauth",
    "callback", "redirect", "proxy", "static", "assets",
    "images", "img", "media", "css", "js",
    "vendor", "node_modules", "build", "dist", "src",
    "webhook", "callback", "notify", "subscribe", "unsubscribe",
    "reports", "report", "export", "import", "sync",
    "queue", "task", "job", "worker", "cron",
    "stats", "analytics", "tracking", "telemetry",
    "cms", "blog", "post", "page", "article",
    "search", "filter", "tag", "category", "archive",
    "robots", "humans", "sitemap", "favicon", "manifest",
    "package", "composer", "Gemfile", "requirements", "Dockerfile",
]


# ─── S3 Part 2 (2026-06-18) — ffuf path-sensitivity classification ────────
#
# Curated, anchored — earn each entry, same discipline as #36 cross-source
# dedup. Never substring-broad: a wordlist hit on /env (no dot) is generic
# (already in FFUF_WORDS); only the literal `.env` (dotfile) is a secret.
# Adding an entry requires evidence that the path-class semantics are
# unambiguous — when in doubt, leave it out (it stays INFO under the
# generic case, which is the safe under-classify direction).
#
# Two tiers consumed by classify_ffuf_severity():
#   SECRET_PATHS  — exposure of these = serious (secrets / config /
#                   repo-private content reachable to anyone). 200 → HIGH.
#   ADMIN_PATHS   — privileged surface reachable to anyone. 200 → MODERATE.
# A 401/403 on EITHER tier downgrades to LOW (the path exists but is
# gated — inventory value, not active exposure). Redirects stay INFO.
#
# Matched case-insensitively against the fuzzed `word` (the wordlist entry,
# typically a single path component, occasionally nested like `.git/config`
# or `manager/html`). Anchored: matches the full word OR the trailing
# path component after a slash — never a substring inside another word.
# Examples (positive):    .env  ·  path/.env  ·  admin  ·  foo/admin
# Examples (negative):    myenv ·  .envrc ·  administrative ·  admin-panel

SECRET_PATHS_PATTERNS = (
    r"\.env",
    r"\.git",
    r"\.svn",
    r"\.hg",
    r"\.sql",
    r"\.bak",
    r"\.backup",
    r"dump\.sql",
    r"\.htpasswd",
    r"wp-config\.php",
    r"config\.php",
    r"id_rsa",
    r"\.aws/credentials",
    r"\.npmrc",
    r"\.pem",
    r"web\.config",
    r"\.DS_Store",
    r"backup\.zip",
    r"database\.yml",
    r"\.dockercfg",
)

ADMIN_PATHS_PATTERNS = (
    r"admin",
    r"administrator",
    r"manager/html",
    r"phpmyadmin",
    r"console",
    r"wp-admin",
    # .git/config is the specific config file — distinct from .git directory
    # (in SECRET above). On a host that exposes the whole .git, the SECRET
    # entry catches the directory; on a host that only exposes /.git/config
    # via a more narrow probe, this entry catches the file.
    r"\.git/config",
    r"actuator",
    r"swagger",
    r"api-docs",
)

# Build the anchored matchers. `^(?:.*/)?<pat>/?$` anchors to either the
# whole word OR the trailing path component after a slash. The optional
# trailing slash tolerates ffuf words with directory-style suffixes.
SECRET_PATH_RE = re.compile(
    r"^(?:.*/)?(?:" + "|".join(SECRET_PATHS_PATTERNS) + r")/?$",
    re.IGNORECASE,
)
ADMIN_PATH_RE = re.compile(
    r"^(?:.*/)?(?:" + "|".join(ADMIN_PATHS_PATTERNS) + r")/?$",
    re.IGNORECASE,
)


# ══ T4 = A (relay 152 / 303 / 304) — THE LANDING PAGE IS THE VERDICT ═════════
# ⛔ WHAT WE DID BEFORE: ffuf saw /swagger answer with a redirect and we emitted
# "Path exists (redirect → swagger/index.html)" at INFO — and stopped. A redirect is
# not a verdict; the thing at the end of it is. Howie's read of digest #130 called
# this out, and 152 specified one bounded follow-up.
#
# ⛔ SEVERITY FROM WHAT WE OBSERVED, NOT FROM A SIGNATURE WE TYPED (Howie's ruling A,
# relay 303). 152 said "200 with Swagger UI content" — but no swagger landing body
# exists anywhere in either estate (7768 Command artifacts searched, relay 302), and
# the only /swagger evidence is demo.testfire.net, the public TRAINING target, at 302
# with length 0. Writing a content test now would mean inventing the bytes. So:
#     200 + text/html   -> the documentation answered  -> MODERATE (LOW if staging)
#     200 + other type  -> something answered           -> LOW
#     401 / 403 / 404   -> gated or absent              -> INFO, as today
# and the BODY IS RECORDED so the content confirmation can be written from real
# bytes in its own turn.
#
# ⛔ ROE: on-host, ONE hop, GET only, never off eTLD+1, never retried (152's gate).
_SEV_RANK_FFUF = {"INFO": 1, "LOW": 2, "MODERATE": 3, "MODERATE-HIGH": 4,
                  "HIGH": 5, "CRITICAL": 6}
_FOLLOWUP_WORDS = frozenset({"swagger", "admin", "actuator", "graphql", "openapi"})
FOLLOWUP_BODY_MAX = 4096


def followup_severity(status: int, content_type: str | None, is_staging: bool) -> str:
    """PURE. The severity of what the redirect LANDED ON, from observed facts only.

    ⚠ No content signature. `content_type` is a header the server sent; "Swagger UI
    content" is a judgement about bytes we have never captured."""
    ct = (content_type or "").split(";")[0].strip().lower()
    if status == 200:
        if ct in ("text/html", "application/xhtml+xml"):
            return "LOW" if is_staging else "MODERATE"
        return "LOW"
    if 200 <= status < 300:
        # 4.7's 306 nit, folded. My first version had `status in (200, 204)`, so a
        # 204 with a text/html header scored MODERATE - "the documentation answered"
        # about a response DEFINED to have no body. A non-200 2xx is "something
        # answered", which is exactly the LOW the 200+other-type branch already gives.
        return "LOW"
    return "INFO"


def _same_site(url: str, hostname: str) -> bool:
    """One hop, and it must stay on the host we were asked to scan. ⛔ Never off
    eTLD+1 — the standing rule, enforced here rather than trusted."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        # ⚠ NARROW ON PURPOSE. My first version caught bare Exception, and when
        # `urllib.parse` was not imported the NameError was swallowed as "off-host":
        # the guard failed CLOSED, which is the safe direction, and silently gave the
        # wrong answer for every legitimate target. A fail-closed guard that cannot
        # distinguish "unsafe" from "broken" tells you nothing when it fires.
        return False
    h = (hostname or "").lower()
    return bool(host) and (host == h or host.endswith("." + h) or h.endswith("." + host))


def follow_path_redirect(ctx, word: str, redirect_to: str, is_staging: bool):
    """ONE GET on the redirect target. Returns (status, content_type, severity) or None.

    Records the landing response as a `path_followup` artifact — the same shape the
    refusal capture uses — so the content confirmation turn has real bytes."""
    if word not in _FOLLOWUP_WORDS or not redirect_to:
        return None
    # ⛔ ctx.web_host, NOT ctx.hostname — an existing pin caught this the moment I
    # wrote it (test_canonical_host_wiring: "any https://{ctx.hostname} left in CODE is
    # a missed call site"). ctx.hostname is the asset's IDENTITY; ctx.web_host is where
    # the web layer actually answers, and the two differ on the hosts this follow-up is
    # most likely to fire on. The pin is the ⑭′ lesson: pure tests passed while the
    # wiring was wrong, so the wiring gets its own assertion.
    target = urllib.parse.urljoin(f"https://{ctx.web_host}/", redirect_to)
    if not _same_site(target, ctx.web_host):
        log(f"  follow-up SKIPPED — {target} is off-host (one hop, same site only)")
        return None
    rc, stdout, _ = run_cmd(
        ["httpx", "-u", target, "-silent", "-no-color", "-json", "-sc", "-ct",
         "-timeout", "10", "-H", "Accept-Encoding: identity"], timeout=15)
    if rc != 0 or not stdout.strip():
        log("  follow-up: transport failure — not retried (one hop, by design)")
        return None
    try:
        rec = json.loads(stdout.strip().splitlines()[0])
    except (ValueError, IndexError):
        return None
    status = int(rec.get("status_code") or 0)
    ctype = rec.get("content_type") or ""
    body = rec.get("body") or ""
    ctx.artifacts.append(("path_followup", "json", json.dumps({
        "schema": 1, "word": word, "from": redirect_to, "url": target,
        "status": status, "content_type": ctype,
        "body_snippet": body[:FOLLOWUP_BODY_MAX],
        "truncated": len(body) > FOLLOWUP_BODY_MAX,
    })))
    sev = followup_severity(status, ctype, is_staging)
    log(f"  follow-up: {target} -> {status} {ctype or '(no type)'} => {sev}")
    return status, ctype, sev


def classify_ffuf_severity(word: str, url: str, status: int) -> str:
    """S3 Part 2 (2026-06-18) — assign severity by (path-sensitivity × status).
    Replaces the blanket `severity='INFO'` at the ffuf per-path emit site,
    so a real hit on /.env (HIGH) or /admin (MODERATE) surfaces above the
    INFO noise floor.

    Matrix:
      path class       200/204         401/403          301/302/307
      SECRET_PATH      HIGH            LOW              INFO
      ADMIN_PATH       MODERATE        LOW              INFO
      generic          INFO            INFO             INFO

    Other statuses default to INFO. Anchored regex match on `word` —
    substring matches inside other words (e.g. `myenv` matching `.env`,
    `administrative` matching `admin`) are excluded. Empty word → INFO.

    SECRET wins on overlap: if a word somehow matches both tiers (rare
    today; reserved for edge cases like a new entry being mis-classified),
    the higher classification applies.

    The `url` parameter is currently unused — kept in the signature so a
    future enrichment that checks the response URL (e.g. for path traversal
    in the redirect) can land without a call-site change.

    Pure function — testable without subprocess. The matrix lives entirely
    in the call site of the helper; promotion logic isn't smeared across
    multiple decision points.
    """
    if not word:
        return "INFO"
    # Redirects: stay INFO regardless of path class. The catch-all-redirect
    # case (#33) is suppressed before reaching here; a non-catch-all 30x is
    # low signal (target exists, intentionally redirects elsewhere — not a
    # direct exposure or privileged-surface hit).
    if status in (301, 302, 307):
        return "INFO"

    is_secret = bool(SECRET_PATH_RE.match(word))
    is_admin = bool(ADMIN_PATH_RE.match(word))

    if status in (200, 204):
        if is_secret:
            return "HIGH"
        if is_admin:
            return "MODERATE"
        return "INFO"

    if status in (401, 403):
        if is_secret or is_admin:
            return "LOW"
        return "INFO"

    # Any other status (404 shouldn't be in ffuf -mc, but defensive; 500s
    # could appear if ffuf -mc is widened later) → INFO.
    return "INFO"


# ─── Data classes ───────────────────────────────────────────────────────
@dataclass
class MediumFinding:
    check_name: str
    title: str
    severity: str
    category: str
    description: str
    tags: list[str] = field(default_factory=list)
    cwe: list[int] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    raw_excerpt: str | None = None
    # 4.7 I2 — parser-native intra-source dedup key. check_name stays UNIQUE per
    # finding (drives finding_id); this shared key is what the dedup view collapses
    # on. Overloads normalized_key (same-fact semantics); COALESCE guard in the
    # UPSERT so a cross-source curated key is never overwritten.
    normalized_key: str | None = None


@dataclass
class ScanContext:
    descriptor: dict
    hostname: str
    asset_id: str
    scan_run_id: str
    queue_id: str
    intensity: str
    # ─── Canonical host for HTTP-layer phases (4.7 rulings 77-82) ────────
    # Empty means "no canonical redirect resolved" -> web_host falls back to
    # hostname, i.e. exactly the pre-change behaviour. Only ever set when
    # canonical_host.resolve_canonical_host() AUTHORISED a rewrite: the target
    # is in the same registrable domain AND resolves to an identical IP set.
    #
    # Deliberately NOT a rename of `hostname`. `hostname` remains the asset's
    # own name and is what identity, logging, finding attribution, the
    # FortiGate fingerprint match and the validate-mode allowlist all use.
    # Only the phases that actually send HTTP requests read `web_host`.
    http_host: str = ""
    # Diagnostics from the resolution, merged into tool_status so a rewritten
    # Host is never invisible in the record.
    canonical_diag: dict[str, Any] = field(default_factory=dict)
    waf_detected: bool = False
    waf_kind: str | None = None  # 'fortiweb', 'cloudflare', 'akamai', etc. — from wafw00f
    # 4o: wafw00f's stated reason when its verdict is "generic" (_wafw00f_generic_reason).
    waf_generic_reason: dict | None = None
    tech_stack: set[str] = field(default_factory=set)  # lowercased techs from httpx -td
    # 4.7 ⑭′.4 — what the nuclei plan COULD have been vs what it was, set at
    # plan time and merged into the nuclei tool_status entry on every outcome
    # path. Without it a plan shrunk by a blocked tech-detect is internally
    # consistent and indistinguishable from a legitimately smaller plan.
    chunk_plan_meta: dict[str, Any] = field(default_factory=dict)
    # nuclei corpus pre-warm verdict (4.7 2026-09-10). False ⇒ the corpus
    # failed its INPUT floor and nuclei chunks MUST NOT run. A chunk that
    # COMPLETES is recorded `ok` regardless of yield — there is no floor on the
    # completion path (see mark_tool_ok_evidenced) — so a clean scan against an
    # empty or partial template set feeds the autocloser and closes findings as
    # REMEDIATED. Detection after the fact leaves the damage done.
    corpus_prewarm_ok: bool = True
    # #31 stamp: the corpus PRESENT at scan time, not the one the build wanted.
    corpus_prewarm_meta: dict[str, Any] = field(default_factory=dict)
    # Per-tool diagnostics a phase wants persisted. Needed because mark_tool_ok
    # REPLACES ctx.tool_status[name], so anything written into that entry by
    # the phase body is clobbered when run_phase credits the phase afterwards.
    tool_diag: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Outcome slug from detect_tech_stack: the tech_source on success, or the
    # failure reason. Read by run_nuclei_chunked to explain a shrunken plan
    # WITHOUT consulting tool_status, which is not the same dict across the
    # cumulative-heavy recorder boundary.
    tech_detect_status: str = ""
    findings: list[MediumFinding] = field(default_factory=list)
    tools_run: list[str] = field(default_factory=list)
    artifacts: list[tuple[str, str, str]] = field(default_factory=list)
    response_codes: Counter = field(default_factory=Counter)
    total_requests: int = 0
    egress_ips_seen: list[str] = field(default_factory=list)
    rotation_count: int = 0
    ban_events: list[dict] = field(default_factory=list)  # log of detected bans
    region_idx: int = 0  # cursor into ROTATION_REGIONS
    # Threshold probe (only populated when THRESHOLD_PROBE_MODE=true).
    # One dict per nuclei chunk: rate, egress_ip, pre/post HTTP code, banned bool.
    threshold_probe_results: list[dict] = field(default_factory=list)
    # ADR-001 Step 4 — per-tool completeness map. After each tool runs,
    # a narrow predicate decides whether the tool actually produced real
    # output. {tool_name: {"ok": True} | {"degraded": "<reason_slug>"}}.
    # Written to scan_run.tool_status at close-out.
    tool_status: dict[str, dict] = field(default_factory=dict)
    # Scanner-degradation forensics (SPEC_SCANNER_DEGRADATION_HARDENING.md
    # 2026-06-12 — Bug C). Populated by run_medium.py and written to
    # scan_run.{egress_ip, vpn_config_used, rotation_log} at close-out
    # OR degraded_out. Survives forensics queries instead of forcing
    # every "why didn't this find X" to re-read the GH Actions log.
    egress_ip_initial: str | None = None     # first egress observed post-bringup
    vpn_config_used: str | None = None       # initial WireGuard region/config
    # push-421 — one entry per exit the start-of-scan reachability check
    # tried (the start exit, then each backup), written into rotation_log so
    # the forensics read shows WHICH exit finally carried the scan.
    start_check: list[dict] = field(default_factory=list)
    healthcheck_failures: list[dict] = field(default_factory=list)
    rotation_storm: bool = False             # tripped when ban_events or
                                             # healthcheck_failures hits 500 cap
    # Batch 2 step c (SPEC_SCANNER_DEGRADATION_HARDENING.md Part 3):
    # set True when SKIP_VPN env was passed (validate-mode run, no
    # Mullvad tunnel). rotate_vpn short-circuits when True (no tunnel
    # to rotate). ensure_healthy_egress overrides max_rotations to 0
    # so any health failure aborts immediately — the validate run is
    # PRISTINE-or-NOTHING, never "rotated to find another path."
    validate_mode: bool = False
    # Live scan progress (note 103 2026-06-24). Set in run() once we have
    # the DSN. flush_progress() opens its OWN short-lived autocommit conn
    # per call (the main scan conn is deferred until close_out per the
    # 2026-05-30 idle-close lesson, and we don't want progress writes to
    # interact with the main scan transaction). dsn=None → flush_progress
    # is a no-op (validate-mode runs + unit tests).
    dsn: str | None = None
    # planned_steps — expected phase list, written ONCE after Phase 1 so
    # build_chunk_plan can produce the actual nuclei chunk names. Honest
    # about auth_gated skips (ffuf/nikto/non-tech nuclei excluded when
    # auth_gated). None = not yet computed; portal renders without a
    # total ("Scanning…") until it lands.
    planned_steps: list[str] | None = None
    # #33 (2026-06-16) — ffuf catch-all redirect calibration. Set at the
    # start of run_ffuf_chunked by detect_ffuf_catchall_redirect(): if the
    # target redirects a known-random path with 301/302/307, the redirect
    # Location is the catch-all baseline. Per-path ffuf findings whose
    # redirect_to == this baseline get suppressed at emit time (they all
    # mean the same fact: "this host redirects everything here") and
    # collapsed into one summary INFO finding. EXACT-equality match —
    # distinct redirects and 200/204/401/403 matches still emit
    # individually as before. None = no catch-all detected → suppression
    # is a no-op, per-path emission unchanged.
    ffuf_catchall_redirect: str | None = None
    # Count of per-path ffuf findings suppressed because they matched the
    # catch-all baseline. Drives the collapsed summary finding at end of
    # run_ffuf_chunked.
    ffuf_catchall_count: int = 0
    # S3 Part 1 (2026-06-18) — ffuf catch-all STATUS calibration. Generalizes
    # #33's redirect-only catch-all to also capture a blanket non-discriminating
    # status (403 from a FortiGate-fronted asset, 401 from a uniformly
    # auth-gated host, 200 from a SPA / soft-404 host). detect_ffuf_catchall
    # probes 2 random paths; if BOTH return the same non-404 status, that
    # status is the catch-all baseline. Per-path ffuf findings matching the
    # baseline get suppressed at emit time (one fact, not N phantoms) and
    # collapsed into ONE summary finding at end of run_ffuf_chunked.
    # EXACT-status-equality only — distinct statuses still emit individually
    # (a real signal that survives a blanket-deny host). None = no catch-all
    # status detected → suppression is a no-op, per-path emission unchanged.
    ffuf_catchall_status: int | None = None
    # Size/hash refinement (edit #2, 2026-07-06): the STABLE body size of the
    # catch-all soft-404 (both random calibration probes agreed). When set,
    # status-suppression also requires the result's body size to match — so a
    # real same-status/different-size route survives. None = size can't
    # discriminate (path-variable body) → status-only suppression, no regression.
    ffuf_catchall_size: int | None = None
    # Count of per-path ffuf findings suppressed because their status matched
    # ffuf_catchall_status. Drives the collapsed status summary finding at
    # end of run_ffuf_chunked.
    ffuf_catchall_status_count: int = 0

    # S3 Part 2 (relay 177/182) — the PATH-ECHOING catch-all, e.g. oauth2-proxy
    # 302ing every path to /oauth2/start?rd=<that path>. (base, echo_param), or
    # None when the host is not path-echoing. Distinct from
    # ffuf_catchall_redirect, which is the CONSTANT-Location case and keeps its
    # exact-equality predicate untouched. Both can be None; they are never both
    # set, because a constant Location means L1 == L2 and an echoing one means
    # L1 != L2.
    ffuf_catchall_pattern: "tuple[str, str] | None" = None
    # Suppressed-by-pattern count, drives its own collapsed summary finding.
    ffuf_catchall_pattern_count: int = 0
    # 438 (2026-11-13) — what the calibration probes answered, each
    # (status, location, size); one entry when the first got no answer. Kept so
    # the log says it and a skipped path check records the right reason.
    ffuf_calibration_probes: "tuple | None" = None
    # #32 (2026-06-16) — set True the FIRST time any tool successfully
    # gets a real HTTP response from the target (wafw00f verdict
    # parsed / httpx tech-detect parsed / nuclei chunk completed with
    # rc=0). Used by ensure_healthy_egress as a prior-tool-success
    # short-circuit: if a later pre-chunk gate fails its retries +
    # rotations, and we already PROVED target reachability earlier in
    # this run, the gate bypasses to healthy instead of skipping the
    # chunk. Per advisor 2026-06-16: 'uses same-run ground truth.'
    # Downside: assumes reachability persisted — won't catch a real
    # mid-scan block; that's what the httpx-based probe re-test in
    # ensure_healthy_egress is for. Layered defense, not either-or.
    target_proven_reachable: bool = False
    # #24 Phase 2 (2026-06-15): read from asset_surface.auth_gated at
    # scan start. True if the asset is fronted by an identity provider
    # login (Entra / Okta / Auth0 / Cognito / B2C / etc) — derived by
    # import_asm_to_surface.py's compute_auth_gated() via title +
    # cert-SAN AND-gate. When True, skip nikto + ffuf entirely + skip
    # non-tech nuclei chunks (the unauth attack surface doesn't exist
    # — only the IdP login page does). Keep wafw00f + httpx +
    # nuclei[tech] (fingerprint the IdP infra cleanly). A skipped tool
    # is recorded via mark_tool_skipped — NOT degraded, NOT ok. Run
    # stays scan_quality='clean' (skipped is a third state). Fail-safe
    # default: False (run everything) when the asset_surface read fails
    # or no row exists.
    auth_gated: bool = False

    @property
    def web_host(self) -> str:
        """Host for phases that actually send HTTP requests (4.7 ruling 77-79).

        Falls back to `hostname`, so every uncertain or unauthorised canonical
        resolution behaves exactly as it did before this existed. Only a
        resolution that PASSED the two-condition boundary sets `http_host`.

        Use this for wafw00f / httpx[-td] / nuclei / nikto / ffuf targets.
        Do NOT use it for identity, logging, finding attribution, the
        FortiGate hostname match, or the validate-mode allowlist — those are
        statements about the ASSET, not about which vhost answers.
        """
        return self.http_host or self.hostname


# ─── Canonical-host resolution (4.7 rulings 77-82) ──────────────────────
#
# One cheap HEAD at scan start decides which Host the HTTP-layer phases
# should use. See canonical_host.py for the full rationale and the
# authorisation boundary; this is only the IO half.
#
# Re-resolved EVERY scan and never persisted (ruling 79): a stored
# canonical_host would repeat the device-class-flip failure class of
# stamping a derived value that then goes stale silently.

CANONICAL_PROBE_TIMEOUT_S = 12


def _canonical_probe(host: str) -> tuple[int, str | None] | None:
    """HEAD the host; return (status, Location) or None on any failure.

    Deliberately does NOT follow redirects (-L absent) — we want to observe
    the redirect, not chase it. Returning None fails closed upstream.
    """
    # pick_ua() is the module's UA helper. BROWSER_UA is NOT a module global
    # here — it is a LOCAL inside the nikto function, so referencing it raised
    # NameError, which the caller swallowed as `probe_raised`. Live run #459
    # failed closed on exactly that: correct behaviour, zero benefit.
    rc, stdout, _stderr = run_cmd(
        ["curl", "-sS", "-o", os.devnull, "-D", "-", "-A", pick_ua(),
         "--max-time", str(CANONICAL_PROBE_TIMEOUT_S), f"https://{host}/"],
        timeout=CANONICAL_PROBE_TIMEOUT_S + 5,
    )
    if rc != 0 or not stdout:
        return None
    status = None
    location = None
    for line in stdout.splitlines():
        line = line.strip()
        if line.upper().startswith("HTTP/") and status is None:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
        elif line.lower().startswith("location:"):
            location = line.split(":", 1)[1].strip()
    if status is None:
        return None
    return status, location


def _resolve_a_records(host: str) -> list[str] | None:
    """A/AAAA set for `host`, or None if it cannot be resolved."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return None
    ips = sorted({i[4][0] for i in infos if i and i[4]})
    return ips or None


def resolve_web_host(ctx: "ScanContext") -> None:
    """Set ctx.http_host when a canonical redirect is AUTHORISED.

    Every other outcome leaves ctx.http_host empty, so ctx.web_host falls
    back to the asset hostname — byte-for-byte the pre-change behaviour.
    """
    known_assets = _known_asset_hosts(ctx)
    verdict = resolve_canonical_host(
        ctx.hostname,
        probe=_canonical_probe,
        resolve_ips=_resolve_a_records,
        is_known_asset=lambda h: h in known_assets,
    )
    ctx.canonical_diag = {
        "outcome": verdict.outcome,
        "reason": verdict.reason,
        **({"redirect_to": verdict.redirect_to} if verdict.redirect_to else {}),
        **verdict.diag,
    }
    if verdict.outcome == USE_CANONICAL:
        ctx.http_host = verdict.http_host
        log(f"  canonical host: {ctx.hostname} → {verdict.http_host} "
            f"({verdict.reason}) — HTTP phases will use the canonical vhost")
    elif verdict.redirect_to:
        log(f"  canonical host: staying on {ctx.hostname} "
            f"(redirects to {verdict.redirect_to}; {verdict.reason})")
    else:
        log(f"  canonical host: staying on {ctx.hostname} ({verdict.reason})")


def _known_asset_hosts(ctx: "ScanContext") -> set[str]:
    """Owned+confirmed_live asset hostnames, for boundary condition 1.

    Best-effort: an unavailable DB yields an EMPTY set, which only makes the
    boundary STRICTER (condition 1 can never be satisfied), so a lookup
    failure cannot authorise a redirect it otherwise would not.
    """
    dsn = ctx.dsn or os.environ.get("SUPABASE_DSN")
    if not dsn:
        return set()
    try:
        psycopg, _dict_row, _Json = _import_deps()
        with psycopg.connect(dsn, connect_timeout=10) as conn:
            rows = conn.execute(
                "select asset_id from public.assets "
                "where ownership='owned' and discovery_status='confirmed_live'"
            ).fetchall()
        return {r[0].strip().lower() for r in rows if r and r[0]}
    except Exception as exc:  # noqa: BLE001 — stricter-on-failure by design
        log(f"  canonical host: asset lookup failed ({type(exc).__name__}); "
            f"boundary condition 1 unavailable this run")
        return set()


# ─── Tool-status helpers (ADR-001 Step 4) ───────────────────────────────
#
# A degraded flag means "tool FAILED," NEVER "tool worked, found nothing."
# Only wire detectors that key on unambiguous failure (help-banner-on-bad-args,
# parse-error, absence-of-verdict-line). Do NOT wire empty-output detectors
# on tools where empty is a healthy outcome (e.g. nuclei against a clean
# stack legitimately returns empty stdout). Per Howie 2026-06-07: a detector
# that cries wolf on healthy runs trains the team to ignore 'degraded' and
# defeats the regime.
#
# Each detector is named `tool_is_degraded(...)` and returns
# (False, "")  if the tool's output looks like a real scan
# (True,  "<reason>") if a failure shape is recognized.


# ─── Live scan progress (note 103, 2026-06-24) ─────────────────────────
#
# Three helpers + ctx fields make scan_run.tool_status / tools_run /
# updated_at observable mid-run. The portal polls scan_run every ~4s and
# renders a "N/M steps · current tool" bar that advances on REAL tool
# completion (no fake timer). close_out remains the authoritative final
# write — these flushes are additive and best-effort: any DB failure is
# logged and swallowed so the scan continues regardless.
#
# Architectural note: flush_progress opens its OWN short-lived autocommit
# connection per call from ctx.dsn. The main scan conn is deferred until
# close_out (per the 2026-05-30 Supabase idle-close lesson — scan #35
# discovered idle conns get dropped after 7 min and we used to open at
# scan-start which broke long scans). A separate per-call conn keeps
# progress writes orthogonal to the main scan transaction's lifecycle
# AND inherits the same best-effort discipline (connection-refused →
# log + continue, never raise).


def _open_progress_conn(ctx: "ScanContext"):
    """Open a short-lived autocommit conn for a single progress write.
    Returns the live conn or None on any failure (best-effort).

    Defensive on ctx.dsn — test fixtures may use minimal mock contexts
    that don't carry the live-progress fields. getattr keeps the
    best-effort hook from breaking those tests.
    """
    dsn = getattr(ctx, "dsn", None)
    if not dsn:
        return None
    try:
        psycopg, dict_row, _Json = _import_deps()
        return psycopg.connect(
            dsn, row_factory=dict_row, autocommit=True, connect_timeout=5
        )
    except Exception as e:  # pragma: no cover — connection-time failures
        log(f"  progress flush: connect failed (non-fatal): "
            f"{type(e).__name__}: {e}")
        return None


def flush_progress(ctx: "ScanContext") -> None:
    """Best-effort incremental progress flush — UPDATE scan_run with the
    current tool_status + tools_run + updated_at=now(). Called after each
    mark_tool_ok / mark_tool_skipped / mark_tool_degraded so the portal's
    ScanProgress poller sees per-step completion as it happens.

    GUARANTEES (per note 103 §Part 1):
      - Opens its OWN short-lived autocommit conn (does not interfere
        with the main scan transaction, which doesn't even exist yet
        during tool runs — deferred-conn pattern per 2026-05-30).
      - ALL failures swallowed (try/except, log, continue). A failed
        progress write MUST NOT fail the scan.
      - No-op if ctx.dsn is not set (validate-mode + unit tests).
      - Touches ONLY tool_status + tools_run + updated_at. Never status /
        completed_at / findings_added — close_out remains the
        authoritative final write of those columns.
      - scan_run_id cast `::uuid` (load-bearing per note 103 trap list;
        matches the #35 `aa7c98f` cast pattern).
    """
    if not getattr(ctx, "dsn", None):
        return
    conn = _open_progress_conn(ctx)
    if conn is None:
        return
    try:
        _psycopg, _dict_row, Json = _import_deps()
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE public.scan_run "
                "SET tool_status = %s, "
                "    tools_run   = %s, "
                "    updated_at  = now() "
                "WHERE scan_run_id = %s::uuid",
                (
                    Json(ctx.tool_status or {}),
                    list(ctx.tools_run),
                    str(ctx.scan_run_id),
                ),
            )
    except Exception as e:
        log(f"  progress flush failed (non-fatal): "
            f"{type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:  # pragma: no cover
            pass


def _emit_chunk_progress(ctx, chunks_total: int) -> None:
    """A′ — push a provisional progress snapshot for the running nuclei phase.

    Best-effort in the same sense as flush_progress: a progress write must
    never fail a scan. Silently no-ops when the phase is not running under the
    registry executor (direct legacy invocation, validate-mode, unit tests),
    because only the executor installs the callback.

    Counting is deliberately derived from the recorder's OWN accumulated
    tool_status rather than from the loop index: entries appear there exactly
    when a chunk terminates, so "resolved" cannot drift into meaning "started".
    """
    emit = getattr(ctx, "emit_chunk_progress", None)
    if emit is None:            # not the recorder ⇒ not under the executor
        return
    try:
        from phase_contract import ProgressPayload
        entries = [(k, v) for k, v in (getattr(ctx, "tool_status", {}) or {}).items()
                   if isinstance(v, dict) and k.startswith("nuclei")]
        ok = sum(1 for _k, v in entries if v.get("ok") is True)
        cut = sum(1 for _k, v in entries if v.get("partial") is True)
        resolved = ok + cut
        if resolved == 0 or resolved > chunks_total:
            # Nothing terminated yet, or the plan grew past its snapshot —
            # either way do not render a denominator we cannot stand behind.
            return
        emit(ProgressPayload(
            phase_name="nuclei",
            chunks_resolved=resolved,
            chunks_total=chunks_total,
            chunks_ok=ok,
            chunks_cut=cut,
            per_chunk=tuple(
                {"name": k,
                 "outcome": "ok" if v.get("ok") is True else "partial"}
                for k, v in entries),
        ))
    except Exception as e:      # noqa: BLE001 — progress never fails a scan
        log(f"  chunk progress emit failed (non-fatal): "
            f"{type(e).__name__}: {e}")


def flush_planned_steps(ctx: "ScanContext") -> None:
    """Best-effort one-shot write of ctx.planned_steps to scan_run.
    Called once after Phase 1 (detect_waf + detect_tech_stack) when
    build_chunk_plan can produce the actual nuclei chunk names and
    auth_gated is known so ffuf/nikto inclusion is honest.

    Same best-effort discipline as flush_progress: own conn, swallow
    failures, no-op if dsn not set or planned_steps not computed.
    """
    if not getattr(ctx, "dsn", None) or getattr(ctx, "planned_steps", None) is None:
        return
    conn = _open_progress_conn(ctx)
    if conn is None:
        return
    try:
        _psycopg, _dict_row, Json = _import_deps()
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE public.scan_run "
                "SET planned_steps = %s, updated_at = now() "
                "WHERE scan_run_id = %s::uuid",
                (Json(list(ctx.planned_steps)), str(ctx.scan_run_id)),
            )
    except Exception as e:
        log(f"  planned_steps flush failed (non-fatal): "
            f"{type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:  # pragma: no cover
            pass


def build_planned_steps(ctx: "ScanContext") -> list[str]:
    """Compute the expected phase/tool list for a medium run, given the
    current ctx (tech_stack + auth_gated populated from Phase 1). Mirrors
    the actual run() dispatch order in scripts/scanner/run_medium.py so
    the portal denominator matches reality.

    auth_gated DROPS ffuf + nikto + non-tech nuclei chunks (those won't
    really attempt a scan — they get marked skipped at runtime). The
    spec called for "reflect the real plan, not a fixed 12."

    THRESHOLD_PROBE_MODE skips nikto + ffuf (the run() flow already
    short-circuits them under probe mode).

    Pure function — no side effects on ctx. Safe to call repeatedly or
    in tests.
    """
    steps: list[str] = ["wafw00f", "httpx[-td]"]
    if CRAWL_FIRST_MODE:
        steps.append("katana")
    # corpus_prewarm runs immediately before the nuclei chunks in run().
    # ⚠ It MUST be in this list as well as in run(): this function is the
    # portal's denominator, and a phase that executes but is not planned is
    # the #2637 bug (planned_steps short, so the ScanProgress card has no row
    # for it and its state cannot render).
    steps.append("corpus_prewarm")

    # nuclei chunks — only the chunk names that'll actually attempt a scan.
    # build_chunk_plan returns (sev, tag, desc) tuples; chunk_name must
    # match the per-chunk format used in run_nuclei_chunked (L2005):
    #   f"nuclei[{sev}{':'+tag if tag else ''}]"
    nuclei_chunks = build_chunk_plan(ctx)
    for sev, tag, _desc in nuclei_chunks:
        # Mirror the auth_gated per-chunk skip (run_medium L2018):
        # auth_gated targets only run the medium:tech chunk; everything
        # else is intentionally skipped from the plan.
        if ctx.auth_gated and tag != "tech":
            continue
        chunk_name = f"nuclei[{sev}{':'+tag if tag else ''}]"
        steps.append(chunk_name)

    if THRESHOLD_PROBE_MODE:
        return steps

    # nikto — single tool; auth_gated skips it from the plan entirely.
    if not ctx.auth_gated:
        steps.append("nikto")

    # ffuf — chunked wordlist; auth_gated skips the whole tool from the
    # plan. Chunk names match the format in run_ffuf_chunked (L2421):
    #   f"ffuf[{len(words)}w]#{i+1}"
    # Slice EXACTLY the same way the runner does so the names don't
    # drift (the last chunk has fewer words than the rest).
    if not ctx.auth_gated:
        ffuf_chunks = [
            FFUF_WORDS[i:i + FFUF_WORDS_PER_CHUNK]
            for i in range(0, len(FFUF_WORDS), FFUF_WORDS_PER_CHUNK)
        ]
        for i, words in enumerate(ffuf_chunks):
            steps.append(f"ffuf[{len(words)}w]#{i+1}")

    return steps


def mark_tool_ok(ctx: ScanContext, tool_name: str) -> None:
    """DEPRECATED (4.7 ruling 84, spec 220) — credits success with NO evidence.

    This docstring used to read "Record that a tool produced real output",
    which the signature cannot check: there is no parameter through which
    output could be supplied. Measured 2026-09-03, both instances, all
    history: 211 of 211 clean-completion nuclei chunks claimed ok with zero
    evidence.

    Migrate call sites to mark_tool_ok_evidenced(). This function is deleted
    once the last one moves — that deletion is the GATE that makes evidence
    structurally required, not aspirational.
    """
    ctx.tool_status[tool_name] = {"ok": True}
    # Live scan progress (note 103): best-effort flush so the portal's
    # ScanProgress poller sees this step complete. No-op if ctx.dsn unset.
    flush_progress(ctx)


def mark_tool_ok_evidenced(
    ctx: ScanContext, tool_name: str, evidence: Evidence,
    *, elapsed_s: float | None = None, reason: str = "completed",
) -> None:
    """Record tool success WITH the evidence for it. 4.7 rulings 83-87.

    `evidence` is REQUIRED and has no default — a caller cannot skip the
    decision. Where a tool genuinely exposes no yield signal, the caller must
    say so explicitly via Evidence.unmeasurable(reason), which records the gap
    in tool_status instead of hiding it behind a bare ok:true.
    `grep unmeasurable` over the call sites IS the enumerable list of tools
    still lacking a floor.

    ⚠ PHASE 1 RECORDS ONLY — no floor, no DEGRADED, no behaviour change. The
    clean-path ratio floor (ruling 85) cannot be calibrated yet because
    history holds zero clean-path counts; measurement must ship first and
    supply the calibration data. The verdict stays `ok` here regardless of how
    poor the evidence looks.
    """
    entry: dict = {"ok": True}
    entry.update(evidence.to_status())
    # #39: elapsed + reason on the COMPLETION path so observed_rate is
    # derivable from chunks that FINISHED, not only ones that were cut.
    if elapsed_s is not None:
        entry["elapsed_s"] = elapsed_s
        entry["reason"] = reason
    ctx.tool_status[tool_name] = entry
    # Live scan progress (note 103): best-effort flush so the portal's
    # ScanProgress poller sees this step complete. No-op if ctx.dsn unset.
    flush_progress(ctx)


# Cap on stderr captured into ctx.artifacts (per Howie A′ design 2026-06-15)
# 64KB is generous for tool-specific error output (nikto's longest
# observed stderr is ~250B; the cap mostly protects against a runaway
# tool that floods stderr with thousands of error lines). The GH-log
# tail (the "belt-and-suspenders" half) caps lower (4KB) — log lines
# stay readable. If a real failure ever exceeds 64KB, that's diagnostic
# in itself (rotation storm of errors → revisit the cap then).
MARK_DEGRADED_STDERR_ARTIFACT_CAP_BYTES = 64 * 1024  # 64KB
MARK_DEGRADED_STDERR_LOG_CAP_BYTES = 4 * 1024        # 4KB


def mark_tool_skipped(ctx: ScanContext, tool_name: str, reason: str) -> None:
    """Record that a tool was INTENTIONALLY SKIPPED (not run, not degraded).

    Third state alongside {"ok": True} and {"degraded": "<slug>"}:
        {"skipped": "<reason_slug>"}

    Examples of reasons:
        "auth_gated"  — target is an IdP login page, no unauth attack surface
        (future)      — other policy-based skip classes

    LOAD-BEARING distinction: a SKIPPED tool is NOT degraded. The scan
    correctly chose not to run it because it cannot produce useful output
    against this target class. Routing skipped to degraded would re-create
    the "degraded flag means tool worked within its budget" anti-pattern
    (see nikto_is_degraded docstring on the target_error_limit split).
    The 2026-06-15 [1] fix established three states for accurate
    forensics; this 2026-06-15 #24 fix extends that to the skip case.

    Set-equality invariant: callers MUST append to tools_run BEFORE
    calling this (same lockstep as mark_tool_degraded). assert_tool_
    status_invariant is value-blind on the set check, so "skipped"
    entries satisfy it as long as the key is present.

    scan_quality semantics: a run with only ok + skipped statuses stays
    scan_quality='clean'. degraded_out is only triggered by raise
    DegradedRunError, which mark_tool_skipped DOES NOT raise. Therefore
    findings from auth-gated runs (wafw00f + httpx + nuclei[tech])
    remain validatable, which is correct — those tools' output IS clean,
    we just chose not to run the others.

    NO stderr kwarg (unlike mark_tool_degraded) — skipped tools didn't
    execute, there's no stderr to capture.
    """
    ctx.tool_status[tool_name] = {"skipped": reason}
    # Live scan progress (note 103): best-effort flush.
    flush_progress(ctx)


def mark_tool_partial(
    ctx: ScanContext,
    tool_name: str,
    degradation,
    *,
    matches: int = 0,
    stderr: str | None = None,
    stats: dict | None = None,
) -> None:
    """Record a BOUND CUT — the tool ran correctly and OUR wall clock stopped
    it before it finished the scoped work. 4.7 ruling ① on spec 198.

    Writes the FOURTH tool_status shape:

        {"ok": false, "partial": true,
         "reason": "wall_clock_cut_180s", "coverage": "unknown", "matches": 3}

    Every field earns its place:

      ok=false     LOAD-BEARING. Migration 20260828a gates note-127 autoclose on
                   `tool_status -> tool ->> 'ok' = 'true'`. A cut-short chunk
                   must never license closing a finding it did not look for.
                   This single field is what fixes the spec-198 defect.
      partial=true Distinguishes "we cut it off, results are a real subset" from
                   "the tool failed, results are garbage". Both are ok=false, so
                   the autocloser treats them identically (correct), but a
                   portal, report or future rules engine needs to tell them
                   apart — conflating them destroys the coverage story.
      reason       Provenance. Names the bound that cut, not a failure.
      coverage     Bucketed, never a ratio (4.7 ruling ③). See degradation.py.
      matches      Findings BANKED before the cut. Non-zero here is the honest
                   record "found N things but did not finish looking" — 4.7
                   ruling ② confirmed that is coherent, not contradictory.

    Does NOT raise. That is the whole point: raising DegradedRunError here would
    kill the scan on the first timed-out chunk and lose every later phase.
    Callers pass a Degradation from wall_clock_degradation(); this asserts the
    disposition rather than trusting the call site, so a future caller cannot
    quietly route an abort-class reason through the non-fatal path.
    """
    if not getattr(degradation, "is_partial", False):
        # RAISES, deliberately — 4.7 ruling ⑧. This is a PROGRAMMING error, not
        # a runtime condition: someone routed an abort- or degrade-class reason
        # through the one path that does not abort, which is precisely the
        # laundering the typed-disposition design exists to prevent. Failing
        # loud catches it in CI or on first run; log-and-continue would ship the
        # bug silently wearing a legitimate-looking status.
        #
        # "But this path's whole purpose is not to abort" — two different
        # aborts. Scan-abort (production behaviour on a real harm condition) is
        # what we avoid here. Execution-abort on misuse is wanted everywhere.
        # Operational safety is the OUTER layer's job: run_phases catches
        # unexpected exceptions per phase, so a bug here degrades one phase
        # rather than killing the scan. The check itself stays strict.
        raise ValueError(
            f"mark_tool_partial called with a non-PARTIAL_OK disposition "
            f"({getattr(degradation, 'disposition', degradation)!r}) for "
            f"{tool_name!r}. This is a programming error: a bound-cut producer "
            f"must mint PARTIAL_OK via wall_clock_degradation(), and an "
            f"abort/degrade reason needs mark_tool_degraded() instead.")
    entry = {
        "ok": False,
        "partial": True,
        "reason": degradation.reason,
        "coverage": degradation.coverage,
    }
    if matches:
        entry["matches"] = matches
    if stats:
        # EVIDENCE alongside the verdict (increment 2b). The bucket is what
        # consumers branch on — 4.7 ruling ③ was explicit that a raw ratio must
        # not BE the verdict. But bucketing alone collapses "92%, a hundred
        # requests from finishing" into the same value as 51%, and on run #2637
        # that 92% chunk was `medium:wordpress,cms` against a WordPress target:
        # the single most actionable number in the run. Keeping the counts means
        # a reader can see WHICH cut chunks were nearly done — that is the whole
        # basis of the wall-clock proposal.
        for k in ("requests", "total", "percent", "rps"):
            if stats.get(k) is not None:
                entry[k] = stats[k]
    ctx.tool_status[tool_name] = entry
    flush_progress(ctx)
    if stderr:
        # Capture stderr on the partial path too. Beyond forensics this is the
        # instrument for increment 2 (4.7 ruling ④): nuclei runs with -silent,
        # which suppresses its request/template stats, so we do not yet know
        # what a killed nuclei actually emits. Persisting it means the NEXT
        # live run tells us the real format instead of us guessing one.
        capped_artifact = stderr[:MARK_DEGRADED_STDERR_ARTIFACT_CAP_BYTES]
        ctx.artifacts.append((f"{tool_name}_stderr", "text", capped_artifact))
        capped_log = stderr[:MARK_DEGRADED_STDERR_LOG_CAP_BYTES]
        log(f"{tool_name} partial stderr ({len(stderr)}B, "
            f"showing first {len(capped_log)}B): {capped_log}")


def mark_tool_degraded(
    ctx: ScanContext,
    tool_name: str,
    reason: str,
    *,
    stderr: str | None = None,
) -> None:
    """Record that a tool failed in a recognized way. reason is a stable
    machine-readable slug (snake_case) — downstream reports group on it.

    2026-06-15 (Howie A′ design): optional `stderr=` kwarg captures the
    failed tool's stderr to two surfaces:
      1. ctx.artifacts as ('<tool>_stderr', 'text', stderr[:cap]) — flushed
         to scan_run_artifacts via the existing flush loops (clean path
         at write_findings_and_artifacts and degraded path at degraded_out
         via flush_artifacts_to_db). No 3-tuple → 4-tuple refactor needed.
      2. log(stderr[:cap]) — lands in GH Actions log too, so forensics
         survive even if the DB write fails.

    Capped at MARK_DEGRADED_STDERR_ARTIFACT_CAP_BYTES (artifact) and
    MARK_DEGRADED_STDERR_LOG_CAP_BYTES (log) to prevent a chatty tool
    from bloating scan_run_artifacts or the GH log tail.

    Keyword-only + Optional → backward-compatible. Existing ~25 call
    sites across run_light + run_medium continue to work unchanged;
    sites with stderr in scope can opt in one line at a time.

    Surfaced by myordersauth prod (d0cbe39e) + test (bd2cef8f) 2026-06-14:
    both degraded as nikto runtime_error but the actual `+ ERROR:` line
    that triggered the detector lives in nikto stderr, which was
    captured in no surface anywhere — not GH logs (line 1602's
    'unconditional' log is gated behind the success branch), not the DB
    (ctx.artifacts only carries stdout, and degraded path discards it
    via rollback even when present). [1] diagnosis was dead-end without
    this capture path.
    """
    ctx.tool_status[tool_name] = {"degraded": reason}
    # Live scan progress (note 103): best-effort flush. Done BEFORE
    # the stderr capture below so the portal sees the degraded status
    # ASAP even if stderr serialization is slow.
    flush_progress(ctx)
    if stderr:
        # Truncate at cap; full stderr is preserved upstream in run_cmd's
        # return value if anything else wants the full bytes.
        capped_artifact = stderr[:MARK_DEGRADED_STDERR_ARTIFACT_CAP_BYTES]
        ctx.artifacts.append(
            (f"{tool_name}_stderr", "text", capped_artifact)
        )
        # Smaller cap for the log — GH log lines stay readable. The
        # full bytes are in the artifact; this is the eyeball-in-CI view.
        capped_log = stderr[:MARK_DEGRADED_STDERR_LOG_CAP_BYTES]
        log(f"{tool_name} stderr ({len(stderr)}B, "
            f"showing first {len(capped_log)}B): {capped_log}")


def nikto_is_degraded(stdout: str, stderr: str, rc: int) -> tuple[bool, str]:
    """Bug D + Bug E detector. Reads BOTH stdout AND stderr.

    Catches two recognized failure shapes:

    1. **help_text_returned** (original Bug D, 2026-06-07 AM): nikto
       prints its short usage banner on Getopt::Long flag rejection
       or ambiguity. Keys on the EXACT phrases in nikto's short help.
       Banner can land on either stream depending on nikto version.

    2. **runtime_error** (Bug E, added 2026-06-07 PM after scan_run
       c14e2fe2 exposed the blind spot): nikto can scan the target,
       print a valid header, and THEN crash in a plugin (e.g. report
       plugin failing to open the -output file). The header-presence
       check would falsely read healthy. Keys instead on any
       `+ ERROR:` line — nikto's own error-line convention.

       IMPORTANT — nikto routes `+ ERROR:` lines to STDERR (verified
       on scan_run c14e2fe2: stderr was 221B starting with
       "+ ERROR: Unable to open '' for write:" while stdout was only
       136B and contained no error). The detector MUST inspect both
       streams; reading stdout alone false-negatived c14e2fe2 the
       first time this detector was written.

       Explicitly excludes `+ ERROR: Host maximum execution time` —
       that's routine time-boxing (the `-maxtime` cap doing its job)
       and would cry-wolf on every capped run, repeating the
       nuclei-empty mistake. Per Howie's rule: a degraded flag must
       mean tool FAILED, never "tool worked within its budget."

       Does NOT key on `rc` alone. `-maxtime` can set rc != 0 even
       when the scan was healthy.

    3. **module_not_found / no_scan_output** (added 2026-06-10 after
       scan_run 47bbdbff): upstream nikto dies AT STARTUP when a
       required Perl module is missing, printing bare
       `ERROR: Required module not found: JSON` lines — note: NO
       leading `+ `, so the `+ ERROR:` check (shape 2) never fires.
       This is exactly the failure the advisor warned about when the
       apt→upstream binary swap landed ("detector tuned against apt
       2.1.5 — verify still fires on upstream"): it stamped ok:true
       on runs a981526e (6/9, the 0864fd3 mint evidence) and 47bbdbff
       (6/10) where nikto scanned NOTHING. Durations told the truth:
       apt-nikto testfire runs ~1040-1060s; both upstream runs ~485s
       — a real nikto pass had silently vanished from the runtime.

       Two checks close the class:
       a. exact-phrase `Required module not found` → module_not_found
       b. positive-evidence fallback: rc != 0 AND no "Nikto v" banner
          in stdout → nikto never even started → no_scan_output.
          Cry-wolf safe: maxtime-capped runs print the banner before
          rc goes non-zero; healthy runs have rc == 0.

    4. **target_error_limit** (added 2026-06-15 after scan_run
       78a94f11): nikto has its own internal 20-consecutive-errors
       budget. When the TARGET (not nikto's own machinery) rejects 20
       requests in a row, nikto emits TWO specific stderr lines and
       quits gracefully with partial coverage:
         + ERROR: *** Error limit (20) reached for host, giving up. ***
         + ERROR: *** Consider using mitmproxy to avoid TLS fingerprinting. ***
       Surfaced on myordersauth-test (Azure App Service + Entra) — nikto
       ran 444s, reached ~5% coverage, hit the error limit, terminated
       with partial findings ("3 errors and 4 items reported").

       DESIGN NOTE (advisor 2026-06-15, important): this is its OWN
       degraded reason — NOT runtime_error, NOT 'ok'. Three states:
         - 'ok'                 → tool worked within OUR budget
         - 'runtime_error'      → tool CRASHED (Bug E class)
         - 'target_error_limit' → TARGET blocked us partway through
       Tempting trap: route error-limit to the maxtime-style exclude
       list and mark clean. WRONG. maxtime = "worked within OUR -maxtime
       budget" (clean is honest). error-limit = "target blocked us at
       5% coverage" (incomplete is honest). Per this detector's docstring
       rule: 'a degraded flag must mean tool FAILED, never tool worked
       within its budget.' A target-blocked partial-coverage run with
       5% reach is NOT "worked within budget" — it's incomplete because
       of an external denial. Treating it as 'ok' would re-create the
       success-shaped-lie class.

       Implementation: priority order matters. Check error-limit FIRST
       (more specific), then fall through to the generic `+ ERROR:`
       runtime_error catch. The error-limit pattern is two distinct
       lines that appear together; matching either marks the run.

    Verified post-fix against stored fixtures (all in scan_run history):
      - 7f8b18e8 / 1256B help banner (pre-Bug-D-fix) → help_text_returned
      - c14e2fe2 / rc=2 write-crash (stderr 221B)   → runtime_error
      - 7bd3bbf9 / healthy 1595B scan output         → ok
      - 47bbdbff / rc=1 module-not-found (85B stderr) → module_not_found
      - synthesized maxtime-only run (header + items + Host max exec
        ERROR + clean End Time) → ok (cry-wolf guard)
      - 78a94f11 / 148B "Error limit (20) reached" stderr → target_error_limit
    """
    combined = stdout + "\n" + stderr
    if "Note: This is the short help output" in combined:
        return True, "help_text_returned"
    if "Use -H for full help text" in combined:
        return True, "help_text_returned"
    if "Required module not found" in combined:
        return True, "module_not_found"
    # target_error_limit takes precedence over runtime_error — more
    # specific reason. Two stderr lines that appear together when
    # nikto's 20-consecutive-error budget is exhausted by the target.
    # Either line alone is sufficient evidence (defensive — nikto could
    # add/remove the secondary mitmproxy hint in a future version, the
    # primary "Error limit" is the load-bearing signal).
    if "Error limit (" in combined and "reached for host" in combined:
        return True, "target_error_limit"
    if "Consider using mitmproxy to avoid TLS fingerprinting" in combined:
        return True, "target_error_limit"
    for line in combined.splitlines():
        s = line.strip()
        if s.startswith("+ ERROR:"):
            # Skip the benign maxtime-cap line. Match generously on
            # the literal "Host maximum execution time" phrase so
            # cosmetic phrasing changes (different numbers, etc.) all
            # match.
            if "Host maximum execution time" in s:
                continue
            # target_error_limit is handled above as its own reason —
            # don't double-fire here. The earlier checks already
            # returned if either pattern matched.
            return True, "runtime_error"
    if rc != 0 and "Nikto v" not in stdout:
        # Non-zero exit AND nikto never printed its banner → it died
        # before scanning anything (startup crash class). The banner
        # check keeps maxtime-capped runs (banner present, rc != 0)
        # out of this bucket.
        return True, "no_scan_output"
    return False, ""


def ffuf_is_degraded(out_blob: str | None, parsed: dict | None) -> tuple[bool, str]:
    """ffuf is degraded only when the OUTPUT FILE can't be read (handled
    inline as 'unreadable') or the JSON has no `results` key at all.
    `results == []` is healthy — it just means no path in the chunk matched.
    Per Howie's rule: NEVER flag empty-found as degraded."""
    if out_blob is None:
        return True, "output_unreadable"
    if parsed is None:
        return True, "parse_failed"
    if "results" not in parsed:
        return True, "results_key_missing"
    return False, ""


def wafw00f_is_degraded(stdout: str, rc: int) -> tuple[bool, str]:
    """wafw00f always emits either a '[+] ' positive verdict line or
    '[-] No WAF detected by the generic detection'. If neither is in
    the output, something went wrong (network failure, unsupported
    target, etc.). rc != 0 with no verdict is also degraded — but
    rc==1 with a clean 'No WAF' verdict is healthy (wafw00f exits 1
    when no WAF found, weirdly)."""
    if "[+] " in stdout:
        return False, ""
    if "No WAF detected by the generic detection" in stdout:
        return False, ""
    if "is behind a" in stdout or "is behind " in stdout:
        # Older wafw00f phrasing — still a positive identification
        return False, ""
    return True, "no_verdict"


# ─── Subprocess helpers ─────────────────────────────────────────────────
def _timeout_stream_as_text(raw) -> str:
    """Decode a TimeoutExpired.stdout/.stderr buffer to str.

    ⚠ THE TRAP THIS EXISTS FOR. `subprocess.run(..., text=True)` decodes the
    RESULT object, but on timeout it raises TimeoutExpired built from the raw
    buffered bytes — so `e.stdout` is **bytes even under text=True**. Verified
    empirically on 2026-08-29, not assumed.

    Returning those bytes unchanged would be a silent-failure of exactly the
    kind spec 198 is about: the nuclei parser tests `line.startswith("{")`, and
    every line of a bytes object stringifies as `b'{"template-id": ...'`, which
    fails that test. Partial parsing would yield ZERO findings and look for all
    the world like it had worked. test_wall_clock_partial.py pins the decode.
    """
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def parse_nuclei_stats(stderr: str) -> dict | None:
    """Extract nuclei's LAST progress emission from stderr. Increment 2b.

    Written against the REAL format, observed on runs #2637/#2640 — not guessed.
    `-stats` emits JSON (not the human-readable "Requests sent: N" a blind regex
    would have looked for, which is exactly why 2a shipped emit-only first):

        {"duration":"0:02:35","errors":"0","hosts":"1","matched":"0",
         "percent":"9","requests":"687","rps":"4",
         "startedAt":"...","templates":"3799","total":"7255"}

    ⚠ TWO TRAPS, both found in live data:

    1. The LAST LINE IS NOT THE LAST STATS LINE. run_cmd appends its own
       "\\ntimeout after 180s" to stderr on the cut path, so naive
       `splitlines()[-1]` gets our text and json.loads raises. Take the last
       line that starts with '{'.
    2. Values are STRINGS, not numbers — "requests":"687". int() them.

    Returns None when no stats line is present at all (flag off, nuclei too
    fast to emit, or a genuinely empty stderr) — the caller must treat that as
    "cannot say", never as zero.
    """
    if not stderr:
        return None
    for line in reversed(stderr.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            raw = json.loads(line)
        except Exception:
            continue                      # ragged/truncated line — keep looking
        out = {}
        for k in ("requests", "total", "percent", "templates", "matched",
                  "errors", "rps"):
            v = raw.get(k)
            if v is None:
                continue
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                pass
        if raw.get("duration"):
            out["duration"] = raw["duration"]
        return out or None
    return None


def coverage_bucket_from_stats(stats: dict | None) -> str:
    """Bucket a chunk's coverage (4.7 ruling ③) from parsed stats.

    Ruling ③ said BUCKET, never a raw ratio, because our counts were estimates
    built on estimates. That reasoning is weaker here — `percent` is nuclei's
    own number, not ours — but the bucket stays the verdict because it is what
    consumers should branch on. The raw counts ride ALONGSIDE as evidence (see
    the call site), because bucketing alone flattens "92%, a hundred requests
    from finishing" into the same value as 51%, and on run #2637 that 92% chunk
    was the WordPress one on a WordPress target — operationally the single most
    actionable number we have.

    Prefers nuclei's own `percent`; falls back to requests/total. Returns
    UNKNOWN when neither is available — never guesses.
    """
    if not stats:
        return COVERAGE_UNKNOWN
    pct = stats.get("percent")
    if pct is None:
        req, total = stats.get("requests"), stats.get("total")
        if not req or not total:
            return COVERAGE_UNKNOWN
        pct = (req * 100) // total
    if pct >= 100:
        return COVERAGE_COMPLETE
    if pct >= 50:
        return COVERAGE_PARTIAL_SIGNIFICANT
    return COVERAGE_PARTIAL_MINIMAL


def nuclei_yield_floor_failed(stats: dict | None) -> str | None:
    """4.7 ruling ⑲/④ — did the chunk do MEANINGFUL WORK, or was it broken?

    Orthogonal to "did it finish". A chunk killed by the wall clock having sent
    ~0 requests is not partial work; it is a BROKEN chunk that also got cut —
    WAF banned us at chunk start, template load failed, DNS timed out. Recording
    that as PARTIAL would claim partial coverage we never had, so yield-floor
    failure WINS over the cut and the caller records DEGRADED instead.

    Floor is deliberately generous. Observed rps on real cut chunks is 4–7
    (#2637), so a 180s chunk that did any work at all sends hundreds of
    requests; the smallest legitimately-complete chunk we have seen is 10
    (`medium:tech`). NUCLEI_YIELD_MIN_REQUESTS=5 sits below every observed real
    run and above zero — it catches "nothing happened", not "slow".
    Recalibrate from data, not from the configured rate: rps observed is not
    the rps we ask for.

    Returns a reason slug, or None when the floor is met / cannot be judged.
    Absent stats -> None: unmeasurable is not the same as failed.
    """
    if not stats:
        return None
    req = stats.get("requests")
    if req is None:
        return None
    if req < NUCLEI_YIELD_MIN_REQUESTS:
        return f"yield_floor_failed_{req}_requests"
    return None


def run_cmd(cmd: list[str], timeout: int = 30, input_str: str | None = None,
            env_extra: dict | None = None) -> tuple[int, str, str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            input=input_str, env=env,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as e:
        # 4.7 ruling ② on spec 198 — RETAIN partial output. subprocess.run
        # kills the child and re-communicates on timeout, so TimeoutExpired
        # carries everything the tool wrote before the kill. Discarding it (the
        # pre-2026-08-29 behaviour, `return 124, "", ...`) threw away real,
        # already-detected findings — on Command run #2624 that was 4 nuclei
        # chunks × 180s of scanning, destroyed rather than merely truncated.
        #
        # Callers get rc=124 AND the partial stream. A caller that parses
        # line-oriented output must tolerate a truncated final line; see
        # parse_nuclei_jsonl().
        return (124,
                _timeout_stream_as_text(e.stdout),
                _timeout_stream_as_text(e.stderr) + f"\ntimeout after {timeout}s")
    except FileNotFoundError as e:
        return 127, "", f"command not found: {cmd[0]} — {e}"
    except Exception as e:
        return 1, "", f"unexpected: {e!r}"


def log(msg: str) -> None:
    print(f"[run_medium] {msg}", file=sys.stderr)


# ─── Egress IP + VPN rotation ──────────────────────────────────────────
def capture_egress_ip() -> str | None:
    for url in ("https://api.ipify.org", "https://ifconfig.me",
                "https://icanhazip.com"):
        rc, stdout, _ = run_cmd(["curl", "-s", "--max-time", "5", url], timeout=8)
        if rc == 0:
            ip = stdout.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
                return ip
    return None


def capture_vpn_config_used() -> str | None:
    """Return the active WireGuard interface name (e.g. 'us-atl-wg-001') by
    asking the wg tool. Used by run() to populate ctx.vpn_config_used so
    scan_run.vpn_config_used isn't NULL when VPN is up (Bug C).

    Returns None on any error — caller falls back gracefully.
    """
    rc, stdout, _ = run_cmd(["wg", "show", "interfaces"], timeout=5)
    if rc != 0:
        return None
    iface = stdout.strip().split()[0] if stdout.strip() else ""
    return iface or None


def note_ban_event(ctx: ScanContext, event: dict) -> None:
    """Append a ban event with the 500-entry cap (advisor ruling Q2).

    When the cap is hit, flips ctx.rotation_storm=True and stops
    appending. rotation_storm is independent evidence of severe
    degradation and is surfaced in rotation_log."""
    hit = cap_aware_append_ban(ctx.ban_events, ctx.rotation_storm, event)
    if hit:
        ctx.rotation_storm = True
        log(f"  rotation storm: ban_events cap hit "
            f"({MAX_BAN_EVENTS}) — further events dropped")


def note_healthcheck_failure(ctx: ScanContext, event: dict) -> None:
    """Same shape as note_ban_event but for healthcheck failures."""
    hit = cap_aware_append_healthcheck_failure(
        ctx.healthcheck_failures, ctx.rotation_storm, event
    )
    if hit:
        ctx.rotation_storm = True
        log(f"  rotation storm: healthcheck_failures cap hit "
            f"({MAX_HEALTHCHECK_FAILURES}) — further events dropped")


def build_rotation_log(ctx: ScanContext) -> dict:
    """Build the scan_run.rotation_log jsonb payload from ctx state.

    Schema: {count, distinct_egress_ips, ban_events, healthcheck_failures,
             rotation_storm}. See migration 20260612a column COMMENT.
    """
    return {
        "count": ctx.rotation_count,
        "distinct_egress_ips": list(ctx.egress_ips_seen),
        "ban_events": list(ctx.ban_events),
        "healthcheck_failures": list(ctx.healthcheck_failures),
        "rotation_storm": ctx.rotation_storm,
        # push-421 — the start-of-scan reachability check's trail (empty when
        # the start exit answered first try, as it does on a healthy scan).
        # getattr keeps heavy's slimmer context safe if the field is absent.
        "start_check": list(getattr(ctx, "start_check", [])),
    }


def rotate_vpn(ctx: ScanContext) -> bool:
    """Rotate to the next region in ROTATION_REGIONS. Best-effort —
    returns True on success, False on failure. Failures are non-fatal:
    the scan continues on the current tunnel.

    Validate-mode short-circuit (batch 2 step c): when ctx.validate_mode
    is True (SKIP_VPN env was set, runner is on direct GH Actions egress
    with no Mullvad tunnel), there's no tunnel to rotate. Return False
    immediately so the caller treats it as a failed rotation. Combined
    with the max_rotations=0 cap in ensure_healthy_egress, this means
    any health failure in validate-mode aborts on first detect — no
    pointless rotation attempts against a tunnel-less interface, no
    cosmetic noise in the log.
    """
    if ctx.validate_mode:
        log("rotate_vpn: validate_mode — rotation suppressed (no tunnel to rotate)")
        return False

    ctx.region_idx = (ctx.region_idx + 1) % len(ROTATION_REGIONS)
    region = ROTATION_REGIONS[ctx.region_idx]
    log(f"→ rotating VPN to {region}")

    # The vpn_rotate.sh script is shipped alongside this scanner in
    # scripts/scanner/. Resolve its path relative to this file.
    script = Path(__file__).parent / "vpn_rotate.sh"
    if not script.exists():
        log(f"  vpn_rotate.sh not found at {script} — rotation disabled")
        return False

    rc, stdout, stderr = run_cmd([str(script), region], timeout=120)
    if rc == 0:
        ctx.rotation_count += 1
        new_ip = capture_egress_ip()
        if new_ip and new_ip not in ctx.egress_ips_seen:
            ctx.egress_ips_seen.append(new_ip)
        log(f"  ✓ rotated to {new_ip or '<unknown>'}")
        return True
    else:
        log(f"  ✗ rotation failed (rc={rc}): {stderr.strip()[:200]}")
        return False


# ─── Healthcheck — IP-banned detection ─────────────────────────────────
# Codes that warrant rotating egress: the WAF/host is refusing THIS client
# (ban / throttle) or the path to origin is down.
#   403       — WAF block page (FortiGate / Cloudflare deny)
#   429       — rate-limit / throttle
#   503       — FortiWeb's DEFAULT deny page (sciimage tier) — also covers
#               origin-overwhelmed, where backing off is correct anyway
#   502, 504  — upstream path down; rotation won't fix it, but the
#               rotate→skip outcome is right (don't fire tools at a dead path)
#
# Anything else that speaks HTTP is proof the origin answered this IP.
# Task #31 (2026-06-10): the old allowlist (200/3xx/401) treated 404 as
# "unreachable", which skipped every probe against API-style hosts —
# api.commandcommcentral.com legitimately returns 404 on '/' because an
# API root has no page. An IP ban looks like 403/429/503/timeout — never
# a clean origin 404. Same trap-shape as NODATA-vs-SERVFAIL: two responses
# that look alike but mean opposite things.
BAN_OR_PATH_DOWN_CODES = (403, 429, 502, 503, 504)


def tcp_probe_disposition(host: str, port: int, timeout_s: float = 5.0) -> str:
    """Job 4c — classify a failed healthcheck at the TCP layer, without
    sending a byte beyond the handshake. Used only AFTER httpx got no code.

    Returns:
      - PROBE_REFUSED — RST on connect. The host answered TCP RST on connect.
      - PROBE_RESET   — TCP handshake completed, but httpx then failed above
                        it (TLS/HTTP reset). TCP handshake completed but httpx failed above it (TLS/HTTP reset).
      - PROBE_TIMEOUT — no TCP answer. The box is down, or silently dropping
                        our exit.
      - "error"       — could not classify (DNS failure etc.).
    """
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return PROBE_RESET
    except (ConnectionRefusedError, ConnectionResetError):
        return PROBE_REFUSED
    except socket.timeout:
        return PROBE_TIMEOUT
    except OSError:
        return "error"


def control_probe_ok(stdout: str, rc: int) -> bool:
    """Job 4c, D3 — the cnn.com control probe 'worked' iff httpx returned any
    HTTP status code. A block page (403 etc.) is a completed TLS+HTTP exchange
    through the exit, so it still proves the exit passes real traffic.
    Pure — unit-tested from canned stdout/rc."""
    if rc != 0:
        return False
    return bool(re.search(r"\[(\d{3})\]", stdout))


def control_probe_reachable() -> bool:
    """Job 4c, D3 — probe cnn.com on the same exit as the target. cnn.com is the
    single neutral control host (any HTTP answer, a block page included, counts
    as the exit working). Only runs after a target probe failed."""
    rc, stdout, _ = run_cmd(
        ["httpx", "-silent", "-status-code", "-no-color",
         "-timeout", "10", "-u", "https://cnn.com/"],
        timeout=15,
    )
    return control_probe_ok(stdout, rc)


def healthcheck(ctx: ScanContext) -> tuple[bool, int, str]:
    """Probe the target via the Go httpx client. Returns
    (healthy, http_code, disposition).

    'healthy' = origin answered with a non-block response.
    code 0 = no HTTP response at all — and disposition then records WHAT the
    connection said (PROBE_REFUSED / PROBE_RESET / PROBE_TIMEOUT) instead of
    throwing that fact away (job 4c, 2026-10-25). A refusal or a reset means
    the host answered; only a timeout leaves scan-unreached undecided, which the
    cnn.com control probe in ensure_healthy_egress then settles.

    #32 (2026-06-16): switched from curl to httpx. nuclei + httpx share
    the Go ProjectDiscovery retryablehttp + Go TLS stack; curl uses
    libcurl + system OpenSSL/BoringSSL. Targets that fingerprint TLS
    or specific header shapes can reject curl while accepting the Go
    stack — that's exactly what scan_run 1dd0891f hit on
    ftp.sciimage.com (wafw00f + httpx ok on egress 45.134.140.132,
    curl healthcheck got 0 on the same IP, scan declared
    egress_unstable across 3 Mullvad rotations even though the actual
    scan-tool stack could reach).

    httpx output (with -silent -status-code -no-color):
        https://<host>/ [200]
    Parsing keys on the bracketed integer to handle stdin/proto noise.
    """
    ua = pick_ua()
    rc, stdout, _ = run_cmd(
        ["httpx",
         "-silent", "-status-code", "-no-color",
         "-timeout", "10",
         "-H", f"User-Agent: {ua}",
         "-u", f"https://{ctx.web_host}/"],
        timeout=15,
    )
    if rc == 0:
        # Parse "https://<host>/ [200]" → 200. Tolerate extra lines / noise.
        m = re.search(r"\[(\d{3})\]", stdout)
        if m:
            code = int(m.group(1))
            healthy = code not in BAN_OR_PATH_DOWN_CODES
            return healthy, code, PROBE_HTTP

    # No HTTP answer — classify what the TCP connection said (job 4c).
    disposition = tcp_probe_disposition(ctx.web_host, 443)
    if disposition == "error":
        # No evidence the box answered (DNS/connect error) — treat like a
        # silent nothing-back so it reads "not answering our exit", not "up".
        disposition = PROBE_TIMEOUT
    return False, 0, disposition


def should_suppress_ffuf_redirect(
    redirect_to: str, baseline: str | None
) -> bool:
    """#33 (2026-06-16) suppression predicate. True iff the ffuf result's
    redirect Location matches the calibrated catch-all baseline EXACTLY.

    Empty redirect or no baseline → False (no suppression). EXACT-equality
    only — this is the load-bearing safety vs. the 59ad6a13 regression
    that hid real /admin findings under a blanket -fc/-fs filter.
    Distinct redirects (≠ baseline) and any non-redirect status
    (200/204/401/403) → no suppression → emit per-path as today.

    Pure function — testable without subprocess. Pins the EXACT-equality
    semantic so a future "helpful" refactor to startswith / substring /
    URL-normalized match trips a test immediately.
    """
    return bool(redirect_to and baseline and redirect_to == baseline)


# ── S3 Part 2 — PATH-ECHOING catch-all (relay 177/182, 2026-09-16) ──────────
#
# ⛔ WHY THE EXACT-EQUALITY PATH COULD NEVER FIRE ON atlantis-gcp. #33 was built
# for a CONSTANT catch-all Location: ftp.sciimage.com redirects every path to
# /Web/Account/Login.htm, so probe1 == probe2 and exact equality works.
# oauth2-proxy redirects every path to /oauth2/start?rd=<the path it asked for>,
# so the two calibration probes get DIFFERENT Locations, no catch-all is
# detected at all, and ffuf mints one "Path exists (redirect → …)" finding per
# wordlist entry. 98 of them on one host, none of which was shown to exist. It
# is also good security news — the host is fully auth-gated — reported as 98
# problems.
#
# ⚠ NOTE 92's ACCEPTANCE NAMED ONE HOST. That is why this took three months to
# resurface: the fix was verified against the single instance that motivated it,
# and a second SHAPE of the same class was never tested.
#
# ⛔ THE EXACT-EQUALITY PREDICATE IS NOT LOOSENED. should_suppress_ffuf_redirect
# keeps its `==` and its test. This is a SIBLING predicate for a different shape.
# Loosening the original to prefix/substring is what the 59ad6a13 regression did
# (a blanket -fc/-fs filter that hid a real /admin), and there is a test that
# fails if anyone tries.
#
# ⚠ DEVIATION FROM 177's SPEC, STATED: the spec says "two calibration probes,
# not one — today: one probe → literal L". Measured: detect_ffuf_catchall ALREADY
# fires two probes, and _probe_calibration_path_once already generates a fresh
# `cs-calib-<uuid4>` per call. So the second probe did not need adding; only the
# L1 != L2 branch did. The spec also says to compare against "the probed path" —
# rather than thread both paths out through _probe_calibration_path (whose
# 3-tuple six existing tests monkeypatch), the calibration side keys on the
# constant `cs-calib-` marker those paths always carry. Same condition, no arity
# change, and the near-miss test below is what proves it still discriminates.
_CALIB_PATH_MARKER = "cs-calib-"


def _split_qs(url: str) -> "tuple[str, list[tuple[str, str]]]":
    """(base, [(key, value), …]). No urllib import: run_medium keeps these
    predicates pure and dependency-free so they are testable without a host."""
    base, sep, query = url.partition("?")
    if not sep:
        return base, []
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        pairs.append((k, v))
    return base, pairs


def _unquote_loose(v: str) -> str:
    """Percent-decode enough to compare a path echoed as %2Fadmin or /admin.
    Deliberately tiny — a full urllib.parse.unquote would also decode things we
    then compare loosely, and this only ever runs on our own probe marker."""
    out = v.replace("+", " ")
    for enc, dec in (("%2F", "/"), ("%2f", "/"), ("%25", "%")):
        out = out.replace(enc, dec)
    return out


def detect_path_echo_pattern(loc1: str, loc2: str) -> "tuple[str, str] | None":
    """Both calibration probes redirected but to DIFFERENT Locations. Decide
    whether that difference is the host echoing the requested path back.

    Returns (base, echo_param) — e.g. ("https://…/oauth2/start", "rd") — or None.

    Requires ALL of:
      * both Locations present and NOT equal (equal is #33's constant case)
      * identical base (everything before '?') — a different base is a
        different destination, not an echo
      * identical query KEYS in identical order
      * EXACTLY ONE key whose value differs
      * that differing value, percent-decoded, CONTAINS the calibration marker
    The last condition is the load-bearing one: it is what separates a
    path-echoing gateway from a host that simply mints a fresh nonce or
    timestamp per request. Drop it and the near-miss test fails.
    """
    if not loc1 or not loc2 or loc1 == loc2:
        return None
    base1, q1 = _split_qs(loc1)
    base2, q2 = _split_qs(loc2)
    if not base1 or base1 != base2:
        return None
    if not q1 or [k for k, _ in q1] != [k for k, _ in q2]:
        return None

    differing = [(k, v1, v2) for (k, v1), (_, v2) in zip(q1, q2) if v1 != v2]
    if len(differing) != 1:
        return None
    key, v1, v2 = differing[0]
    if _CALIB_PATH_MARKER not in _unquote_loose(v1):
        return None
    if _CALIB_PATH_MARKER not in _unquote_loose(v2):
        return None
    return base1, key


def should_suppress_ffuf_redirect_pattern(
    redirect_to: str, pattern: "tuple[str, str] | None", probed_path: str
) -> bool:
    """Sibling of should_suppress_ffuf_redirect for the path-ECHOING shape.

    True iff this result's redirect goes to the calibrated base AND the echo
    parameter carries THIS result's own probed path. A redirect to a different
    base, or to the same base without the path echoed back, still emits
    per-path exactly as before — as does any non-redirect status.

    ⚠ WHY A REAL /admin IS NOT LOST HERE, the 59ad6a13 question asked again:
    suppression requires (a) two impossible probes to have redirected to this
    same base, (b) the echo param to have carried each probed path, and (c) this
    candidate's echo param to carry ITS path. A real /admin behind oauth2-proxy
    meets all three — and on such a host its existence is genuinely
    indistinguishable from noise, exactly as note 92 already argued for the
    constant case: ffuf has no signal there. A real /admin on a host that does
    NOT catch-all fails (a) and emits. Nothing is filtered by status or size.
    """
    if not redirect_to or not pattern or not probed_path:
        return False
    base, key = pattern
    if not base or not key:
        return False
    r_base, r_q = _split_qs(redirect_to)
    if r_base != base:
        return False
    needle = probed_path.lstrip("/")
    if not needle:
        return False
    for k, v in r_q:
        if k == key and needle in _unquote_loose(v):
            return True
    return False


def should_suppress_ffuf_status(
    status: int, baseline: int | None, redirect_to: str,
    result_size: int | None = None, baseline_size: int | None = None,
) -> bool:
    """S3 Part 1 (2026-06-18) suppression predicate. True iff this ffuf
    result's status matches the calibrated catch-all status EXACTLY and the
    result is NOT a redirect (those go through should_suppress_ffuf_redirect
    instead — never double-suppress).

    No baseline (None) → False (no suppression — calibration didn't detect
    a catch-all status). Status 0 / falsy → False (defensive: don't suppress
    on no-response rows that ffuf shouldn't have emitted anyway).

    EXACT-equality only — this is the load-bearing safety vs. the 59ad6a13
    regression (blanket -fc/-fs/-fr ffuf args that hid real /admin findings).
    Distinct statuses (e.g. /admin returning 200 on a 403-blanket host) still
    emit per-path. Pure function — testable without subprocess.

    The not-redirect clause: if a row IS a redirect, the redirect-suppress
    runs first (#33). A status-suppress here would be either redundant
    (redirect already suppressed → continue already hit) or wrong (the
    redirect didn't match the baseline → should emit). Excluding redirects
    here keeps the two suppression paths orthogonal.
    """
    if not baseline or not status:
        return False
    if redirect_to:
        return False
    if status != baseline:
        return False
    # Size refinement (edit #2, 2026-07-06): the status matches the catch-all.
    # With a STABLE baseline body size, require the result's size to match too —
    # else it's a real same-status/different-size route (e.g. /health 200/8B vs
    # the 200/870B soft-404) and MUST emit. No baseline size (path-variable body)
    # → status-only, unchanged from pre-edit behavior. Still EXACT-equality.
    if baseline_size is not None:
        return result_size == baseline_size
    return True


def emit_ffuf_catchall_pattern_summary(ctx: ScanContext) -> None:
    """S3 Part 2 collapsed PATH-ECHO summary (relay 177/182). ONE finding
    instead of N per-path "Path exists (redirect → …)" rows — 98 of them on
    atlantis-gcp, not one of which was shown to exist.

    ⚠ MY FIRST DRAFT OF THIS CALLED AN `emit_finding(...)` HELPER THAT DOES NOT
    EXIST IN THIS MODULE. Findings are appended as MediumFinding dataclasses,
    exactly as the two sibling summaries do. That is the same mistake as
    `logfn=log`: a call idiom carried in from elsewhere without checking what
    this module actually provides. Caught by grepping for the definition instead
    of assuming it.

    Says the thing the 98 rows obscured: the host is fully auth-gated — good
    posture — and content discovery has no signal there. Idempotent.
    """
    if ctx.ffuf_catchall_pattern_count <= 0 or not ctx.ffuf_catchall_pattern:
        return
    base, key = ctx.ffuf_catchall_pattern
    n = ctx.ffuf_catchall_pattern_count
    ctx.findings.append(MediumFinding(
        check_name="ffuf-catchall-redirect-echo",
        title=(
            f"Auth gateway redirects {n} paths to {base}, echoing each "
            f"requested path in ?{key}="
        ),
        severity="INFO",
        category="info_disclosure",
        description=(
            f"{n} wordlist path(s) on {ctx.hostname} each returned a redirect "
            f"to {base} with the requested path echoed back in the '{key}' "
            f"parameter. An authentication gateway answers every request that "
            f"way, existent or not, so none of these paths was shown to exist. "
            f"Content discovery is not meaningful while the host is fully "
            f"auth-gated — which is a good posture, not {n} problems. "
            f"Distinct redirects and any non-redirect status still emit "
            f"individually."
        ),
        tags=["ffuf", "directory", "discovery", "catchall_redirect_echo"],
        raw_excerpt=(
            f"Calibration: 2 random paths -> same base, path echoed in ?{key}=\n"
            f"Catch-all base: {base}\n"
            f"Suppressed per-path matches: {n}"
        ),
    ))


def emit_ffuf_catchall_status_summary(ctx: ScanContext) -> None:
    """S3 Part 1 collapsed STATUS-catchall summary emit. If the calibration
    probe detected a host-wide non-discriminating status (403/401/200/etc)
    AND ffuf saw N per-path matches collapsed into it, emit ONE finding
    summarizing the count. Idempotent: no-op if no catchall status detected
    or count is 0.

    Severity:
      - 403, 401 → LOW. A host that blanket-403/401s every path is a weak
        posture signal worth one LOW finding (uniform deny across the
        wordlist is a real story, just not per-path noise).
      - 200, 302, anything else → INFO. SPA / soft-404 / catch-all redirect
        are lower-signal — collapse to a single informational row.

    Called once at end of run_ffuf_chunked AFTER all chunks complete, beside
    the existing emit_ffuf_catchall_summary. The per-path findings are NOT
    in ctx.findings (suppressed at emit time inside the loop); this is the
    single replacement finding.
    """
    if ctx.ffuf_catchall_status_count <= 0 or ctx.ffuf_catchall_status is None:
        return
    status = ctx.ffuf_catchall_status
    severity = "LOW" if status in (401, 403) else "INFO"
    ctx.findings.append(MediumFinding(
        check_name=f"ffuf-catchall-status-{status}",
        title=(
            f"Host returns HTTP {status} to {ctx.ffuf_catchall_status_count} "
            f"paths uniformly"
        ),
        severity=severity,
        category="info_disclosure",
        description=(
            f"{ctx.ffuf_catchall_status_count} wordlist paths on "
            f"{ctx.hostname} uniformly return HTTP {status} regardless of "
            f"existence — directory discovery is not discriminating on this "
            f"host (WAF blanket-deny / soft-404 / SPA). Per-path results "
            f"suppressed as non-discriminating; distinct statuses still "
            f"emit individually."
        ),
        tags=["ffuf", "directory", "discovery", "catchall_status"],
        raw_excerpt=(
            f"Calibration probe: 2 random paths → HTTP {status}\n"
            f"Suppressed per-path matches: {ctx.ffuf_catchall_status_count}"
        ),
    ))


def emit_ffuf_catchall_summary(ctx: ScanContext) -> None:
    """#33 collapsed summary emit. If the calibration probe detected a
    host-wide redirect AND ffuf saw N per-path matches collapsed into
    it, emit ONE INFO finding summarizing the count. Idempotent: no-op
    if no catchall detected or count is 0.

    Called once at end of run_ffuf_chunked AFTER all chunks complete.
    The per-path findings are NOT in ctx.findings (suppressed at emit
    time inside the loop); this is the single replacement finding.
    """
    if ctx.ffuf_catchall_count <= 0 or not ctx.ffuf_catchall_redirect:
        return
    # Human-readable form of the baseline: the path-preserving host-rewrite
    # case is stored as "HOSTREWRITE:<base>"; show "<base>/* (host-preserving
    # redirect)" instead of leaking the internal marker into a finding.
    if ctx.ffuf_catchall_redirect.startswith("HOSTREWRITE:"):
        redir_display = ctx.ffuf_catchall_redirect[len("HOSTREWRITE:"):] + "/* (host-preserving redirect)"
    else:
        redir_display = ctx.ffuf_catchall_redirect
    # Slug derived from the redirect URL for stable finding_id semantics
    # — same finding re-emerges across re-scans with the same redirect,
    # so the row matches on re-detect rather than fragmenting into new
    # finding_ids.
    slug = re.sub(r"[^a-z0-9]+", "-",
                  ctx.ffuf_catchall_redirect.lower())[:60].strip("-") \
           or "catchall-redirect"
    ctx.findings.append(MediumFinding(
        check_name=f"ffuf-catchall-redirect-{slug}",
        title=(
            f"Catch-all redirect → {redir_display} "
            f"({ctx.ffuf_catchall_count} paths)"
        ),
        severity="INFO",
        category="info_disclosure",
        description=(
            f"{ctx.ffuf_catchall_count} wordlist paths on "
            f"{ctx.hostname} uniformly redirect to "
            f"{redir_display} regardless of existence — "
            f"directory discovery is not meaningful on this host "
            f"(e.g. an apex→www or login/auth redirect). Per-path "
            f"results suppressed as non-discriminating. Distinct "
            f"redirects and 200/204/401/403 responses still emit "
            f"individually."
        ),
        tags=["ffuf", "directory", "discovery", "catchall_redirect"],
        raw_excerpt=(
            f"Calibration probe: random path → "
            f"{redir_display}\n"
            f"Suppressed per-path matches: {ctx.ffuf_catchall_count}"
        ),
    ))


def _normalize_hostrewrite_redirect(redirect_to: str | None, path: str) -> str | None:
    """Collapse a path-preserving host-rewrite redirect to a stable baseline.

    Apex→www (and scheme/host-only) redirects preserve the requested path:
    /<path> -> https://www.host/<path>. Each random calibration path then
    yields a DIFFERENT Location, so detect_ffuf_catchall's redirect1==redirect2
    check never fires and every ffuf path leaks a false "Path exists (301)"
    finding (95 of them on prodexlabs.com, 2026-07-04). When the Location just
    rewrites the host and keeps our path, fold it to "HOSTREWRITE:<base>".
    Applied identically to the probe baseline AND each emitted finding, so the
    EXACT-equality contract in should_suppress_ffuf_redirect is preserved —
    both sides normalize to the same marker. Non-path-preserving redirects
    (a fixed target for every path) are untouched.
    """
    if not redirect_to or not path:
        return redirect_to
    suffix = "/" + path.lstrip("/")
    if redirect_to.endswith(suffix):
        return "HOSTREWRITE:" + redirect_to[: -len(suffix)]
    return redirect_to


# 4.7 hole 5 / ruling 3 (2026-07-05): retry the calibration probe so a single
# transient httpx miss (common through the VPN under load) does not silently
# disable catch-all detection — that silent fallthrough IS the prosalud/uat bug.
CALIB_PROBE_ATTEMPTS = 3
CALIB_PROBE_DELAY_S = 2


def _probe_calibration_path(ctx: ScanContext) -> tuple[int, str | None, int | None]:
    """Calibration probe WITH retry (CALIB_PROBE_ATTEMPTS x CALIB_PROBE_DELAY_S).
    Returns the first probe that lands (status != 0) as (status, loc, body_size),
    or (0, None, None) only after ALL retries fail — which detect_ffuf_catchall
    treats as calibration FAILURE (fail-closed), never as 'no catch-all'."""
    import time as _time
    for attempt in range(CALIB_PROBE_ATTEMPTS):
        status, loc, size = _probe_calibration_path_once(ctx)
        if status != 0:
            return status, loc, size
        if attempt < CALIB_PROBE_ATTEMPTS - 1:
            _time.sleep(CALIB_PROBE_DELAY_S)
    return 0, None, None


def _probe_calibration_path_once(ctx: ScanContext) -> tuple[int, str | None, int | None]:
    """Single calibration probe — fetch a known-random path and return
    (status_code, redirect_location, body_size). body_size (edit #2) enables
    size/hash catch-all calibration. Helper for _probe_calibration_path.

    Returns (0, None, None) on any failure (rc != 0, no stdout, JSON parse error).
    Same httpx invocation as the pre-S3 detect_ffuf_catchall_redirect.
    """
    import uuid as _uuid
    random_path = f"cs-calib-{_uuid.uuid4().hex[:12]}"
    rc, stdout, _ = run_cmd(
        ["httpx",
         "-silent", "-status-code", "-location", "-json", "-no-color",
         "-timeout", "10",
         "-H", f"User-Agent: {pick_ua()}",
         "-u", f"https://{ctx.web_host}/{random_path}"],
        timeout=15,
    )
    if rc != 0:
        return 0, None, None
    line = stdout.strip().splitlines()[0] if stdout.strip() else ""
    if not line:
        return 0, None, None
    try:
        data = json.loads(line)
    except Exception:
        return 0, None, None
    status_code = int(data.get("status_code", 0) or 0)
    # Body size for size/hash catch-all calibration (edit #2, 2026-07-06). httpx
    # content_length = Content-Length bytes = ffuf's result "length" for a static
    # page. <=0 (chunked / header absent) → None → suppression falls back to
    # status-only, no regression.
    _cl = data.get("content_length")
    body_size = int(_cl) if isinstance(_cl, int) and _cl >= 0 else None
    # httpx field names for redirect Location vary slightly across versions.
    # Try the most likely candidates. "location" is the canonical Location
    # header (relative or absolute). "final_url" is set with -follow-redirects
    # (we don't use it, but defensive). Anything truthy wins.
    location = data.get("location") or data.get("final_url")
    location_str = str(location).strip() if location else None
    # Fold path-preserving host-rewrite redirects so two random probes agree.
    if location_str and status_code in (301, 302, 307):
        location_str = _normalize_hostrewrite_redirect(location_str, random_path)
    return status_code, (location_str or None), body_size


# 438 (2026-11-13) — why a calibration that is not clean skips ffuf.
FFUF_CALIB_NO_ANSWER = "catchall_calibration_failed"             # a probe got no answer after its retries (4.7 hole 5)
FFUF_CALIB_ANSWERS_DIFFER = "catchall_calibration_inconclusive"  # two made-up paths, two different statuses


def calibration_answers_differ(status1: int, status2: int) -> bool:
    """438. True when both made-up paths got an answer and the two statuses are
    not the same.

    Neither path exists, so a host that tells real paths from fake ones says the
    same thing to both. Two different statuses mean the host, or something in
    front of it, is not treating our requests alike at this moment (a front door
    refusing part of what one exit sends, a rate limit, two backends that
    disagree). No per-path result means anything while that is so.

    Scan 626f9631 (2026-11-12): the two probes disagreed (their statuses were
    not logged; that exit was getting the site's 200 page and its front door's
    403 by turns), and that was read as "the host discriminates"; 85 findings
    were written for one page, two of them MODERATE.
    A probe with no answer (status 0) is the OTHER reason, never this one. PURE."""
    return bool(status1) and bool(status2) and status1 != status2


def ffuf_calibration_skip_reason(probes) -> str:
    """The reason a skipped ffuf records: the answers differed, or (anything
    else, nothing recorded included) a probe got no answer. PURE."""
    if probes and len(probes) == 2 and calibration_answers_differ(probes[0][0], probes[1][0]):
        return FFUF_CALIB_ANSWERS_DIFFER
    return FFUF_CALIB_NO_ANSWER


def location_for_log(location) -> str:
    """Where a redirect pointed, in a form that is safe to write in a run log:
    scheme, host, port and path only. The user:password part, the query, the
    fragment and any ;parameters on the path are left out (a Location can carry
    a signed query, a state value or a session token), and a long one is cut.
    PURE."""
    try:
        u = urllib.parse.urlsplit(str(location))
        host = u.hostname or ""
        if host and u.port:
            host += f":{u.port}"
        path = u.path.split(";", 1)[0]
    except ValueError:
        return "(a location that could not be read)"
    shown = (f"{u.scheme}://{host}" if u.scheme and host else f"//{host}" if host else "") + path
    shown = shown or "(no host or path)"
    return shown if len(shown) <= 80 else shown[:77] + "..."


def describe_calibration_probes(probes) -> str:
    """What the calibration probes answered, for the log: status, and where a
    redirect pointed (location_for_log: never its query or credentials) or how
    many bytes came back. PURE."""
    if not probes:
        return "not recorded"
    said = []
    for status, location, size in probes:
        if not status:
            said.append("no answer")
            continue
        one = f"HTTP {status}"
        if location:
            one += f" to {location_for_log(location)}"
        elif size is not None:
            one += f" ({size} bytes)"
        said.append(one)
    return "; ".join(said)


def detect_ffuf_catchall(
    ctx: ScanContext,
) -> "tuple[str | None, int | None, int | None, bool, tuple[str, str] | None]":
    """S3 Part 1 (2026-06-18) ffuf catch-all calibration. Generalizes #33's
    redirect-only catch-all to also detect a uniform non-discriminating
    STATUS (403/401/200/etc) that ffuf would otherwise mint N findings for.

    Probes TWO known-random paths. Catch-all is detected only if BOTH probes
    return the same non-404 signal — defends against transient flukes that
    a single probe couldn't distinguish from a real catch-all.

    Returns:
        (redirect_location, status) — both can be None.
          - redirect_location: set if BOTH probes returned 301/302/307 with
            the same Location. The catch-all redirect baseline (#33 path).
          - status: set if BOTH probes returned the same non-404 status
            AND neither was a redirect. The catch-all status baseline
            (S3 Part 1 path).
          - (None, None): real discrimination on this host — per-path
            emission unchanged from pre-#33 behavior. Only when both probes
            got the SAME status and no catch-all shape matched: 404 twice, or
            the same redirect status to two unrelated places. Two DIFFERENT
            statuses are not discrimination: 438 returns calib_ok=False for
            them and the caller skips ffuf.

    Uses httpx (same Go stack ffuf runs — no probe-vs-tool TLS fingerprint
    divergence). Best-effort: any failure on either probe → (None, None).

    NOT a tool registration. Does NOT touch ctx.tools_run, ctx.tool_status,
    or the trust-layer invariant. Calibration is auxiliary emit-time state;
    its success/failure has no bearing on scan_quality.
    """
    # Third return element is calib_ok: False iff a probe exhausted its retries
    # (status 0) — the caller FAILS CLOSED (skips ffuf) rather than treating it
    # as "no catch-all" and emitting per-path (that silent fallthrough is Bug B,
    # 4.7 hole 5). True = probes landed; classification below is trustworthy.
    status1, redirect1, size1 = _probe_calibration_path(ctx)
    ctx.ffuf_calibration_probes = ((status1, redirect1, size1),)
    if status1 == 0:
        return None, None, None, False, None
    status2, redirect2, size2 = _probe_calibration_path(ctx)
    ctx.ffuf_calibration_probes = ((status1, redirect1, size1), (status2, redirect2, size2))
    if status2 == 0:
        return None, None, None, False, None

    # Redirect catch-all (#33 path): both probes 30x AND same Location.
    # (Body size is irrelevant here — the Location is the discriminator.)
    if (
        status1 in (301, 302, 307)
        and status2 in (301, 302, 307)
        and redirect1
        and redirect1 == redirect2
    ):
        return redirect1, None, None, True, None

    # S3 Part 2 (relay 177/182) — PATH-ECHOING catch-all. Both probes redirected
    # but to DIFFERENT Locations, which is why the constant branch above could
    # never fire on oauth2-proxy and 98 phantom findings emitted instead. This
    # is a SIBLING branch: the exact-equality case above is untouched.
    if (
        status1 in (301, 302, 307)
        and status2 in (301, 302, 307)
        and redirect1
        and redirect2
    ):
        pattern = detect_path_echo_pattern(redirect1, redirect2)
        if pattern:
            return None, None, None, True, pattern

    # Status catch-all (S3 Part 1): both probes same non-404 non-redirect
    # status. 404 is the expected response to a random path, so it indicates
    # the host IS discriminating — not a catch-all.
    if (
        status1 == status2
        and status1 != 404
        and status1 not in (301, 302, 307)
    ):
        # Size/hash refinement (edit #2, 2026-07-06): a STABLE baseline size
        # exists only if BOTH random probes agree on body size (a static
        # soft-404). If they differ (path-variable body), size can't
        # discriminate → None → suppression falls back to status-only (no
        # regression). A stable size lets a real same-status/different-size
        # route (/health 200/8B vs the 200/870B soft-404) survive.
        baseline_size = size1 if (size1 is not None and size1 == size2) else None
        return None, status1, baseline_size, True, None

    # 438 (2026-11-13): two made-up paths, two DIFFERENT statuses. That is not a
    # host telling real from fake (neither path exists), it is a host not
    # answering alike. Until 438 this fell through as "discrimination present"
    # and every result was emitted per-path. calib_ok=False: the caller fails
    # closed, exactly as for a probe that got no answer.
    if calibration_answers_differ(status1, status2):
        return None, None, None, False, None

    # Otherwise both answers have the same status and none of the catch-all
    # shapes above: 404 twice (real not-found behavior), or the same redirect
    # status to two unrelated places. No catch-all — and calibration DID run
    # cleanly, so calib_ok=True (do not fail-closed).
    return None, None, None, True, None


def detect_ffuf_catchall_redirect(ctx: ScanContext) -> str | None:
    """#33 backward-compatible thin wrapper around detect_ffuf_catchall.
    Returns only the redirect Location, dropping the status component.
    Preserved for any external/test caller still using the old name.
    """
    redirect, _, _, _, _ = detect_ffuf_catchall(ctx)
    return redirect


def start_exit_answers(host: str, ports: tuple[int, ...] = (443, 80)) -> tuple[bool, dict]:
    """push-421 — the start-of-scan knock. A plain TCP connect to each of
    `host`'s ports, nothing sent, exactly push-420's test knock. "Answered"
    means the host spoke at the TCP layer: an open port (reset above it) OR a
    refusal (RST on connect) both count — the box is up and reachable through
    this exit. Only a timeout/error on EVERY port is "no answer".

    Returns (answered, dispositions) where dispositions maps port→slug for the
    record. Pure except for the sockets tcp_probe_disposition opens; sends no
    bytes beyond the handshake (same as healthcheck's TCP classifier).
    """
    dispositions: dict[str, str] = {}
    answered = False
    for port in ports:
        disp = tcp_probe_disposition(host, port)
        dispositions[str(port)] = disp
        if disp in (PROBE_REFUSED, PROBE_RESET):
            answered = True
    return answered, dispositions


def bring_up_named_exit(ctx: ScanContext, config_name: str) -> str | None:
    """push-421 — bring up a SPECIFIC WireGuard exit by config name and return
    its new egress IP (or None on failure). Mirrors rotate_vpn's vpn_rotate.sh
    call but targets a chosen exit and does NOT touch region_idx / rotation_count
    — this is start-of-scan exit selection, not a mid-run rotation, so it must
    not inflate the rotation counters the forensics read on.

    Best-effort: a missing script or a non-zero rc returns None and the caller
    moves to the next backup.
    """
    if ctx.validate_mode:
        log("bring_up_named_exit: validate_mode — no tunnel to bring up")
        return None
    script = Path(__file__).parent / "vpn_rotate.sh"
    if not script.exists():
        log(f"  vpn_rotate.sh not found at {script} — cannot switch exit")
        return None
    rc, _stdout, stderr = run_cmd([str(script), config_name], timeout=120)
    if rc != 0:
        log(f"  ✗ could not bring up {config_name} (rc={rc}): {stderr.strip()[:200]}")
        return None
    new_ip = capture_egress_ip()
    if new_ip and new_ip not in ctx.egress_ips_seen:
        ctx.egress_ips_seen.append(new_ip)
    log(f"  ✓ brought up {config_name} — egress {new_ip or '<unknown>'}")
    return new_ip


def start_reachability_check(
    ctx: ScanContext, host: str, max_backup_exits: int = 2
) -> tuple[bool, str]:
    """push-421 (job 4z) — run ONCE at the start of a scan, after the tunnel
    is up and before any target-bound step.

    What it does (Howie's rulings D1′/D2′, 2026-11-07):
      1. Knock the target on 443/80 through the start exit. If it answers,
         the scan runs as today — (True, "").
      2. If it does NOT answer but cnn.com does (the internet works, the
         target doesn't through THIS exit), try up to `max_backup_exits`
         other exits from SCANNER_VPN_FALLBACKS — in order, the current exit
         skipped, configs with no .conf dropped; an empty variable falls back
         to a random pick from the pool. The first exit whose knock answers
         carries the whole scan: its address becomes the scan's first exit
         (egress_ip_initial / vpn_config_used), so the firewall test's
         same-address rule stays honest.
      3. If no exit answers → (False, ASSET_UNREACHABLE_ALL_EXITS). The caller
         stops the scan before any step; it is recorded degraded, never clean.
      4. If the target doesn't answer AND cnn.com doesn't either through the
         start exit, this is a dead-exit / runner problem, NOT "all exits blind
         to the target" — leave it to today's mid-run machinery and proceed
         (True, "egress_suspect"); the first phase's ensure_healthy_egress owns
         that case. push-421 changes nothing there.

    Validate-mode: no tunnel to switch, so this is a no-op that always proceeds
    — (True, "validate_mode").

    Every exit tried is appended to ctx.start_check for the rotation_log.
    """
    if ctx.validate_mode:
        return True, "validate_mode"

    start_config = ctx.vpn_config_used
    if not start_config:
        # No WireGuard interface detected — the scan isn't on a tunnel (a
        # bring-up that didn't take). Switching exits would bring a tunnel UP
        # where none is running; never do that from here. Proceed as today.
        log("start reachability: no active tunnel detected — not switching "
            "exits; scan proceeds as today")
        ctx.start_check.append({"stage": "start_exit", "config": None,
                                "skipped": "no_tunnel"})
        return True, "no_tunnel"
    answered, dispositions = start_exit_answers(host)
    ctx.start_check.append({
        "stage": "start_exit",
        "config": start_config,
        "answered": answered,
        "dispositions": dispositions,
    })
    if answered:
        log(f"start reachability: {host} answered through the start exit "
            f"{start_config or '<unknown>'} — scan proceeds")
        return True, ""

    # Target silent through the start exit. Is it the exit, or the target?
    if not control_probe_reachable():
        # cnn.com didn't answer either — the exit itself / the runner's path
        # is suspect. Not push-421's case; let the first phase's
        # ensure_healthy_egress handle a dead exit as it does today.
        log(f"start reachability: {host} silent AND cnn.com silent through "
            f"{start_config or '<unknown>'} — dead-exit path, leaving to "
            f"mid-run machinery (unchanged)")
        ctx.start_check[-1]["control"] = "silent"
        return True, "egress_suspect"

    ctx.start_check[-1]["control"] = "answered"
    log(f"start reachability: {host} silent but cnn.com answered through "
        f"{start_config or '<unknown>'} — trying backup exits (push-421)")

    available = _load_rotation_regions(shuffle=False)
    raw_fallbacks = os.environ.get("SCANNER_VPN_FALLBACKS", "")
    fallbacks = parse_fallback_regions(raw_fallbacks)
    if fallbacks:
        missing = [c for c in fallbacks if c not in available]
        if missing:
            log(f"  SCANNER_VPN_FALLBACKS lists {len(missing)} exit(s) with no "
                f"config on the runner (dropped): {missing}")
    backups = select_start_backups(
        fallbacks, start_config, available, max_backup_exits
    )
    if not backups:
        log("  no backup exits available to try "
            "(empty list and empty pool, or only the start exit) — stopping")
        return False, ASSET_UNREACHABLE_ALL_EXITS

    log(f"  backup exits to try (in order): {backups}")
    for config_name in backups:
        new_ip = bring_up_named_exit(ctx, config_name)
        if not new_ip:
            ctx.start_check.append({
                "stage": "backup",
                "config": config_name,
                "answered": False,
                "bringup": "failed",
            })
            continue
        answered, dispositions = start_exit_answers(host)
        ctx.start_check.append({
            "stage": "backup",
            "config": config_name,
            "egress_ip": new_ip,
            "answered": answered,
            "dispositions": dispositions,
        })
        if answered:
            # This exit carries the scan. Make it the scan's first exit so the
            # firewall test's same-address rule and the forensics read agree.
            ctx.egress_ip_initial = new_ip
            ctx.vpn_config_used = config_name
            log(f"start reachability: {host} answered through backup exit "
                f"{config_name} ({new_ip}) — scan proceeds on this exit")
            return True, ""
        # Silent through this backup too. Ask cnn.com on it, for the record
        # only (the flow is the same either way): it tells "this exit can't
        # reach the target" from "this exit passes nothing at all".
        ctx.start_check[-1]["control"] = (
            "answered" if control_probe_reachable() else "silent")
        log(f"  backup {config_name} ({new_ip}): {host} still silent "
            f"(cnn.com {ctx.start_check[-1]['control']})")

    log(f"start reachability: {host} answered no exit tried — "
        f"{start_check_summary(ctx.start_check)} — "
        f"stopping the scan before any step")
    return False, ASSET_UNREACHABLE_ALL_EXITS


def start_check_summary(start_check: list[dict]) -> str:
    """push-421 — the plain sentence recorded in scan_run.error_message when
    the start check stops a scan. Counts only, NO exit names: the portal
    prints error_message to everyone who opens the asset, and which Mullvad
    exits Sentry tried is Sentry's own business (ruling D3′: told to Howie
    alone). The names stay in rotation_log.start_check, which the portal does
    not read. Pure (reads only the list the check built)."""
    reached = [e for e in start_check if e.get("bringup") != "failed"]
    failed = len(start_check) - len(reached)
    cnn_ok = sum(1 for e in reached if e.get("control") == "answered")
    s = (f"no answer from {len(reached)} exit(s) at the start of the scan; "
         f"cnn.com answered through {cnn_ok} of them")
    if failed:
        s += f"; {failed} more could not be brought up"
    return s


def ensure_healthy_egress(
    ctx: ScanContext, max_rotations: int = 2
) -> tuple[bool, str]:
    """Healthcheck + rotate-on-fail loop with #30 (2026-06-16) hardening.

    Returns (healthy, reason). On success → (True, ""). On failure →
    (False, "<reason_slug>") distinguishing:
      - "egress_unstable"           — rotated but no tunnel ever settled
                                      enough to make target reachable.
                                      A tunnel-side problem; rotation
                                      ran but didn't help.
      - "skipped_target_unreachable" — target itself not answering after
                                      a confirmed-healthy egress (or no
                                      rotation happened and target won't
                                      answer). The original reason.
      - "scan_unreached"            — cnn.com answered but the probe didn't
                                       get through to the host: the default
                                       reading is a fault on Sentry's side
                                       (our probe, our exit, our runner), never
                                       the target (one retry, then stop for the
                                       host). Job 4c.
                                      unknown). Job 4c.

    #30 hardening over the original first-fail-rotates loop:
      1. PRE-ROTATE RETRY — before rotating on an unhealthy check, do
         PRE_ROTATE_RETRY_ATTEMPTS probes with PRE_ROTATE_RETRY_DELAY_S
         between. Only rotate if ALL fail. Filters transient curl
         timeouts that tore down working tunnels on scan_run 57a79615.
      2. POST-ROTATE SETTLE — after rotate_vpn returns, do
         POST_ROTATE_SETTLE_ATTEMPTS probes with POST_ROTATE_SETTLE_
         DELAY_S between (~15s total). wireguard-go's first handshake-
         to-target often isn't routing for several seconds after
         bringup; single immediate probe would false-negative.

    Validate-mode override (batch 2 step c, SPEC Part 3): when
    ctx.validate_mode is True, force `max_rotations=0`. The validate
    run is PRISTINE-or-NOTHING for ROTATION — no rotation, no
    pool-swapping. RETRIES still apply (per #30 2026-06-16 follow-up):
    pre-rotate retry filters transient curl blips; that's NOT
    laundering a real degradation event, that's filtering network
    noise. The "no laundering" discipline is about not letting a
    DEGRADED scan look CLEAN — a transient timeout that gets retried
    successfully isn't degradation, it's a healthy run with a noisy
    network. Validate mode = retry-but-don't-rotate.
    """
    if ctx.validate_mode and max_rotations > 0:
        log(f"ensure_healthy_egress: validate_mode — overriding "
            f"max_rotations {max_rotations} → 0 (retry-but-don't-rotate)")
        max_rotations = 0

    bind_healthcheck = lambda: healthcheck(ctx)
    # Collect every probe's HTTP code across pre-rotate + post-rotate
    # cycles. Fed to egress_failure_reason() at end of loop to decide
    # egress_unstable vs skipped_target_unreachable. Any code > 0
    # anywhere = egress worked (even if response was a ban code); all
    # zeroes = tunnel never settled.
    probe_codes: list[int] = []

    # Job 4c (2026-10-25): probe once, then a cnn.com control probe tells
    # "our exit is dead" from "this target won't answer our exit".
    healthy, code, disposition = healthcheck(ctx)
    probe_codes.append(code)
    if healthy:
        return True, ""

    if control_probe_reachable() and not ctx.target_proven_reachable:
        # The exit works, so the probe didn't get through to the host. D1: ONE retry, then stop
        # for this host until the next cycle — no rotation when the
        # exit works but the target probe fails.
        healthy, code, disposition = healthcheck(ctx)
        probe_codes.append(code)
        if healthy:
            log(f"healthcheck: target recovered on retry (HTTP {code})")
            return True, ""
        reason = scan_unreached_reason(disposition, code)
        log(f"  ✗ probe didn't get through while cnn.com answered — {reason} "
            f"(disposition={disposition}, HTTP {code}); stopping for host (D1)")
        return False, reason

    # Reach here when either (a) the cnn.com control probe failed — our exit
    # is the problem (the target is never the suspect) — or (b) cnn.com
    # answered but a prior tool already proved the target reachable this run
    # (#32): then the probe-vs-target failure is a request-shape mismatch,
    # not a reachability issue, and the D1 early-return above must not degrade the run.
    # Both fall through to today's rotation path; case (b) ends at the #32
    # short-circuit below, which returns healthy instead of degrading.
    log(f"healthcheck: target (HTTP {code}) unhealthy — proceeding through "
        f"retry / rotation / prior-tool-success path")

    # First pass — pre-rotate retry to filter transient blips.
    healthy, code, disposition = healthcheck_with_retry(
        bind_healthcheck,
        attempts=PRE_ROTATE_RETRY_ATTEMPTS,
        delay_s=PRE_ROTATE_RETRY_DELAY_S,
    )
    probe_codes.append(code)
    if healthy:
        return True, ""
    log(f"healthcheck: unhealthy after {PRE_ROTATE_RETRY_ATTEMPTS} probes "
        f"(last HTTP {code}) — initiating rotation if allowed")

    # Rotation loop with post-rotate settle.
    for rot_idx in range(max_rotations):
        ctx.ban_events.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "type": "pre_chunk_unhealthy",
            "http_code": code,
        })
        rotate_ok = rotate_vpn(ctx)
        if not rotate_ok:
            # Couldn't rotate (vpn_rotate.sh failed, validate_mode short-
            # circuit, etc). No point probing again — break out.
            break

        # Post-rotate settle — give the new tunnel time to start
        # passing target traffic before declaring it unhealthy.
        healthy, code, disposition = healthcheck_with_retry(
            bind_healthcheck,
            attempts=POST_ROTATE_SETTLE_ATTEMPTS,
            delay_s=POST_ROTATE_SETTLE_DELAY_S,
        )
        probe_codes.append(code)
        if healthy:
            log(f"healthcheck: recovered after rotation {rot_idx + 1} "
                f"(HTTP {code})")
            return True, ""
        log(f"healthcheck: still unhealthy after rotation {rot_idx + 1} "
            f"(last HTTP {code})")

    # #32 (2026-06-16) — prior-tool-success short-circuit. If any earlier
    # tool in this run already got a real HTTP response from the target
    # (wafw00f / httpx / nuclei chunk), we have same-run ground truth
    # that the path WAS reachable. Probe failure here is more likely a
    # transient blip OR a probe-vs-tool mismatch (different request
    # shape) than a real egress problem. Log loudly + bypass to healthy
    # rather than rotate/skip — let the chunk's own tool encounter any
    # real failure with its own per-tool detector + stderr.
    #
    # Won't catch a real mid-scan block (the prior success was earlier
    # in time), but the httpx-based healthcheck change (also #32) is
    # the primary fix for the request-shape false-negative. This is
    # the layered safety net.
    if ctx.target_proven_reachable:
        log(f"  ⚑ prior-tool-success bypass — target already proved "
            f"reachable this run (probes: {probe_codes}); proceeding "
            f"despite gate failure")
        return True, ""

    # All paths exhausted. Classification logic in egress_failure_reason()
    # (degradation.py) — unit-tested independently of this loop.
    return False, egress_failure_reason(probe_codes)


# ─── WAF pre-check ──────────────────────────────────────────────────────
def detect_waf(ctx: ScanContext) -> None:
    """Run wafw00f. Sets ctx.waf_detected + ctx.waf_kind on hit.

    Two detection paths:
      (1) Named-signature match — "is behind <Name>" with a known WAF
          identifier like FortiWeb, Cloudflare, Akamai, etc.
      (2) Generic detection — wafw00f sees attack-string requests get
          403'd but can't ID the WAF by signature. Common for Pressable,
          smaller managed-host WAFs, and bespoke FortiGate configs.

    Previously only (1) set waf_detected=True. (2) was logged as 'no WAF'
    which caused the cloud scanner to fire broad templates at rate 30
    against Pressable (commandmarketinginnovations.com 2026-05-31 PM),
    triggering silent 403-filtering by Pressable's WAF and returning
    0 findings against a site we knew had real findings.
    """
    ctx.tools_run.append("wafw00f")
    # 2026-06-15: capture stderr instead of `_` so the A′ stderr-into-
    # mark_tool_degraded path (run_medium.py:445) has it available.
    rc, stdout, stderr = run_cmd(
        ["wafw00f", f"https://{ctx.web_host}/", "-a"],
        timeout=60,
    )
    ctx.artifacts.append(("wafw00f", "text", stdout))
    # ADR-001 Step 4 — completeness check: either a verdict line is
    # present or the tool failed.
    is_degraded, reason = wafw00f_is_degraded(stdout, rc)
    if is_degraded:
        mark_tool_degraded(ctx, "wafw00f", reason, stderr=stderr)
    else:
        mark_tool_ok(ctx, "wafw00f")
        # #32 — wafw00f successfully verdict-parsed → target answered at
        # least one of its probes. Establishes target reachability for
        # the prior-tool-success short-circuit in ensure_healthy_egress.
        ctx.target_proven_reachable = True
    # ⛔ THE FOLD (relay 217, ruling 8). The structured verdict is written HERE,
    # as detect_waf's last act, so EVERY caller gets both artifacts — the registry
    # (heavy) and run_medium's linear body (medium) alike.
    #
    # Before 2026-09-16 the persist was a separate call sitting next to detect_waf
    # in run_medium.run() only. phase_registry registers the FUNCTION, so when the
    # heavy cutover (b51ef0c1, 2026-08-29) started dispatching detect_waf through
    # run_phases, heavy inherited the parse and not the persist: 18 of 18 heavy runs
    # wrote the raw wafw00f artifact and never the parsed one, so every heavy-derived
    # WAF confirmation was discarded. wafw00f named FortiWeb on commandcommcentral.com
    # on 2026-09-03 and the classifier never heard.
    #
    # Same shape as bump_alive_clock/resurrect_if_dark: a PAIR held together by
    # adjacency in one caller comes apart the moment a second caller appears.
    _classify_wafw00f_output(ctx, stdout, rc)
    persist_stack_id_wafw00f(ctx)


_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


# ⛔ VENDOR-AGNOSTIC BY CONSTRUCTION (Howie, 2026-09-17: "the world is full of other
# web application firewalls other than FortiGate ... that could go in the garbage
# tomorrow"). The key is DERIVED from whatever product string wafw00f prints — no
# hand-maintained vendor list to fall behind the tool. A curated alias table exists
# only to collapse the legacy one-word keys this parser used to write.
_WAFW00F_NAMED = re.compile(
    r"is behind\s+(?P<product>.+?)\s*(?:\((?P<vendor>[^)]*)\))?\s*WAF\.", re.IGNORECASE)

# Legacy one-word keys -> the canonical key the widened parse now produces. ONE
# DIRECTION ONLY, and the raw artifact is never rewritten: the backfill reads these to
# correct rows written before this commit (relay 286: 42 `google`, 1 `azure` on Prodex).
WAF_KIND_ALIASES = {
    "google": "google_cloud_app_armor",
    "azure": "azure_front_door",
}


def waf_kind_key(product: str | None) -> str | None:
    """A stable, comparable key for a WAF product string. PURE.

      "Google Cloud App Armor"  -> "google_cloud_app_armor"
      "FortiWeb"                -> "fortiweb"          (unchanged — single token)
      "Azure Front Door"        -> "azure_front_door"
      "  "  / None              -> None

    ⚠ Lowercased and slugged rather than mapped, so a WAF nobody has written code for
    still gets a usable key the day wafw00f learns it. The registry matches on
    SUBSTRINGS, so the longer keys keep matching the vendor names already ratified."""
    if not product:
        return None
    key = re.sub(r"[^a-z0-9]+", "_", product.strip().lower()).strip("_")
    return key or None


def canonical_waf_kind(kind: str | None) -> str | None:
    """The canonical key for a kind that may have been written by the OLD parser.
    One-directional: a canonical key maps to itself, a legacy key moves forward."""
    if not kind:
        return kind
    return WAF_KIND_ALIASES.get(kind, kind)


# 4o (2026-11-02): wafw00f's generic verdict comes with its reason, and one reason is not a
# firewall. ftp.unimacgraphics.com, 2026-11-02: "Reason: The response was different when the
# request wasn't made from a browser. Normal response code is "200", while the response code
# to a modified request is "401"" -- the Globalscape EFT server sends file-transfer clients a
# password prompt. The reason is kept, structured, so the classifier can tell that apart
# from a refusal (a 403 / 406 to an attack string, a reset).
_WAFW00F_REASON = re.compile(r"Reason:\s*(?P<text>.+?)(?:\n\s*\[|\Z)", re.S)
_WAFW00F_CODES = re.compile(
    r'Normal response code is "?(?P<normal>\d{3})"?,?\s+while the response code to (?P<what>.+?) is "?(?P<modified>\d{3})"?')


def _wafw00f_generic_reason(stdout: str) -> dict | None:
    """{text, non_browser, normal_code, modified_code} from wafw00f's generic-detection
    reason, or None when it states none. ANSI already stripped by the caller. PURE."""
    m = _WAFW00F_REASON.search(stdout or "")
    if not m:
        return None
    text = " ".join(m.group("text").split())[:300]
    out = {"text": text,
           "non_browser": ("wasn't made from a browser" in text) or ("was not made from a browser" in text)}
    c = _WAFW00F_CODES.search(text)
    if c:
        out["normal_code"] = int(c.group("normal"))
        out["modified_code"] = int(c.group("modified"))
    return out


def _classify_wafw00f_output(ctx: ScanContext, stdout: str, rc: int) -> None:
    """The wafw00f verdict parse, extracted from detect_waf VERBATIM.

    ⛔ EXTRACTED SO THE PERSIST CANNOT BE SKIPPED. This block has three early
    `return`s — including the named-vendor path, the one that matters. While the
    persist sat after them inside detect_waf it would have been unreachable on
    every successful detection; moving the returns in here makes detect_waf's
    final persist unconditional. Logic unchanged, line for line."""
    # ⛔ STRIP ANSI BEFORE ANY MATCH (relay 222, ruling 9). wafw00f COLOURISES the
    # vendor name, and the Path-1 regex needs [A-Za-z] immediately after "is behind":
    #
    #     is behind \x1b[1;96mFortiWeb (Fortinet)\x1b[0m WAF.
    #
    # \s+ stops at the escape, Path 1 never matched, and Path 2 ("seems to be
    # behind") caught every one of them as "generic". MEASURED on Command 2026-09-16:
    # 93 raw wafw00f artifacts, 81 carrying escapes, 32 naming FortiWeb, ZERO ever
    # matched — so wafw00f_high_confidence, the signal that carries waf/confirmed
    # from a named vendor, had NEVER fired in production since E1 (2026-07-20).
    # "generic" is not "we do not know": it is a positive claim of a weaker fact,
    # which is worse than absence.
    #
    # ⚠ STRIP WHAT WE READ, NOT WHAT WE STORE. The raw artifact keeps its escapes —
    # that is the provenance, and it is what let this be reconstructed at all.
    # ⚠ NOT fixed with --no-colors on the invocation: that would fix future runs and
    # leave the 81 historical artifacts unparseable, and it would make the parser
    # depend on how it was called.
    stdout = _ANSI_ESCAPE.sub("", stdout)
    if rc != 0:
        log(f"wafw00f rc={rc} — assuming no WAF for tuning purposes")
        return
    # Path 1: named-signature match, WHOLE PRODUCT STRING.
    #
    # ⛔ THE ONE-WORD CAPTURE LOST THE PRODUCT, AND IT WAS LIVE IN THE DATA. The old
    # regex was `is behind\s+([A-Za-z][A-Za-z0-9_\-]+)` — one token — so production
    # wrote:
    #     "is behind Google Cloud App Armor (Google Cloud) WAF."  ->  kind "google"
    #     "is behind Azure Front Door (Microsoft) WAF."           ->  kind "azure"
    # 55 Prodex artifacts say the first, 1 says the second (read 2026-09-18). Correct
    # as a vendor, useless as a product: "google" is a hosting company, not a WAF, and
    # the registry's `wafw00f_high_confidence` matches only fortiweb|fortinet|cloudflare
    # — so every Google-fronted Prodex host was unreachable for waf/confirmed.
    #
    # ⚠ AND THE NAME IS NOT THE ONE WE ALL ASSUMED. The spec, the queue entry and my own
    # first draft said "Google Cloud Armor". wafw00f's signature says **Google Cloud App
    # Armor**. The key is derived from the bytes, not from what we call it in prose.
    #
    # ⚠ STRICTLY WIDENING. If the line has no " WAF." suffix the old one-word capture
    # still runs, so no detection that worked before can stop working here.
    m = _WAFW00F_NAMED.search(stdout)
    if m:
        ctx.waf_detected = True
        ctx.waf_kind = waf_kind_key(m.group("product"))
        log(f"WAF detected: {ctx.waf_kind} "
            f"(product={m.group('product')!r} vendor={m.group('vendor')!r}) "
            f"— will gate intrusive templates off")
        return
    m = re.search(r"is behind\s+([A-Za-z][A-Za-z0-9_\-]+)", stdout)
    if m:
        ctx.waf_detected = True
        ctx.waf_kind = waf_kind_key(m.group(1))
        log(f"WAF detected: {ctx.waf_kind} (single-token fallback) "
            f"— will gate intrusive templates off")
        return
    # Path 2: generic detection. "seems to be behind a WAF or some sort
    # of security solution" — wafw00f's response-code-heuristic firing
    # without a signature match. Set waf_kind='generic' so downstream
    # softening kicks in even though we don't know the specific WAF.
    if re.search(r"seems to be behind", stdout, re.IGNORECASE):
        ctx.waf_detected = True
        ctx.waf_kind = "generic"
        ctx.waf_generic_reason = _wafw00f_generic_reason(stdout)
        log("WAF detected: generic (wafw00f generic detection — kind unknown)")
        return
    log("no WAF detected by wafw00f")


def persist_stack_id_wafw00f(ctx: ScanContext) -> None:
    """E1 (Obsidian 146): persist the ALREADY-PARSED wafw00f verdict as a
    structured `stack_id_wafw00f` artifact so P1 reads a clean field instead of
    re-parsing wafw00f's raw text — the parse lives once, in detect_waf(). The raw
    wafw00f output is already captured separately as the `wafw00f` artifact; this
    is the structured verdict.

    PERSIST-ONLY: no classifier wiring (that is P1, with the soak reset), no
    findings, and NOT registered as a tool — so it cannot perturb close_out's
    tool-completeness invariant or the autocloser. Additive / no-reset.

    Always emitted, including the negative case (detected=False, kind=None) —
    "wafw00f ran and found no WAF" is itself a signal. evidence_class is applied
    downstream (P1): named verdicts (fortiweb, cloudflare, ...) are
    vendor-identifying; 'generic' is presence-only. Here we only record what
    wafw00f concluded."""
    verdict = {
        "schema": 1,
        "wafw00f_detected": bool(ctx.waf_detected),
        "wafw00f_kind": ctx.waf_kind,   # 'fortiweb'/'cloudflare'/'generic'/None
    }
    # 4o — on a generic verdict only, the reason wafw00f gave (additive: named and negative
    # verdicts keep their exact shape).
    reason = getattr(ctx, "waf_generic_reason", None)
    if ctx.waf_kind == "generic" and reason:
        verdict["wafw00f_generic_reason"] = reason
    ctx.artifacts.append(("stack_id_wafw00f", "json", json.dumps(verdict)))
    log(f"  stack_id_wafw00f (persist-only): detected={verdict['wafw00f_detected']} "
        f"kind={verdict['wafw00f_kind']!r}")


# ─── Tech stack detection (P2.5) ───────────────────────────────────────
def detect_tech_stack(ctx: ScanContext) -> None:
    """Run httpx -td against the target, populate ctx.tech_stack.

    Tech names httpx emits include: 'WordPress', 'Nginx', 'Apache',
    'IIS', 'ASP.NET', 'PHP', 'jQuery', 'Cloudflare', etc. Lowercased
    for downstream matching against the chunk-plan stack keys.
    """
    ctx.tools_run.append("httpx[-td]")
    rc, stdout, stderr = run_cmd(
        [
            "httpx",
            "-u", f"https://{ctx.web_host}",
            "-td",
            "-silent",
            "-json",
            "-timeout", "10",
            "-no-color",
        ],
        timeout=30,
    )
    # Per-chunk B1 wiring lockstep (2026-06-13, advisor note 2): every tool
    # appended to tools_run gets a detector-driven stamp. httpx is
    # single-shot; pre/post health assumed True (detect_waf just ran
    # successfully, so the target was reachable a moment ago — extra
    # healthcheck here is bandwidth without added signal).
    b1_reason = is_tool_output_degraded(
        tool="httpx[-td]",
        stdout=stdout, stderr=stderr, rc=rc,
        pre_health=True, post_health=True,
    )
    if b1_reason:
        mark_tool_degraded(ctx, "httpx[-td]", b1_reason, stderr=stderr)
        raise DegradedRunError(b1_reason, "httpx[-td]")
    # NOTE (4.7 ⑭′): crediting happens AFTER the parse, not before it.
    # "ok" previously meant "httpx ran", which a WAF block satisfies.
    rows = parse_httpx_rows(stdout) if rc == 0 else []
    if rows:
        # #32 — parseable JSON means a real HTTP response came back from
        # the target, even if that response was a block page. Reachability
        # via the Go stack nuclei shares is established either way, and
        # feeds the prior-tool-success short-circuit in
        # ensure_healthy_egress.
        ctx.target_proven_reachable = True
        ctx.artifacts.append(("httpx_tech", "json", "\n".join(
            json.dumps(r, separators=(",", ":")) for r in rows)))

    techs, n_valid, rejects = merge_tech_detection(rows)
    source = "httpx[-td]"

    if rejects:
        log(f"  tech-detect rejected {len(rejects)} row(s): {sorted(set(rejects))}")

    # Fix 3 — our own probe was blocked or yielded only a server banner.
    # Reuse the detection an earlier phase already banked this run rather
    # than planning nuclei against a stack we never actually saw.
    used_fallback_candidate = None
    if not tech_detection_meets_yield_floor(techs):
        prior_rows = tech_rows_from_artifacts(ctx.artifacts)
        prior_techs, _prior_valid, _prior_rejects = merge_tech_detection(prior_rows)
        if tech_detection_meets_yield_floor(prior_techs):
            log(f"  tech-detect fallback: own probe yielded "
                f"{sorted(techs) or '<none>'} ({n_valid} valid row(s)); using "
                f"{len(prior_techs)} tech(s) already observed this run")
            techs = prior_techs
            source = "artifact_fallback"
    else:
        # Own detection stands. Record whether an earlier phase saw MORE
        # than we are about to use — the union-across-sources question is
        # open with 4.7, so measure it rather than assume either way.
        prior_techs, _n, _r = merge_tech_detection(tech_rows_from_artifacts(ctx.artifacts))
        if len(prior_techs - techs) > 0:
            used_fallback_candidate = sorted(prior_techs - techs)

    ctx.tech_stack = techs
    detected = tech_detection_meets_yield_floor(techs)

    diag: dict[str, Any] = {
        "tech_source": source,
        "tech_count": len(techs),
        "rows_seen": len(rows),
        "rows_valid": n_valid,
    }
    if rejects:
        diag["rows_rejected"] = sorted(set(rejects))
    if used_fallback_candidate:
        diag["unused_prior_techs"] = used_fallback_candidate
    # Canonical-host verdict rides along on the tech-detect entry (4.7 77-79).
    # This is the phase the redirect actually breaks, so it is where someone
    # asking "why did this plan only 4 of 9 chunks?" will look. Without it the
    # decision existed ONLY in the workflow log — which is how the run #459
    # probe_raised bug stayed invisible to every DB query.
    if getattr(ctx, "canonical_diag", None):
        diag["canonical"] = ctx.canonical_diag

    # Stash BEFORE crediting: mark_tool_* replaces the entry, and under the
    # registry path run_phase credits again after this function returns.
    # phase_contract._merge_phase_diagnostics re-applies this either way.
    ctx.tool_diag["httpx[-td]"] = diag

    if detected:
        ctx.tech_detect_status = source
        mark_tool_ok(ctx, "httpx[-td]")
        ctx.tool_status["httpx[-td]"].update(diag)
        log(f"tech detected ({source}): {sorted(techs)}")
    else:
        # No usable stack from anywhere. Non-fatal by design — the scan
        # continues on the default plan — but recorded ok:false so the
        # shrunken plan cannot read as coverage, and so delta_close
        # cannot treat this run as evidence of remediation.
        reason = ("tech_detect_blocked" if rows and n_valid == 0
                  else "tech_detect_no_signal" if rows
                  else f"tech_detect_rc_{rc}" if rc != 0
                  else "tech_detect_no_output")
        ctx.tech_detect_status = reason
        mark_tool_degraded(ctx, "httpx[-td]", reason, stderr=stderr)
        ctx.tool_status["httpx[-td]"].update(diag)
        log(f"tech NOT detected ({reason}) — stack-specific nuclei chunks "
            f"will not be planned this run")


# ─── Target routing — FortiGate detection (P1) ─────────────────────────
# Hostname allowlist for known FortiGate-protected vhosts. wafw00f
# detection is the primary signal, but a permissively-configured
# FortiGate may not announce itself in headers. The allowlist is the
# defensive fallback so we apply safe-only + patient defaults reliably.
#
# ── FortiGate routing (rule 4b) ─────────────────────────────────────────────
# Safe-only routing keys on EVIDENCE, never on a hand-written list of hosts.
# Two branches: the scan's own runtime wafw00f verdict (a) and the classifier's
# recorded Fortinet vendor on THIS asset (b), read off the poll descriptor. No
# hostname list, no apex inheritance.
def _descriptor_asset(ctx) -> dict:
    """The per-asset block of the poll descriptor, or {} — fail closed to 'no
    evidence' when the descriptor is absent (e.g. __new__-built test contexts)."""
    desc = getattr(ctx, "descriptor", None)
    if not isinstance(desc, dict):
        return {}
    asset = desc.get("asset")
    return asset if isinstance(asset, dict) else {}


def is_fortigate_target(ctx: ScanContext) -> bool:
    """True if this scan target sits behind a FortiGate, on evidence only.

    Order of evidence:
      1. wafw00f said so at scan time (ctx.waf_kind contains 'forti')
      2. the classifier recorded a Fortinet vendor on THIS asset
         (vendor_product_confidence in {suspected, confirmed})
    """
    if ctx.waf_kind and "forti" in ctx.waf_kind:
        return True
    asset = _descriptor_asset(ctx)
    if asset.get("vendor_product_confidence") in ("suspected", "confirmed"):
        if is_fortinet_vendor(asset.get("vendor_product")):
            return True
    return False


# ─── Chunk plan tables ─────────────────────────────────────────────────
#
# Module-level so max_possible_chunk_count() bounds the plan from the SAME
# tables build_chunk_plan builds it from. A stack chunk added to one and
# missed by the other would make the recorded upper bound wrong in the one
# direction that matters — hiding a shrunken plan.

# Chunks that fire regardless of detected stack.
BASE_CHUNKS: list[tuple[str, str | None, str]] = [
    ("critical,high", None,  "critical + high severity (broad)"),
    ("medium",        "cve", "medium CVE templates"),
]

# (stack markers, tags, label) — fired only when the marker is in tech_stack,
# so we don't spend requests on templates that cannot possibly match.
STACK_CHUNKS: list[tuple[tuple[str, ...], str, str]] = [
    (("wordpress", "wp"),
     "wordpress,cms", "WordPress/CMS misconfig"),
    (("iis", "asp.net", "aspnet", "asp", "dotnet", ".net", "microsoft-iis"),
     "iis,asp,aspnet,dotnet,microsoft,windows", "IIS/.NET stack"),
    (("php",),    "php",        "PHP stack"),
    (("drupal",), "drupal,cms", "Drupal/CMS misconfig"),
    (("joomla",), "joomla,cms", "Joomla/CMS misconfig"),
]

CLOSER_CHUNKS: list[tuple[str, str | None, str]] = [
    ("medium", "exposure,config", "config + secret exposure"),
    ("medium", "tech",            "tech-stack-specific"),
]

# FortiGate / safe-only targets get breadth via IP rotation instead of
# breadth via templates: five identical safe chunks.
SAFE_ONLY_CHUNK_COUNT = 5


def nuclei_chunk_label(sev: str, tag: str | None) -> str:
    """Canonical name for a chunk, matching the tool_status key convention
    (`nuclei[critical,high]`, `nuclei[medium:cve]`) so a label recorded here
    is greppable against the phase entry it corresponds to.

    NOT named `chunk_label` — run_nuclei_chunk() already binds that name as a
    local, which would shadow this function inside the one place most likely
    to want it.
    """
    return f"{sev}:{tag}" if tag else sev


def apply_chunk_plan_meta(ctx) -> None:
    """Fold ctx.chunk_plan_meta into EVERY nuclei tool_status entry.

    🔴 WHY THIS EXISTS (2026-09-07). phase_contract._merge_phase_diagnostics
    does this too — but only for phases that run through `run_phase`. Medium's
    nuclei chunks are credited directly inside the chunk loop, so the merge
    never reached them. Measured over 90 days at the time of writing:

        heavy   226 runs,  10 carrying planned_chunks
        medium   54 runs,   0 carrying planned_chunks

    ⑭′.4 — the mechanism built specifically to make a SHRUNKEN NUCLEI PLAN
    visible — had therefore never once fired on the tier that actually shrinks
    plans. The field was written to ctx and silently dropped on the floor.

    Called from close_out AND degraded_out, i.e. from the two places every
    outcome path passes through on its way to serialising tool_status, rather
    than from the chunk loop. A merge that lives on the happy path is a merge
    that is absent from exactly the runs worth explaining.

    Keys are additive and disjoint from the verdict keys (ok / evidence /
    percent / reason), so this cannot alter a verdict — same contract as
    _merge_phase_diagnostics, deliberately.
    """
    meta = getattr(ctx, "chunk_plan_meta", None)
    if not meta:
        return
    for name, entry in (getattr(ctx, "tool_status", None) or {}).items():
        if name.startswith("nuclei") and isinstance(entry, dict):
            entry.update(meta)


def apply_cut_class(ctx) -> None:
    """Stamp `cut_class` on every phase that did not fully complete (4.7 ㉚).

    The bottleneck class, not the raw reason: `time` / `filter` / `transport` /
    `policy` / `tool`. See degradation.py for the taxonomy and the measured
    distribution that shaped it.

    WHY A DERIVED FIELD RATHER THAN A NEW ARGUMENT AT ~15 CALL SITES: the
    reasons are already written correctly and in one vocabulary; what was
    missing was the grouping. Deriving once, here, means every phase in every
    tier gets classified — including reasons written by code this function has
    never heard of — and there is exactly one place to look when a class is
    wrong. Call sites cannot each get it subtly different.

    Called from the same close_out / degraded_out seam as apply_chunk_plan_meta,
    for the same reason: those are the two points EVERY outcome path passes
    through before tool_status is serialised. Putting it in the phase loop is
    what made ⑭′.4 invisible on medium for months.

    Additive: writes only `cut_class`, never touches a verdict. A phase that
    completed cleanly gets no key at all — absence means "nothing was cut",
    which is the honest reading.
    """
    for entry in (getattr(ctx, "tool_status", None) or {}).values():
        if not isinstance(entry, dict):
            continue
        cls = classify_cut_reason(phase_cut_reason(entry))
        if cls is not None:
            entry["cut_class"] = cls


def unconditional_standard_labels() -> list[str]:
    """The chunks EVERY standard target is offered regardless of detected stack.

    Deliberately excludes STACK_CHUNKS. Those are mutually exclusive in practice
    — no host is WordPress AND Drupal AND Joomla AND IIS AND PHP — so counting
    all 5 into a denominator produces `actual / impossible` rather than
    `actual / should-have-been`, which is alarmist rather than informative
    (4.7 guard 1 on the 2026-09-07 self-certification ruling).

    BASE + CLOSER is the honest floor: 4 chunks, every standard asset, always.
    """
    return ([nuclei_chunk_label(s, t) for s, t, _ in BASE_CHUNKS]
            + [nuclei_chunk_label(s, t) for s, t, _ in CLOSER_CHUNKS])


def omitted_unconditional_labels(chunks: list[tuple[str, str | None, str]]) -> list[str]:
    """Which unconditional standard chunks this plan never offered.

    THE POINT: for a safe-only target this returns ['critical,high',
    'medium:cve', 'medium:exposure,config'] — the plan is 5 chunks, MORE than
    the 4 unconditional ones, so any COUNT comparison reads as healthy. The
    deficit is compositional, not cardinal. Count is the wrong instrument here;
    naming the missing chunks is the right one.
    """
    present = {nuclei_chunk_label(s, t) for s, t, _ in chunks}
    return [lbl for lbl in unconditional_standard_labels() if lbl not in present]


def max_possible_chunk_count(ctx: ScanContext) -> int:
    """Upper bound on this target's plan, had tech detection succeeded.

    4.7 ⑭′.4 ruled the recorded `planned_chunks` should be the UPPER BOUND
    rather than the post-detection plan: a plan shrunk by a blocked
    tech-detect is otherwise internally consistent and reads as a
    legitimate smaller plan. planned_chunks > actual_chunks is the signal.

    2026-09-07 — safe-only targets NO LONGER return SAFE_ONLY_CHUNK_COUNT.
    Doing so made the safe-only plan its own upper bound, so planned == actual,
    ⑭′.4 never fired, all 5 chunks reported ok, and the asset SELF-CERTIFIED as
    fully covered while never having been offered a critical/high template.
    172 of 391 Command assets (44%) read as covered on that basis. A different
    plan is not a complete plan just because it finished.

    THRESHOLD_PROBE keeps its own bound — it is an operator-invoked diagnostic
    with a deliberately narrow plan, not a routing decision made on the asset's
    behalf, so it is not a misrepresentation.
    """
    if THRESHOLD_PROBE_MODE and THRESHOLD_PROBE_SAFE_ONLY:
        return SAFE_ONLY_CHUNK_COUNT
    return len(BASE_CHUNKS) + len(STACK_CHUNKS) + len(CLOSER_CHUNKS)


# ─── Chunk plan builder (P1 + P2.5 combined) ───────────────────────────
def build_chunk_plan(ctx: ScanContext) -> list[tuple[str, str | None, str]]:
    """Return the list of (severity_filter, tag_filter, description) for
    this target's nuclei chunks.

    Routing logic:
      • THRESHOLD_PROBE_MODE+SAFE_ONLY → 5x medium,tech (existing behavior)
      • is_fortigate_target → 5x medium,tech (safe-only, proven survives)
      • Otherwise → stack-aware plan:
          - Always: critical+high (broad), medium CVE, exposure/config,
            tech baseline
          - WordPress detected → +medium,wordpress,cms
          - IIS/.NET detected → +medium,iis,asp,aspnet,dotnet
          - PHP detected → +medium,php
          - Drupal detected → +medium,drupal,cms
          - Joomla detected → +medium,joomla,cms
    """
    # PROBE+SAFE_ONLY still has its own plan
    if THRESHOLD_PROBE_MODE and THRESHOLD_PROBE_SAFE_ONLY:
        return [
            ("medium", "tech", f"tech-stack (safe-only probe #{i+1}/5)")
            for i in range(5)
        ]

    # P1: FortiGate → safe-only. Broad templates proven to ban every
    # time on these targets regardless of patience/UA/crawl-first; only
    # medium,tech reliably completes. Five identical safe chunks rotate
    # IPs for breadth-via-rotation rather than breadth-via-templates.
    if is_fortigate_target(ctx):
        log(f"  target_class=FortiGate (waf_kind={ctx.waf_kind}, "
            f"vendor={_descriptor_asset(ctx).get('vendor_product')}) → safe-only plan")
        return [
            ("medium", "tech", f"FortiGate safe-only chunk {i+1}/5")
            for i in range(5)
        ]

    # P2.5: stack-aware plan for non-FortiGate targets
    stack = ctx.tech_stack
    chunks: list[tuple[str, str | None, str]] = list(BASE_CHUNKS)
    # Stack-specific chunks — only fire templates that could possibly match
    for markers, tags, label in STACK_CHUNKS:
        if any(t in stack for t in markers):
            chunks.append(("medium", tags, label))
    chunks.extend(CLOSER_CHUNKS)
    upper = max_possible_chunk_count(ctx)
    log(f"  target_class=standard (stack={sorted(stack) or '<unknown>'}) → "
        f"{len(chunks)}-chunk plan (of {upper} possible)")
    if len(chunks) < upper and not tech_detection_meets_yield_floor(stack):
        # Visible in the log as well as in tool_status: this plan is small
        # because we never saw a stack, not because the target has none.
        log(f"  ⚠ plan shrunk: no usable tech signal, so "
            f"{upper - len(chunks)} stack-specific chunk(s) were not planned")
    return chunks


def is_effective_patient_mode(ctx: ScanContext) -> bool:
    """Patient mode auto-on for FortiGate targets even if workflow input
    is false. Operator can still disable via PATIENT_MODE_OFF=true env.
    """
    if os.environ.get("PATIENT_MODE_OFF", "").lower() in ("true", "1", "yes"):
        return False
    return PATIENT_MODE or is_fortigate_target(ctx)


def needs_softened_rate(ctx: ScanContext) -> bool:
    """True if the target deserves a gentler nuclei rate but doesn't
    need full PATIENT mode (no cooldowns, no rotation recovery — just
    slower probing so the WAF doesn't silently filter scanner traffic).

    Triggers:
    - Any WAF detected (FortiGate already covered by PATIENT)
    - WordPress in tech_stack (Mac runbook treats WP gently regardless
      of WAF detection — managed WP hosts often filter scanner-shape
      traffic without announcing themselves)

    FortiGate targets get PATIENT instead, which already includes the
    slower rate plus cooldowns and inter-chunk delays. Don't double up.
    """
    if is_fortigate_target(ctx):
        return False
    if ctx.waf_detected:
        return True
    # Substring match on tech_stack — httpx -td sometimes emits plugin
    # names like "email encoder for wordpress" rather than clean tokens.
    if any("wordpress" in t or t == "wp" for t in ctx.tech_stack):
        return True
    return False


# ─── nuclei (chunked) ──────────────────────────────────────────────────
NUCLEI_SEVERITY_MAP = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MODERATE",
    "low": "LOW", "info": "INFO", "unknown": "INFO",
}


def discover_target_urls(ctx: ScanContext) -> list[str]:
    """Build the URL list nuclei will be chunked across.

    For a single-host Medium scan, nuclei is typically run against the
    BASE URL and nuclei itself fans out across templates. So the "URLs
    to chunk" are really TEMPLATE CHUNKS, not URL chunks.

    Strategy: split nuclei's template severity classes into chunks so
    each chunk is bounded:
      - critical+high severity templates
      - medium severity templates split into N batches by tag
    """
    # For the initial Medium tier implementation, we just run nuclei
    # against the root URL once per chunk with different template
    # filters. Future enhancement: discover sub-paths via katana/ffuf
    # first and feed those as the chunked URL list.
    base = f"https://{ctx.web_host}"
    return [base]


def run_katana_crawl(ctx: ScanContext, base_url: str) -> str | None:
    """Run katana against the target ONCE at scan start to produce a URL
    list. Used by CRAWL_FIRST_MODE to scope nuclei to crawled URLs only
    (no template-driven path enumeration that would hit /wp-login,
    /admin, /.env and trip FortiGate bot-trap signatures).

    Returns the path to a file containing one URL per line (>= CRAWL_MIN_URLS).

    Spec 221 ruling ①: there is NO path-enum fall-back. A failed / blocked /
    empty crawl raises DegradedRunError — it never returns None to let the caller
    run `-u target` (which would re-introduce the /.env, /wp-login path probes
    crawl-first exists to avoid, tripping the ban). Evidence-mandatory: real URL
    surface or DEGRADED.
    """
    ctx.tools_run.append("katana")
    ua = pick_ua()
    out_file = f"/tmp/katana_urls_{ctx.scan_run_id}.txt"
    cmd = [
        "katana",
        "-u", base_url,
        "-d", str(CRAWL_DEPTH),
        "-H", f"User-Agent: {ua}",
        "-silent",
        "-jc",  # include javascript-discovered endpoints
        "-o", out_file,
    ]
    # Pace the crawl on FortiGate targets — STEALTH_UA + auto-patient
    # for FortiGate-hostnames both imply gentleness.
    if STEALTH_UA or is_effective_patient_mode(ctx):
        cmd += ["-rate-limit", "10"]
    log(f"crawl-first: katana crawling {base_url} (depth={CRAWL_DEPTH}, wall={CRAWL_WALL_S}s)")
    rc, stdout, stderr = run_cmd(cmd, timeout=CRAWL_WALL_S)

    # Per-chunk B1 wiring lockstep (2026-06-13, advisor note 2): every tool
    # appended to tools_run gets a detector-driven stamp. katana is
    # single-shot. Only fires in CRAWL_FIRST_MODE today but the lockstep
    # invariant means it MUST stamp tool_status either way.
    b1_reason = is_tool_output_degraded(
        tool="katana",
        stdout=stdout, stderr=stderr, rc=rc,
        pre_health=True, post_health=True,
    )
    if b1_reason:
        mark_tool_degraded(ctx, "katana", b1_reason, stderr=stderr)
        raise DegradedRunError(b1_reason, "katana")
    # Ruling ① — crawl-empty / crawl-failed is DEGRADED, NEVER a silent fall-back
    # to path-enum. The old code returned None on any of these, and the caller
    # then ran nuclei `-u target`, re-introducing the exact signature paths
    # crawl-first exists to avoid (tripping the FortiGate ban). Each failure mode
    # stamps tool_status (degraded) and raises; mark_tool_ok moves to the success
    # path so the stamp is never both ok AND degraded.
    if rc != 0:
        reason = "crawl_failed"
        log(f"  katana rc={rc} — crawl FAILED; DEGRADING (no path-enum fall-back)")
        log(f"  stderr: {stderr[:300]}")
        mark_tool_degraded(ctx, "katana", reason, stderr=stderr)
        raise DegradedRunError(reason, "katana")
    try:
        with open(out_file) as f:
            urls = [u.strip() for u in f if u.strip()]
    except Exception as e:
        reason = "crawl_output_unreadable"
        log(f"  could not read katana output: {e} — DEGRADING")
        mark_tool_degraded(ctx, "katana", reason)
        raise DegradedRunError(reason, "katana")

    log(f"  katana discovered {len(urls)} URL(s) (floor CRAWL_MIN_URLS={CRAWL_MIN_URLS})")
    if len(urls) < CRAWL_MIN_URLS:
        # crawl-empty on a FortiGate asset = the FortiGate blocked the crawl
        # (Trap B). Surface it as DEGRADED; that's the diagnostic signal, not a
        # false ok hiding zero coverage.
        reason = "crawl_empty_no_surface"
        log(f"  crawl below floor ({len(urls)} < {CRAWL_MIN_URLS}) — DEGRADING "
            f"(never falls back to path-enum on a ban-on-signature WAF)")
        mark_tool_degraded(ctx, "katana", reason)
        raise DegradedRunError(reason, "katana")

    # Real URL surface discovered — record evidence + stamp ok on the success path.
    ctx.artifacts.append(("katana", "text", "\n".join(urls)))
    mark_tool_ok(ctx, "katana")
    return out_file


def run_nuclei_chunk(ctx: ScanContext, target_url: str,
                     severity_filter: str, tag_filter: str | None,
                     rate_override: int | None = None,
                     url_list_file: str | None = None
                     ) -> tuple[int, int, list[int], str, str]:
    """Run one nuclei chunk. Returns (rc, match_count, response_codes_observed,
    stdout, stderr).

    response_codes_observed is populated from nuclei's stats output if
    we can parse it; otherwise it's empty.

    stdout/stderr returned 2026-06-13 (batch 2 per-chunk B1 wiring) so
    the caller can pass them to is_tool_output_degraded for the
    Layer 2 unreachable-pattern backstop.

    rate_override: if set, used instead of NUCLEI_RATE_LIMIT. Threshold
    probe mode passes a per-chunk rate from the ladder.

    url_list_file: if set, nuclei runs with -list <file> against the
    crawled URLs instead of -u target_url. CRAWL_FIRST_MODE uses this
    to avoid template-driven path enumeration on WAF-sensitive targets.

    NOTE: tools_run.append moved to the chunked caller 2026-06-13 so
    every chunk-name in tools_run has a matching tool_status entry
    stamped at the same call site. Required for the close_out set-
    equality invariant (B2).
    """
    ua = pick_ua()
    if rate_override is not None:
        effective_rate = rate_override
    elif STEALTH_UA:
        effective_rate = STEALTH_RATE_LIMIT
    else:
        effective_rate = NUCLEI_RATE_LIMIT

    cmd = ["nuclei"]
    if url_list_file:
        cmd += ["-list", url_list_file]
    else:
        cmd += ["-u", target_url]
    cmd += [
        "-rate-limit", str(effective_rate),
        "-c", str(NUCLEI_CONCURRENCY),
        "-timeout", str(NUCLEI_TIMEOUT_S),
        "-H", f"User-Agent: {ua}",
        "-severity", severity_filter,
        "-silent", "-jsonl", "-no-color",
        # ── -stats: the INSTRUMENT for coverage bucketing (4.7 ruling ⑭) ──────
        # Run #2632 and #2635 both proved there is nothing to parse without it:
        # every cut chunk's persisted stderr was exactly {"raw": "\ntimeout after
        # 180s"} — our OWN appended text. `-silent` suppresses nuclei's progress
        # output entirely, so a killed chunk tells us nothing about how much of
        # its template set it got through.
        #
        # That is why `coverage` is still hard-coded "unknown": ruling ③ said
        # bucket it honestly, and we cannot evidence a bucket we cannot measure.
        # -stats emits periodic progress to STDERR (stdout stays clean JSONL, so
        # the finding parser is untouched), and run_cmd now retains partial
        # stderr on timeout, so the counts survive the kill.
        #
        # ⚠ INCREMENT 2a — EMIT ONLY, DELIBERATELY NO PARSER YET. 4.7 required
        # verifying that nuclei actually emits mid-run under WAF-safe pacing
        # before we depend on it; if it only emitted at end-of-run, a killed
        # chunk would emit nothing and the instrument would be worthless. I
        # cannot run nuclei here, so the next live run reads the artifact and
        # tells us the real format — then 2b writes the parser against what we
        # observed, not against a guessed regex. Same discipline that stopped us
        # shipping a regex for a format that did not exist.
        #
        # -stats over -stats-json per ⑭: we need requests/templates counts, and
        # the smaller instrument is the right one.
    ]
    if NUCLEI_STATS_ENABLED:
        cmd += ["-stats", "-stats-interval", str(NUCLEI_STATS_INTERVAL_S)]
    if tag_filter:
        cmd += ["-tags", tag_filter]
    cmd += nuclei_exclusion_args(ctx.waf_detected)   # D-056 — see the constant

    chunk_label = f"nuclei[{severity_filter}{':'+tag_filter if tag_filter else ''}]"

    # ⛔ D-056 FAIL-CLOSED — see NUCLEI_GUARD_REFUSED_RC. Read every template
    # this chunk would run, BEFORE anything is sent.
    _allowed, _refused, _refusal, _policy_skip = d056_screen_templates(
        severity_filter, tag_filter, ctx.waf_detected)
    if _policy_skip:
        log(f"  {chunk_label}: skipped — {_policy_skip}. nuclei NOT run; nothing sent.")
        return (NUCLEI_POLICY_SKIP_RC, 0, [], "",
                f"{NUCLEI_POLICY_SKIP_REASON}: {_policy_skip}")
    if _refused:
        try:
            import nuclei_auth_guard as _guard
            ctx.artifacts.append((f"{chunk_label}_d056_refused", "text",
                                  _guard.refused_report(_refused)))
        except Exception:  # pragma: no cover - the report is evidence, not control
            pass
        log(f"  {chunk_label}: D-056 guard refused {len(_refused)} login-type "
            f"template(s); {len(_allowed)} may run")
    if _refusal:
        log(f"  {chunk_label}: ⛔ REFUSED by the D-056 guard — {_refusal}. "
            f"nuclei NOT run; nothing sent.")
        return (NUCLEI_GUARD_REFUSED_RC, 0, [], "",
                f"{NUCLEI_GUARD_REFUSED_REASON}: {_refusal}")

    # ── relay 459: COVERAGE CURSOR — hand nuclei only the next unscanned slice,
    # so consecutive runs sweep the whole corpus instead of re-running the same
    # ~27% every time (relay 450 finding / 454 ruling). The slice is sized under
    # the wall so it COMPLETES, which is what turns "cut mid-run" into "slice
    # done, sweep advancing". FAIL-SAFE: any problem here (no cursor table on this
    # instance, DB blip, empty list, or -list crawl mode) falls through to the
    # full-corpus run exactly as before. Template-mode only — never slice a crawl.
    _slice_plan = None
    _slice_file = None
    _guard_file = None
    try:
        _cov_dsn = ctx.dsn or os.environ.get("SUPABASE_DSN")
        if _cov_dsn and not url_list_file:
            import coverage_wire as _cw
            # D-056: the cursor slices the ALLOWED list, never the raw listing.
            _slice_file, _slice_plan = _cw.plan_and_write_slice(
                _cov_dsn, ctx.asset_id, chunk_label, _allowed)
            log(f"  {chunk_label}: coverage cursor -> slice "
                f"[{_slice_plan['start']}:{_slice_plan['end']}] of "
                f"{len(_allowed)}"
                f"{' (pass wrapped)' if _slice_plan.get('wrapped') else ''}")
    except Exception as _cov_e:  # pragma: no cover - defensive, degrade to the allowed list
        log(f"  {chunk_label}: coverage cursor unavailable ({_cov_e!r}) — "
            f"the whole ALLOWED list this run")
        _slice_plan = None
    if _slice_plan is not None and _slice_file:
        # The cursor wrote this file. Before nuclei sees it: every line must be
        # on the allowed list, it must not be empty, and paths become absolute.
        try:
            import nuclei_auth_guard as _guard
            _bad = _guard.finalize_list_file(_slice_file, _allowed, nuclei_templates_dir())
        except Exception as _fe:  # noqa: BLE001
            _bad = f"the slice could not be checked ({_fe!r})"
        if _bad:
            log(f"  {chunk_label}: ⛔ REFUSED — {_bad}. nuclei NOT run; nothing sent.")
            try:
                os.remove(_slice_file)
            except Exception:
                pass
            return (NUCLEI_GUARD_REFUSED_RC, 0, [], "",
                    f"{NUCLEI_GUARD_REFUSED_REASON}: {_bad}")
        cmd += ["-t", _slice_file]
    else:
        # No cursor (no DSN, crawl mode, or the cursor failed): run the whole
        # ALLOWED list. Still `-t <file>`, never the bare library.
        try:
            import nuclei_auth_guard as _guard
            _guard_file = _guard.write_list(_allowed, nuclei_templates_dir())
        except Exception as _gw:  # noqa: BLE001
            log(f"  {chunk_label}: ⛔ REFUSED — could not write the D-056 "
                f"allowed list ({_gw!r}). nuclei NOT run; nothing sent.")
            if _slice_file:
                try:
                    os.remove(_slice_file)
                except Exception:
                    pass
            return (NUCLEI_GUARD_REFUSED_RC, 0, [], "",
                    f"{NUCLEI_GUARD_REFUSED_REASON}: could not write the allowed list")
        cmd += ["-t", _guard_file]
    # Last line of defence: nuclei never runs without an explicit, NON-EMPTY
    # template list (an empty -t list may fall back to the whole library).
    _tfile = cmd[cmd.index("-t") + 1] if "-t" in cmd else None
    if not _tfile or not os.path.exists(_tfile) or os.path.getsize(_tfile) == 0:
        for _f in (_slice_file, _guard_file):
            if _f:
                try:
                    os.remove(_f)
                except Exception:
                    pass
        return (NUCLEI_GUARD_REFUSED_RC, 0, [], "",
                f"{NUCLEI_GUARD_REFUSED_REASON}: no non-empty -t list on the command")

    rc, stdout, stderr = run_cmd(cmd, timeout=NUCLEI_CHUNK_WALL_S)

    # ── relay 459: advance the cursor ONLY on a clean completion (rc == 0). A
    # wall-cut (rc == 124) or any non-zero is partial -> do NOT advance, so the
    # next run re-dispatches the same slice rather than marking it covered.
    # Best-effort; a failed write never fails the scan (worst case: no advance).
    if _slice_plan is not None:
        try:
            import coverage_wire as _cw2
            _completed = (rc == 0)
            # 270 Change 2: on a cut, hand the cursor how far this window got
            # (requests/total from -stats) so the NEXT window is sized from the
            # measurement instead of the blind 0.85 step. None on a completion,
            # or when -stats gave nothing to measure (the fold ignores None).
            _cut_fraction = None
            if not _completed:
                _st = parse_nuclei_stats(stderr)
                if _st and _st.get("total"):
                    _cut_fraction = _st.get("requests", 0) / _st["total"]
            _cw2.record_completion(
                (ctx.dsn or os.environ.get("SUPABASE_DSN")),
                ctx.asset_id, chunk_label,
                plan=_slice_plan, completed=_completed,
                corpus_id=_cw2.corpus_id_from_meta(ctx.corpus_prewarm_meta),
                corpus_size=_slice_plan.get("corpus_size"),
                cut_fraction=_cut_fraction)
            if not _completed:
                # relay 464 F2 — a non-zero rc means the cursor did NOT advance;
                # surface it so "coverage silently never accrues" can't hide as a
                # healthy-looking run indistinguishable from today's 27%.
                log(f"  {chunk_label}: coverage cursor HELD (nuclei rc={rc}, "
                    f"not 0) — same slice re-dispatches next run")
        except Exception as _cov_w:  # pragma: no cover
            log(f"  {chunk_label}: coverage cursor write failed ({_cov_w!r}) — "
                f"not fatal")
    # relay 464 F5 — cleanup gated on the FILE, not the plan: a slice file written
    # before a later raise (which nulls _slice_plan) must still be removed.
    if _slice_file:
        try:
            os.remove(_slice_file)
        except Exception:
            pass
    if _guard_file:
        try:
            os.remove(_guard_file)
        except Exception:
            pass
    ctx.artifacts.append((chunk_label, "jsonl", stdout))
    if NUCLEI_STATS_ENABLED and stderr.strip():
        # Increment 2a observation capture. mark_tool_partial already persists
        # stderr on the CUT path, but a cut chunk alone cannot tell us the
        # denominator — "sent 900 requests" means nothing without knowing what a
        # COMPLETED chunk of the same plan sends. Capturing both is what makes
        # ruling ③'s buckets computable rather than guessable.
        ctx.artifacts.append((
            f"{chunk_label}_stats", "text",
            stderr[:MARK_DEGRADED_STDERR_ARTIFACT_CAP_BYTES],
        ))

    matches = 0
    for line in stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            m = json.loads(line)
        except Exception:
            continue
        matches += 1
        ctx.total_requests += 1

        info = m.get("info", {})
        sev_raw = (info.get("severity") or "info").lower()
        severity = NUCLEI_SEVERITY_MAP.get(sev_raw, "INFO")
        name = info.get("name", m.get("template-id", "unknown"))
        tpl_id = m.get("template-id", "")
        descr = (info.get("description") or "").strip()
        matched = m.get("matched-at", m.get("host", ""))
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]

        ctx.findings.append(MediumFinding(
            check_name=f"nuclei-{tpl_id}",
            title=f"{name} ({tpl_id})",
            severity=severity,
            category="dast",
            description=(
                descr or
                f"nuclei template {tpl_id} matched against {matched}. "
                f"Severity per the template author. Review the matched-at URL."
            ),
            tags=["nuclei", tpl_id] + tags[:10],
            references=refs[:10],
            raw_excerpt=json.dumps(m, indent=2)[:2500],
        ))

    return rc, matches, [], stdout, stderr


def nuclei_templates_dir() -> str:
    """Resolve the corpus directory nuclei ACTUALLY uses.

    Read it out of nuclei's own config rather than assuming a path. $HOME
    differs between image build (/root) and run (/github/home), which is
    precisely how the Dockerfile's pre-pull ended up in a directory nuclei
    never reads — measured, not theorised.
    """
    cfg = os.path.expanduser("~/.config/nuclei/.templates-config.json")
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        p = d.get("nuclei-templates-directory")
        if isinstance(p, str) and p.strip():
            return p.strip()
    except Exception:
        pass
    return os.path.expanduser("~/nuclei-templates")


def corpus_identity(tdir: str) -> dict[str, Any]:
    """#31 stamp — identify the corpus PRESENT at scan time.

    ⚠ Hashes EVERY file, not just *.yaml. In the production image both template
    directories hash IDENTICALLY over *.yaml yet return `nuclei -tl` counts 9
    apart, because `.nuclei-ignore` is not yaml and changes which templates
    execute. A yaml-only hash is not a corpus identity.
    """
    version = None
    cfg = os.path.expanduser("~/.config/nuclei/.templates-config.json")
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            version = json.load(fh).get("nuclei-templates-version")
    except Exception:
        pass
    h = hashlib.sha256()
    files = 0
    try:
        for root, dirs, names in os.walk(tdir):
            dirs.sort()
            for n in sorted(names):
                full = os.path.join(root, n)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    size = -1
                rel = os.path.relpath(full, tdir)
                h.update(("%s:%d\n" % (rel, size)).encode("utf-8", "replace"))
                files += 1
    except Exception:
        pass
    return {
        "templates_version": version,
        "dir": tdir,
        "files": files,
        "dir_sha256": h.hexdigest() if files else None,
    }


def corpus_floor_failed(count: int) -> str | None:
    """INPUT floor verdict. Returns a stable slug, or None when the corpus is
    plausible. Pure function so the gate can be tested at the boundary —
    including the case it must PASS (㉟)."""
    if count < 0:
        return "corpus_unreadable"
    if count == 0:
        return "corpus_empty"
    if count < NUCLEI_CORPUS_MIN_TEMPLATES:
        return "corpus_below_input_floor"
    return None


def prewarm_corpus(ctx: ScanContext) -> None:
    """Fetch and verify the nuclei template corpus BEFORE any chunk runs.

    One change, three problems (4.7 ruling 2026-09-10):
      1. moves the ~21s runtime download OUT of NUCLEI_CHUNK_WALL_S, off the
         `critical,high` chunk that was ~30s short of completing;
      2. adds an INPUT floor, closing "empty or partial fetch recorded as a
         clean scan" — which feeds the autocloser and closes findings as
         remediated;
      3. takes #31's corpus stamp once per run, from the resolved directory.

    The 21s is spent either way and inside the cumulative budget either way.
    The only thing that changes is whether crit/high spends it DOWNLOADING or
    SCANNING, so this is recovered scanning at zero cost to anything else — on
    both instances, regardless of which constraint binds there.

    ⚠ TRANSPORT vs VERDICT. A fetch that TIMES OUT is transport — retry it. A
    fetch that COMPLETES and yields a trivial corpus is a VERDICT — degrade,
    and never retry. Retrying a verdict is how a fail-closed gate quietly
    becomes fail-open.
    """
    # ⚠ CREDIT THE PHASE — do not remove, and do not move to the exit paths.
    # THE SAME TWO-DISPATCH ASYMMETRY AS THE WIRING BUG THIS FOLLOWS. On heavy
    # the registry credits via run_phase() (phase_contract.py:702). Medium calls
    # prewarm_corpus(ctx) directly from run()'s linear body, where NOTHING does
    # — so tool_status gained a key that tools_run never had, and
    # assert_tool_status_invariant (close_out only) raised
    # `unclaimed=['corpus_prewarm']`. EVERY prewarm-enabled medium degraded.
    # Confirmed live on both instances 2026-09-11: Prodex #593, Command #2882.
    #
    # ⚠ THE PERSISTED ROW HIDES THIS. degraded_out calls
    # reconcile_tool_status_invariant, which appends the missing name, so
    # scan_run.tools_run reads clean afterwards. Only status + error_message
    # show it. Do not "verify" this by inspecting tools_run.
    #
    # Safe on heavy: legacy_adapter runs this body against a RECORDING PROXY,
    # so the append lands on the proxy and run_phase credits the real ctx —
    # the same arrangement as detect_waf/"wafw00f", the working control.
    #
    # ⛔ THIS DELIBERATELY INVERTS run_phase's DOCUMENTED ORDER. That docstring
    # says: "ORDER IS THE POINT. tools_run is credited AFTER fn returns, never
    # before, so a tool that ran and failed can never count as coverage for the
    # note-127 autocloser." Crediting first is a real exception to that rule and
    # is licensed by TWO PROPERTIES OF THIS PHASE — not by general permission:
    #
    #   1. corpus_prewarm EMITS NO FINDINGS, and coverage requires ok='true' in
    #      tool_status (migration 20260828a). Presence in tools_run alone is not
    #      coverage, and only the two real exit paths write tool_status. So an
    #      early credit cannot manufacture coverage for anything the autocloser
    #      reads. Pinned by test_early_credit_is_licensed_by_no_findings.
    #   2. the phase name is OUTSIDE the `nuclei%` namespace (8 prefix
    #      consumers, incl. asm_autoclose_producer_patterns). Under the ORIGINAL
    #      name `nuclei_corpus` this append would have SATISFIED that prefix on
    #      runs where nuclei never scanned — the rename is what makes crediting
    #      here safe at all. Pinned by
    #      test_phase_name_is_OUTSIDE_the_nuclei_prefix_namespace.
    #
    # ⚠ If either property ever stops holding, move the credit to the exit paths.
    #
    # ⚠ The exception window (nuclei_templates_dir / run_cmd / corpus_identity,
    # which hashes a dir that may not exist) cannot corrupt the persisted record:
    # a raw raise here routes to run()'s generic `except Exception` → fail_out,
    # which writes ONLY the error text after a rollback. tool_status and
    # tools_run are never persisted on that path, so the `missing` direction
    # never reaches the DB. The run is `failed` and loud, which is louder than
    # degraded. (reconcile_tool_status_invariant DOES repair both directions,
    # and assert_tool_status_invariant auto-stamps `missing` before raising —
    # neither is reached here, and neither is needed.)
    ctx.tools_run.append("corpus_prewarm")
    tdir = nuclei_templates_dir()
    log(f"→ nuclei corpus pre-warm (dir={tdir}, wall={NUCLEI_CORPUS_WALL_S}s)")
    count = -1
    stderr = ""
    elapsed = 0.0
    attempts = 0
    for attempt in range(1, NUCLEI_CORPUS_FETCH_RETRIES + 2):
        attempts = attempt
        t0 = time.time()
        rc, stdout, stderr = run_cmd(["nuclei", "-tl", "-silent"],
                                     timeout=NUCLEI_CORPUS_WALL_S)
        elapsed = round(time.time() - t0, 1)
        if rc == 124:
            # TRANSPORT: the fetch hung. Retry — this is not a verdict.
            log(f"  attempt {attempt}: TIMEOUT after {elapsed}s "
                f"— transport, retrying")
            count = -1
            continue
        count = sum(1 for ln in stdout.splitlines() if ln.strip())
        log(f"  attempt {attempt}: rc={rc} templates={count} in {elapsed}s")
        # A completed fetch is a VERDICT whatever it yielded. Do not retry.
        break

    ident = corpus_identity(tdir)
    ident.update({"templates_listed": count, "fetch_seconds": elapsed,
                  "attempts": attempts})
    ctx.corpus_prewarm_meta = ident

    floor = corpus_floor_failed(count)
    if floor:
        ctx.corpus_prewarm_ok = False
        ctx.tool_diag["corpus_prewarm"] = ident
        mark_tool_degraded(ctx, "corpus_prewarm", floor, stderr=stderr)
        log(f"  corpus FAILED the input floor: {floor} "
            f"(listed={count}, floor={NUCLEI_CORPUS_MIN_TEMPLATES}) "
            f"— nuclei chunks will be SKIPPED, not run against a bad corpus")
        return

    ctx.corpus_prewarm_ok = True
    ctx.tool_diag["corpus_prewarm"] = ident
    mark_tool_ok_evidenced(
        ctx, "corpus_prewarm",
        Evidence.measured(items=count,
                          templates_version=ident.get("templates_version"),
                          dir_sha256=ident.get("dir_sha256"),
                          corpus_files=ident.get("files"),
                          fetch_seconds=elapsed),
    )
    log(f"  corpus OK: {count} templates, version="
        f"{ident.get('templates_version')}, files={ident.get('files')}, "
        f"sha256={str(ident.get('dir_sha256'))[:16]}… in {elapsed}s")


def run_nuclei_chunked(ctx: ScanContext) -> None:
    """Run nuclei in multiple chunks, rotating VPN between each.

    Chunks defined by severity + tag combinations so each chunk runs a
    bounded subset of templates against the target.

    When THRESHOLD_PROBE_MODE is active, the rate is overridden per
    chunk from THRESHOLD_PROBE_RATE_LADDER, and a post-chunk healthcheck
    is run on the SAME egress IP before rotating away — so we can map
    rate-to-ban behavior in a single scan.
    """
    # ── INPUT-FLOOR GATE (4.7 ruling 2026-09-10) ────────────────────────────
    # The pre-warm phase found no plausible template corpus. Do NOT run chunks.
    # A chunk that COMPLETES is recorded `ok` regardless of yield — there is no
    # floor on the completion path — so scanning with an empty or partial
    # corpus produces a CLEAN scan, which feeds the autocloser and closes real
    # findings as REMEDIATED. Detecting that afterwards leaves the damage done,
    # which is why the gate is here and not in a downstream report.
    if not ctx.corpus_prewarm_ok:
        for _sev, _tag, _label in build_chunk_plan(ctx):
            mark_tool_skipped(ctx, nuclei_chunk_label(_sev, _tag),
                              "corpus_below_input_floor")
        log("→ nuclei SKIPPED — corpus failed its input floor; chunks would "
            "have reported ok against an empty/partial template set")
        return

    # Effective mode resolution. PATIENT_MODE may be inherited from the
    # workflow input OR auto-enabled by target class (FortiGate → on).
    patient_effective = is_effective_patient_mode(ctx)
    if THRESHOLD_PROBE_MODE:
        if THRESHOLD_PROBE_SAFE_ONLY:
            log("→ nuclei (THRESHOLD PROBE MODE — SAFE-ONLY: all 5 chunks use medium,tech)")
            log(f"  rate ladder: {THRESHOLD_PROBE_RATE_LADDER} req/s (one per chunk)")
            log("  isolating template-content variable — if all 5 chunks pass post-check,")
            log("  template paths are confirmed as the ban trigger (not rate / not fingerprint)")
        else:
            log("→ nuclei (THRESHOLD PROBE MODE — rate ladder per chunk)")
            log(f"  rate ladder: {THRESHOLD_PROBE_RATE_LADDER} req/s (one per chunk)")
    elif patient_effective:
        why = "workflow input" if PATIENT_MODE else f"auto-on for FortiGate target"
        log(f"→ nuclei (PATIENT MODE — {why} — mirrors Mac runbook tuning)")
        log(f"  rate-limit: {PATIENT_RATE_LIMIT} req/s (vs default {NUCLEI_RATE_LIMIT})")
        log(f"  inter-chunk delay: {PATIENT_INTER_CHUNK_DELAY_S}s")
        log(f"  ban cooldown: {PATIENT_BAN_COOLDOWN_S}s ({PATIENT_BAN_COOLDOWN_S//60} min) before rotating")
        log(f"  expected runtime: ~{(NUCLEI_CHUNK_WALL_S * 5 + PATIENT_INTER_CHUNK_DELAY_S * 4) // 60} min baseline,")
        log(f"  up to ~{((NUCLEI_CHUNK_WALL_S * 5 + PATIENT_BAN_COOLDOWN_S * 4) // 60)} min if every chunk bans")
    else:
        log("→ nuclei (chunked with mid-scan rotation)")
    if STEALTH_UA:
        log(f"  STEALTH_UA on: pinned UA + rate {STEALTH_RATE_LIMIT} req/s "
            f"(overrides chunk rate unless probe-mode active)")
    base_url = f"https://{ctx.web_host}"

    # CRAWL_FIRST_MODE: run katana once at scan start, then pass the URL
    # list to every nuclei chunk via -list. Skips template-driven path
    # enumeration entirely. Step 2 of Howie's two-step diagnostic.
    url_list_file = None
    if CRAWL_FIRST_MODE:
        log("→ CRAWL_FIRST_MODE on — running katana preflight to build URL list")
        # Ruling ①: run_katana_crawl returns a real URL surface (>= CRAWL_MIN_URLS)
        # or raises DegradedRunError. It never returns None to trigger a path-enum
        # fall-back, so there is no longer a "fell back to -u target" branch.
        url_list_file = run_katana_crawl(ctx, base_url)
        log(f"  nuclei chunks will run against -list {url_list_file}")

    # P1 + P2.5: target-class + stack-aware chunk plan. See build_chunk_plan()
    # for routing logic. PROBE+SAFE_ONLY still gets its diagnostic-specific
    # 5-chunk plan inside the builder.
    chunks = build_chunk_plan(ctx)

    # 4.7 ⑭′.4 — stamp the plan against its upper bound BEFORE running it, so
    # a plan shrunk upstream is visible as planned > actual rather than
    # reading as an ordinary smaller plan. Merged into the nuclei tool_status
    # entry on every outcome path (see phase_contract._merge_phase_diagnostics).
    _upper = max_possible_chunk_count(ctx)
    ctx.chunk_plan_meta = {
        "planned_chunks": _upper,
        "actual_chunks": len(chunks),
    }
    # 2026-09-07 — WHICH unconditional chunks were never offered. Recorded on
    # EVERY plan, including full ones (where it is []), because "the omission
    # list is empty" and "nobody computed an omission list" must not look alike
    # to a reader. Composition, not cardinality: a safe-only plan has 5 chunks
    # against 4 unconditional ones, so every count comparison reads as healthy
    # while critical/high was never in the plan.
    _omitted = omitted_unconditional_labels(chunks)
    ctx.chunk_plan_meta["omitted_unconditional"] = _omitted

    if len(chunks) < _upper:
        # ROUTING omission first. A safe-only target's plan was not shrunk by
        # anything that happened during the scan — it was never offered the
        # standard plan at all, by a routing decision made before the scan
        # started. Attributing that to `stack_not_applicable` would name the
        # wrong cause on 44% of the fleet and send an operator looking at tech
        # detection for a decision taken in build_chunk_plan().
        if is_fortigate_target(ctx):
            ctx.chunk_plan_meta["plan_delta_reason"] = "routed_safe_only"
            ctx.chunk_plan_meta["plan_routing"] = "safe_only"
            # Evidence, not presumption (rule 4b). Branch a = the scan's own
            # wafw00f verdict (60 named FortiWeb verdicts since the ANSI-strip
            # fix — relay 222, ruling 9); branch b = the classifier's recorded
            # Fortinet vendor on this asset. Record which.
            ctx.chunk_plan_meta["plan_routing_basis"] = (
                "wafw00f_confirmed"
                if (ctx.waf_kind and "forti" in ctx.waf_kind)
                else "recorded_device_class"
            )
        # 🔴 Derive this from ctx, NEVER from tool_status. Run #2649 recorded
        # `tech_detect_unusable` on a run where detection SUCCEEDED (17 techs)
        # and the plan was correctly 6 of 9 — the target simply is not
        # IIS/Drupal/Joomla. Cause: under cumulative heavy the phase writes
        # through a recording proxy, so ctx.tool_status here is not the dict
        # detect_tech_stack credited, the lookup missed, and the code fell
        # through to its failure branch. A field built to surface silent
        # failure was manufacturing failure on healthy targets instead.
        elif tech_detection_meets_yield_floor(ctx.tech_stack):
            ctx.chunk_plan_meta["plan_delta_reason"] = "stack_not_applicable"
        else:
            ctx.chunk_plan_meta["plan_delta_reason"] = (
                getattr(ctx, "tech_detect_status", "")
                or "tech_detect_no_stack_signal")

    # A′ (4.7 (55)) — the progress DENOMINATOR, snapshotted at loop entry.
    #
    # NOT planned_chunks. Those two answer different questions and conflating
    # them misreports the bar:
    #   planned_chunks (⑭′ fix 4) = what the plan INTENDED, kept for post-hoc
    #       shrinkage analysis. It can exceed what was ever attempted — e.g. a
    #       WAF 403 to tech-detect silently shrinks the plan, so planned_chunks
    #       may say 6 while this loop only ever runs 4.
    #   _chunks_total (here)      = what this run actually intends to EXECUTE.
    # Using planned_chunks would render "3 of 6" while 2 chunks were never in
    # the plan at all, and an operator would go looking for work that does not
    # exist. Tuple, so a later mutation of `chunks` cannot move the denominator
    # mid-phase.
    _chunk_snapshot = tuple(chunks)
    _chunks_total = len(_chunk_snapshot)
    for i, (sev, tag, desc) in enumerate(chunks):
        # Layer 1: pre-chunk healthcheck
        # Rate resolution: PROBE ladder always wins (it's a diagnostic test).
        # Otherwise, "most conservative rate wins" across all active modes.
        # Bug fix 2026-05-31 PM: previously PATIENT_MODE's rate (10) silently
        # overrode STEALTH_UA's rate (2) when both were enabled. Cost ~10 min
        # of a banned scan before catching it.
        if THRESHOLD_PROBE_MODE and i < len(THRESHOLD_PROBE_RATE_LADDER):
            rate_for_chunk = THRESHOLD_PROBE_RATE_LADDER[i]
            mode_label = f"PROBE @ {rate_for_chunk}"
        else:
            candidates = [NUCLEI_RATE_LIMIT]
            active_modes = []
            if patient_effective:
                candidates.append(PATIENT_RATE_LIMIT)
                # Distinguish auto-on from workflow-input for log clarity
                active_modes.append("PATIENT" if PATIENT_MODE else "PATIENT-auto")
            if STEALTH_UA:
                candidates.append(STEALTH_RATE_LIMIT)
                active_modes.append("STEALTH")
            if needs_softened_rate(ctx):
                candidates.append(SOFTENED_RATE_LIMIT)
                reason = "waf" if ctx.waf_detected else "wp"
                active_modes.append(f"SOFTENED-{reason}")
            rate_for_chunk = min(candidates)
            mode_label = f"{'+'.join(active_modes) or 'DEFAULT'} @ {rate_for_chunk}"
        if active_modes_or_probe := (THRESHOLD_PROBE_MODE or patient_effective or STEALTH_UA or needs_softened_rate(ctx)):
            log(f"chunk {i+1}/{len(chunks)} [{mode_label} req/s]: {desc}")
        else:
            log(f"chunk {i+1}/{len(chunks)}: {desc}")

        # Chunk name — must match the success-path format below
        # (`nuclei[<sev>]` or `nuclei[<sev>:<tag>]`). Naming consistency
        # fix 2026-06-13 (advisor batch 2 per-chunk B1 wiring): the
        # abort-path previously used `nuclei[<sev>:<all>]` for null-tag
        # chunks, but the success-path tools_run.append used `nuclei[<sev>]`
        # (no `:<all>` suffix). With per-chunk stamping in tool_status now
        # required to set-equality-match tools_run, the two paths must
        # produce IDENTICAL chunk names.
        chunk_name = f"nuclei[{sev}{':'+tag if tag else ''}]"

        # #24 Phase 2 — auth-gated per-chunk skip. Only the medium:tech
        # chunk is value-additive on auth-gated targets (fingerprints
        # the IdP infra cleanly — Microsoft IIS / Azure App Service /
        # etc). Everything else (critical+high attack templates,
        # medium:cve, medium:exposure,config, medium:wordpress,cms,
        # medium:iis,asp,..., medium:php, medium:drupal,cms,
        # medium:joomla,cms) fires templates that 401/redirect to the
        # IdP login uniformly — zero signal. Stamp the chunk as skipped
        # to preserve set-equality + the forensic "we considered this
        # and intentionally skipped" record, then continue to the next
        # chunk WITHOUT running this one.
        if ctx.auth_gated and tag != "tech":
            log(f"  ⊘ skip chunk {chunk_name} — auth_gated + non-tech (no unauth attack surface)")
            ctx.tools_run.append(chunk_name)
            mark_tool_skipped(ctx, chunk_name, "auth_gated")
            continue

        healthy, egress_reason = ensure_healthy_egress(ctx, max_rotations=2)
        if not healthy:
            # #30 (2026-06-16) — reason from ensure_healthy_egress now
            # distinguishes egress_unstable (rotated, never settled)
            # from skipped_target_unreachable (target not answering
            # after confirmed-healthy egress). Stamp the chunk with
            # whichever applies.
            log(f"  ✗ pre-chunk healthy gate failed ({egress_reason}) — ABORT ({chunk_name})")
            note_ban_event(ctx, {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "chunk_skipped_unreachable",
                "chunk": f"{sev}:{tag or '<all>'}",
                "reason": egress_reason,
            })
            if THRESHOLD_PROBE_MODE:
                ctx.threshold_probe_results.append({
                    "chunk_index": i + 1, "rate": rate_for_chunk,
                    "egress_ip": ctx.egress_ips_seen[-1] if ctx.egress_ips_seen else None,
                    "pre_chunk_code": 0, "post_chunk_code": None,
                    "matches": 0, "rc": None, "banned": True,
                    "note": f"skipped — {egress_reason} before chunk",
                })
            if chunk_name not in ctx.tools_run:
                ctx.tools_run.append(chunk_name)
            mark_tool_degraded(ctx, chunk_name, egress_reason)
            raise DegradedRunError(
                egress_reason,
                f"{chunk_name} after {ctx.rotation_count} rotations",
            )

        # PROBE/PATIENT: capture the egress IP we're about to scan from +
        # a baseline health code RIGHT BEFORE the chunk runs.
        probe_egress_ip = ctx.egress_ips_seen[-1] if ctx.egress_ips_seen else None
        pre_code = None
        if THRESHOLD_PROBE_MODE or patient_effective:
            _, pre_code, _ = healthcheck(ctx)
            tag_lbl = "PROBE" if THRESHOLD_PROBE_MODE else "PATIENT"
            log(f"  {tag_lbl} pre-chunk healthcheck on {probe_egress_ip}: HTTP {pre_code}")

        # Layer 2: run the chunk.
        # tools_run.append moved out of run_nuclei_chunk (2026-06-13 per-chunk
        # B1 wiring): append BEFORE the run so the abort-path's tool_status
        # stamp lines up with what's already in tools_run; pre_health is True
        # by induction (we just passed ensure_healthy_egress above).
        ctx.tools_run.append(chunk_name)
        pre_healthy = True
        _chunk_t0 = time.time()  # #39
        rc, matches, _, chunk_stdout, chunk_stderr = run_nuclei_chunk(
            ctx, base_url, sev, tag,
            rate_override=rate_for_chunk if (THRESHOLD_PROBE_MODE or patient_effective or STEALTH_UA or needs_softened_rate(ctx)) else None,
            url_list_file=url_list_file,
        )
        chunk_elapsed_s = round(time.time() - _chunk_t0, 1)  # #39
        if rc == NUCLEI_GUARD_REFUSED_RC:
            # ⛔ D-056: nuclei was NOT run, so nothing reached the target. Record
            # it as degraded (never ok — no coverage was earned) and move on.
            # No health check and no rotation: there was no traffic to judge.
            mark_tool_degraded(ctx, chunk_name, NUCLEI_GUARD_REFUSED_REASON,
                               stderr=chunk_stderr)
            log(f"  chunk {i+1} REFUSED by the D-056 guard — {chunk_stderr}")
            _emit_chunk_progress(ctx, _chunks_total)
            continue
        if rc == NUCLEI_POLICY_SKIP_RC:
            # D-056 detection-only left this chunk nothing to run. A decision,
            # not a failure: skipped (not degraded, not ok). Nothing was sent.
            mark_tool_skipped(ctx, chunk_name, NUCLEI_POLICY_SKIP_REASON)
            log(f"  chunk {i+1} skipped — {chunk_stderr}")
            _emit_chunk_progress(ctx, _chunks_total)
            continue
        log(f"  chunk {i+1} done: {matches} match(es), rc={rc}")

        # Per-chunk B1 detector (batch 2, advisor approved 2026-06-13).
        # Unconditional post-chunk healthcheck — NEW behavior in NORMAL mode
        # (previously only ran in PROBE/PATIENT). First time the post-check
        # path is exercised in NORMAL mode is on testfire; a flaky check
        # there would surface as a healthcheck-unreachable degradation.
        # Retry the post-chunk probe so a single transient blip (code 0
        # tunnel timeout / momentary 5xx) doesn't discard a scan whose target
        # was reachable throughout — the docs/preview false-degrade
        # (2026-07-04). Returns on the first healthy probe, so zero added
        # latency on good hosts. A dead backend (persistent 504) fails every
        # attempt with a non-zero ban code and still degrades.
        post_chunk_healthy, post_chunk_code, _ = healthcheck_with_retry(
            lambda: healthcheck(ctx),
            attempts=POST_ROTATE_SETTLE_ATTEMPTS,
            delay_s=POST_ROTATE_SETTLE_DELAY_S,
        )
        # Lone code-0 (pure no-response) after a tool already proved the
        # target reachable this run → trust the tool output over a trailing
        # tunnel blip (mirrors the #32 pre-chunk prior-tool-success bypass).
        if not post_chunk_healthy and post_chunk_code == 0 and ctx.target_proven_reachable:
            log("  post-chunk probe failed (code 0) but a tool already "
                "proved the target reachable this run — transient blip, "
                "not degrading")
            post_chunk_healthy = True
        b1_reason = is_tool_output_degraded(
            tool=chunk_name,
            stdout=chunk_stdout,
            stderr=chunk_stderr,
            rc=rc,
            pre_health=pre_healthy,
            post_health=post_chunk_healthy,
        )
        # Priority per advisor 2026-06-13 Q3:
        #   Layer 2 health authority > Layer 1 tool-specific > Layer 2 stderr backstop.
        # nuclei has no Layer 1 detector today (separate item), so priority
        # collapses to "any non-None b1_reason aborts; else mark ok."
        if b1_reason:
            mark_tool_degraded(ctx, chunk_name, b1_reason, stderr=chunk_stderr)
            raise DegradedRunError(b1_reason, chunk_name)

        # ── WALL-CLOCK CUT (spec 198, 4.7 ruling ①) ─────────────────────────
        # ORDER IS DELIBERATE: the b1 harm-check above runs FIRST and keeps its
        # abort authority. If the target went unreachable during this chunk that
        # is a harm condition and still aborts, timeout or not. Only once we
        # know the target is healthy does rc==124 mean what it says here — that
        # OUR 180s bound stopped a correctly-behaving tool.
        #
        # Before 2026-08-29 this fell straight through to mark_tool_ok, because
        # is_tool_output_degraded returns None for a timeout against a healthy
        # target: post_health is True, pre_health is True, and "timeout after
        # 180s" matches none of the 7 unreachable stderr patterns. Command run
        # #2624 recorded 4 of 6 chunks that way — cut short, zero retained
        # output, credited as full coverage, licensing autoclose.
        #
        # NO RAISE. On a WAF-fronted target the SOFTENED path makes chunk 1
        # time out deterministically (180s x 5 req/s vs template sets in the
        # thousands), so raising here would abort essentially every WAF-fronted
        # scan before nikto, ffuf, testssl, gau, naabu and the light phases ran.
        # That is spec 198 §4.4 — trading fictional coverage for zero coverage.
        # ── spec 220 / 4.7 (83)-(87): parse stats for BOTH branches ──────
        # This lived inside `if rc == 124` — so a chunk that COMPLETED never
        # had its stderr read, even though chunk_stderr was in scope. That is
        # why 211 of 211 clean-completion nuclei records carry zero evidence:
        # not because the data was unavailable, but because we only looked on
        # the failure path.
        stats = parse_nuclei_stats(chunk_stderr)

        if rc == 124:
            # ── increment 2b — coverage is now MEASURED, not "unknown" ────────
            # 2a shipped -stats emit-only so a live run could show us the real
            # format; it did (JSON, not the "Requests sent: N" text a blind
            # regex would have hunted for). This is the parser written against
            # that observation.

            # ⑲/④ — yield floor WINS over the cut. A chunk killed having sent
            # ~no requests is broken-and-cut (WAF banned us at chunk start,
            # templates failed to load), not partial work. Calling that PARTIAL
            # would claim coverage we never had, so it degrades instead.
            # ⚠ RECORDS, DOES NOT RAISE. My first draft raised DegradedRunError
            # here and test_source_wall_clock_branch_does_not_raise (written in
            # ship 1) caught it. Raising would re-open the §4.4 trap by the back
            # door: a chunk-1 yield-floor failure on a WAF-fronted target would
            # abort the whole scan before nikto/ffuf/testssl/gau/naabu ran —
            # exactly the "fictional coverage traded for zero coverage" 4.7
            # rejected. Note 193's taxonomy agrees: this is a TOOL failure
            # (tool_degradation ⇒ DEGRADED ⇒ record and keep scanning), not a
            # harm condition. A genuine ban would have been caught by the b1
            # post-run healthcheck above, which passed.
            # ⚠ NEITHER BRANCH RAISES OR `continue`s — both fall through to the
            # inter-chunk VPN rotation below. My first draft raised
            # DegradedRunError (caught by ship 1's
            # test_source_wall_clock_branch_does_not_raise: raising re-opens the
            # §4.4 trap, aborting the scan on chunk 1 of every WAF-fronted
            # target). My second used `continue`, which skipped the rotation and
            # would have run the next chunk from the same — possibly banned —
            # egress. Structure it as a plain if/else so control flow is
            # identical to the clean path.
            floor = nuclei_yield_floor_failed(stats)
            if floor:
                # Note 193 taxonomy: a yield-floor failure is a TOOL failure
                # (record and keep scanning), not a harm condition. A genuine
                # ban would have been caught by the b1 post-run healthcheck
                # above, which passed.
                mark_tool_degraded(ctx, chunk_name, floor, stderr=chunk_stderr)
                log(f"  chunk {i+1} DEGRADED: {floor} — cut at "
                    f"{NUCLEI_CHUNK_WALL_S}s having done no meaningful work "
                    f"(broken AND cut; NOT recorded as partial coverage)")
            else:
                coverage = coverage_bucket_from_stats(stats)
                mark_tool_partial(
                    ctx, chunk_name,
                    wall_clock_degradation(NUCLEI_CHUNK_WALL_S, coverage),
                    matches=matches, stderr=chunk_stderr, stats=stats,
                )
                if stats and stats.get("total"):
                    log(f"  chunk {i+1} PARTIAL [{coverage}]: "
                        f"{stats.get('requests')}/{stats['total']} requests "
                        f"({stats.get('percent')}%) at {stats.get('rps')} rps — "
                        f"{matches} finding(s) banked, remainder NOT attempted "
                        f"(not counted as coverage)")
                else:
                    log(f"  chunk {i+1} PARTIAL [{coverage}]: wall-clock cut at "
                        f"{NUCLEI_CHUNK_WALL_S}s — {matches} finding(s) banked, "
                        f"remainder NOT attempted (not counted as coverage)")
            # The chunk was demonstrably talking to the target when we killed
            # it, and post_chunk_healthy passed above, so reachability is
            # established exactly as it is on the clean path.
            ctx.target_proven_reachable = True
        else:
            # spec 220: a completion CLAIM now carries the evidence for it.
            # No floor yet (4.7 (85) cannot be calibrated until these counts
            # exist) — the verdict is still `ok` however poor the ratio looks.
            evidence = Evidence.from_nuclei_stats(stats)
            mark_tool_ok_evidenced(ctx, chunk_name, evidence,
                                   elapsed_s=chunk_elapsed_s)
            if evidence.is_measured:
                log(f"  chunk {i+1} complete: {evidence.requests}/{evidence.total} "
                    f"requests ({evidence.percent}%) — {matches} finding(s)")
            else:
                log(f"  chunk {i+1} complete: NO YIELD EVIDENCE "
                    f"({evidence.reason}) — {matches} finding(s). Completion "
                    f"claim is unverified.")
            # #32 — chunk completed cleanly → tool reached target. Establishes
            # target_proven_reachable for the prior-tool-success short-circuit.
            ctx.target_proven_reachable = True

        # PROBE/PATIENT: healthcheck on the SAME tunnel BEFORE rotating.
        # In PROBE mode this is data-gathering. In PATIENT mode it gates
        # whether we trigger the ban-cooldown sleep before rotating.
        post_banned = False
        if THRESHOLD_PROBE_MODE or patient_effective:
            # Task #31: use healthcheck()'s own verdict instead of a second
            # inline copy of the code allowlist (which had drifted into the
            # same 404-means-banned bug).
            post_healthy, post_code, _ = healthcheck(ctx)
            post_banned = not post_healthy
            tag_lbl = "PROBE" if THRESHOLD_PROBE_MODE else "PATIENT"
            log(f"  {tag_lbl} post-chunk healthcheck on {probe_egress_ip}: HTTP {post_code} → "
                f"{'BANNED' if post_banned else 'still reachable'}")
            if THRESHOLD_PROBE_MODE:
                ctx.threshold_probe_results.append({
                    "chunk_index": i + 1,
                    "rate": rate_for_chunk,
                    "egress_ip": probe_egress_ip,
                    "pre_chunk_code": pre_code,
                    "post_chunk_code": post_code,
                    "matches": matches,
                    "rc": rc,
                    "banned": post_banned,
                })

        # PATIENT: if the post-check showed a ban, sleep the cooldown
        # before rotating — mirrors Mac runbook's "wait 30 min, rotate
        # egress, resume" pattern. The hypothesis is that immediate
        # rotation accelerates cross-IP reputation tracking.
        if patient_effective and post_banned and i < len(chunks) - 1:
            log(f"  PATIENT: banned IP detected — sleeping {PATIENT_BAN_COOLDOWN_S}s "
                f"({PATIENT_BAN_COOLDOWN_S//60} min) before rotation")
            ctx.ban_events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "patient_mode_cooldown",
                "chunk": f"{sev}:{tag or '<all>'}",
                "egress_ip": probe_egress_ip,
                "cooldown_s": PATIENT_BAN_COOLDOWN_S,
            })
            time.sleep(PATIENT_BAN_COOLDOWN_S)

        # ── A′ (4.7 ㊾/(51)): this chunk has TERMINATED — report progress ────
        #
        # Placed HERE, before the inter-chunk VPN rotation and any PATIENT
        # cooldown, so the bar moves the moment work resolves rather than after
        # a delay that can run tens of seconds.
        #
        # RESOLVED means TERMINATED, never STARTED (4.7 ㊾ correction). The
        # recorder's tool_status gains a chunk entry only when that chunk
        # finishes — clean via mark_tool_ok, cut via mark_tool_partial — so
        # counting entries counts terminations by construction. Deriving this
        # from `i` instead would count the IN-FLIGHT chunk and over-report.
        _emit_chunk_progress(ctx, _chunks_total)

        # Layer 3 + 4: planned rotation between chunks
        if i < len(chunks) - 1:
            rotate_vpn(ctx)
            # PATIENT: short delay regardless of ban state — mirrors
            # the 5-second WAF_DELAY between phases in deep-probe-v2.sh
            if patient_effective:
                log(f"  PATIENT: {PATIENT_INTER_CHUNK_DELAY_S}s inter-chunk delay")
                time.sleep(PATIENT_INTER_CHUNK_DELAY_S)

        # Ceiling check
        if ctx.total_requests >= MAX_REQUESTS_TOTAL:
            log(f"hit hard request ceiling ({MAX_REQUESTS_TOTAL}) — stopping nuclei")
            break

    # PROBE: print the final threshold table
    if THRESHOLD_PROBE_MODE and ctx.threshold_probe_results:
        log("")
        log("═══ THRESHOLD PROBE RESULTS ═══")
        log(f"{'Chunk':<6}{'Rate':<8}{'Egress IP':<20}{'Pre':<6}{'Post':<6}{'Banned?':<10}")
        for r in ctx.threshold_probe_results:
            log(f"{r['chunk_index']:<6}{r['rate']:<8}{(r['egress_ip'] or '?'):<20}"
                f"{r['pre_chunk_code']:<6}{r['post_chunk_code'] or '?':<6}"
                f"{'YES' if r['banned'] else 'no':<10}")
        # Identify the threshold band
        clean_rates = [r['rate'] for r in ctx.threshold_probe_results if not r['banned']]
        banned_rates = [r['rate'] for r in ctx.threshold_probe_results if r['banned']]
        if clean_rates and banned_rates:
            log(f"  → highest clean rate: {max(clean_rates)} req/s")
            log(f"  → lowest banned rate: {min(banned_rates)} req/s")
            log(f"  → THRESHOLD is between {max(clean_rates)} and {min(banned_rates)} req/s")
        elif clean_rates:
            log(f"  → all rates clean (no bans across {clean_rates}) — rate is NOT the trigger")
        elif banned_rates:
            log(f"  → all rates banned ({banned_rates}) — even lowest tested rate trips WAF; not pure rate")


# ─── nikto (single pass) ────────────────────────────────────────────────
# ─── nikto parser (#28 — 2026-06-15) ───────────────────────────────────
#
# Promote ONLY canonical nikto finding shape:
#   + [<digits>] /path: description
#
# Drops scaffolding (Target IP:, Platform:, Server:, etc.) AND footer
# (Scan terminated, item(s) reported, host(s) tested) at the shape gate.
# Replaces the prior denylist-of-prefixes + natural-language-keyword
# severity map that produced 4-of-6 noise findings on the FortiWeb run
# (scan_run 14714f2f). Sharpens by FILTER rather than blacklist: shape
# match is unambiguous; non-matches are policy-dropped without enumerating
# every nikto meta-line variant.

NIKTO_FINDING_RE = re.compile(r"^\[(\d+)\]\s+(\S+?):\s+(.+)$")

# #28 Q1 — drop nikto's "Suggested security header missing:" lines.
# headers_check (light tier) is canonical for HTTP security headers and
# runs on every asset. nikto's medium-tier rehash adds zero value and
# pollutes the dashboard with duplicate findings. Clean ownership
# boundary: each tool owns its slice; medium nikto = OS/CGI/server-config
# ── Finding-identity hygiene (relay 155 ⑤⑥, 2026-09-15) ──────────────────────────────────
#
# ⛔ THE DEFECT. `check_name` drives `finding_id` (`{asset}:medium:{check_name}`), and the
# nikto slug is derived from the raw response body. On www.prodexlabs.com nikto's Perl prints
# an ARRAY *reference* instead of the OPTIONS method list — a nikto bug on that host — so the
# body contains a heap address that changes every run:
#
#   www.prodexlabs.com:medium:nikto-999990-options-allowed-http-methods-array-0x561de6ae2e40  09-05
#   www.prodexlabs.com:medium:nikto-999990-options-allowed-http-methods-array-0x559baf530058  09-09
#   www.prodexlabs.com:medium:nikto-999990-options-allowed-http-methods-array-0x55df6287a7d0  09-15
#
# Every heavy scan therefore mints a brand-new "finding" that is the same non-finding. That is
# the "1 new info" Howie sees after every scan, forever. The AI explanation on the card even
# says the method list "was not captured cleanly" — a finding whose own text says it has no
# content is not a finding.
#
# TWO FIXES, deliberately separate:
#   ⑤ DROP the record outright when the 999990 method list is an ARRAY(0x…) reference. There
#     is no content to report. A real list ("GET, HEAD, POST, OPTIONS") is kept.
#   ⑥ GENERAL: strip volatile tokens from any slug before it becomes an identity. ⑤ fixes
#     this host and this tool; ⑥ is what stops the next tool with a nonce, a heap address or
#     an embedded timestamp from doing the same thing again.
# ── (relay 436) THE RULE MOVED TO THE SSOT, and this is why ─────────────────
# ⑤/⑥ landed here on 2026-09-15 (c3890ac9) and worked: this parser drops the
# contentless record and its slug is stable run-to-run. But nikto has TWO parser
# paths, and only this one was fixed — cs_parsers/nikto.py::parse_nikto_file
# (run_normalize.py + backfill_nikto_header_dedup.py) still emitted the raw
# ARRAY(0x…). One tool, two parsers, one of them fixed is the shape that
# produced the shared vendor-digest bug in relay 346/352.
#
# So the rule now lives at the boundary BOTH paths already import from —
# cs_parsers/common.py — exactly as the nikto header classifier SSOT did (4.7
# I1 above). Fail-open for the same reason that one is: a classifier import
# problem must degrade identity hygiene, never crash a scan.
try:
    from cs_parsers.common import (  # noqa: E402
        deterministic_finding_key,
        is_contentless_array_ref,
        nikto_cookie,
        parse_options_methods,
        strip_volatile_tokens,
    )
except Exception:  # pragma: no cover
    def nikto_cookie(_t):
        return None

    def is_contentless_array_ref(text):
        return bool(re.search(r"\barray\(0x[0-9a-f]+\)", text or "", re.I))

    def strip_volatile_tokens(text):
        return re.sub(r"\barray\(0x[0-9a-f]+\)|\b0x[0-9a-f]{6,}\b|\b\d{10,13}\b",
                      "x", text or "", flags=re.I)

    def parse_options_methods(_t):
        return None

    def deterministic_finding_key(source, class_key, identity_text, fallback):
        if class_key:
            return class_key
        return f"{source}:{slug_for_identity(identity_text, fallback)}"


def slug_for_identity(text: str, fallback: str) -> str:
    """The ONE slug builder for finding identity. Volatile tokens stripped first."""
    cleaned = strip_volatile_tokens(text or "").lower()
    return re.sub(r"[^a-z0-9]+", "-", cleaned)[:60].strip("-") or fallback


# issues, not header checks already done in light.
NIKTO_HEADER_DEDUP_PATTERN = "Suggested security header missing"

# #28 footer guard — parse nikto's "N items reported" summary line.
# Log warning if shape-matched count diverges from footer count
# (indicates parser drift — nikto changed its finding-line format or
# we missed an [ID] range edge case). Doesn't fail the scan; just
# surfaces a clear maintenance signal.
#
# 2026-06-15 #28 follow-up: original regex required literal "item(s)"
# but real nikto v2.6.0 emits "items" (bare plural). Advisor verified
# against scan_run 14714f2f's stored stdout — synthesized fixture
# diverged from real output on exactly this string, which hid the
# dead guard. Broadened to match three forms: bare "item", plural
# "items", and the parenthesized "item(s)" some nikto versions use.
# Real data is the test surface — the regression fixture is now the
# verbatim stored stdout, not a from-memory synthesis.
NIKTO_FOOTER_COUNT_RE = re.compile(r"(\d+)\s+item(?:s|\(s\))?\s+reported")


def _nikto_severity_for_id(nikto_id: str) -> str:
    """#28 Q2 — severity off nikto's ID range, NOT natural-language
    keywords (which mis-fired on negatives like 'No CGI Directories FOUND'
    → LOW). nikto NEVER self-assigns MODERATE+ — it's a low-fidelity
    source; real severity comes from nuclei/CVE/manual. Conservative
    LOW default for real findings; INFO for nikto's documented
    informational range (999xxx).

    Per advisor 2026-06-15 (Q2 correction): do NOT generalize OSVDB IDs
    (013xxx etc.) to severity buckets — OSVDB IDs do not encode severity
    semantically. 999xxx is documented as nikto's informational range;
    treat everything else as LOW with a conservative default.
    """
    return "INFO" if nikto_id.startswith("999") else "LOW"


def parse_nikto_findings(
    stdout: str, hostname: str
) -> tuple[list[MediumFinding], int, int]:
    """#28 parser — canonical-shape + Q1 dedup + Q2 ID-bucket severity.

    Returns (findings, nikto_emitted, we_promoted):
      nikto_emitted = items that pass the canonical shape gate
                      (+ [<digits>] /path: description)
      we_promoted   = items we kept (passed Q1 header-dedup drop)

    Caller compares `nikto_emitted` to the footer count via
    extract_nikto_footer_count(); divergence logs a parser-drift warning.
    """
    findings: list[MediumFinding] = []
    nikto_emitted = 0
    we_promoted = 0
    cookies_seen: set = set()

    for line in stdout.splitlines():
        line = line.rstrip()
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()

        # Canonical shape gate — drops every line without a [<digits>] ID.
        # Catches Platform:, No CGI Directories, Target/Server scaffolding,
        # Scan terminated/End Time/host(s) tested footers, etc. — all without
        # an explicit denylist (denylist was lossy; shape gate is total).
        m = NIKTO_FINDING_RE.match(body)
        if not m:
            continue
        nikto_id, _path, description = m.group(1), m.group(2), m.group(3)
        nikto_emitted += 1

        # Q1 — drop header-missing rehash. headers_check owns this slice.
        if NIKTO_HEADER_DEDUP_PATTERN in description:
            continue

        # One cookie is one finding, whatever page nikto met it on (2027-01-02; the why is at
        # cs_parsers.common.nikto_cookie). `body` keeps the page, for the raw excerpt.
        cookie = nikto_cookie(body)
        if cookie:
            if (nikto_id, cookie["name"]) in cookies_seen:
                continue
            cookies_seen.add((nikto_id, cookie["name"]))
        said = f"[{nikto_id}] {cookie['what']}" if cookie else body
        identity = cookie["identity"] if cookie else body

        severity = _nikto_severity_for_id(nikto_id)
        we_promoted += 1

        # 4.7 I1/I2 — response-header disclosure buckets. fingerprint → collapse
        # INFO via the shared normalized_key; version → own LOW; else default
        # (Bucket 3, untouched). check_name stays UNIQUE (drives finding_id) so
        # the dedup view collapses N distinct findings on the shared key with
        # member_finding_ids intact.
        norm_key = None
        title = f"nikto: {said[:120]}"
        _hd = extract_header_disclosure(description)
        if _hd:
            _bucket, _nkey = classify_nikto_header(_hd[0], _hd[1])
            if _bucket == "fingerprint":
                norm_key, severity = _nkey, "INFO"
                title = "Technology disclosed via response headers"
            elif _bucket == "version":
                norm_key, severity = _nkey, "LOW"
                title = f"Technology version disclosed via {_hd[0].lower()} header"

        # Slug derived from the full body for stable finding_id semantics.
        # Preserves existing finding identity across the parser refactor —
        # rows already in the DB (whether marked detected, remediated, or
        # the post-#28 false_positive flips) match on re-detect rather
        # than fragmenting into new finding_ids.
        # ⑤ — a 999990 method list that is a Perl ARRAY reference has no content.
        # Drop the record rather than mint a new identity for it every scan.
        if is_contentless_array_ref(body):
            log(f"nikto: dropped contentless ARRAY(0x…) record on {hostname} "
                f"(id {nikto_id}) — no method list captured")
            continue

        # ⑥ — volatile tokens stripped before slugging, so identity is stable run to run.
        slug = slug_for_identity(identity, f"finding-{we_promoted}")
        findings.append(MediumFinding(
            check_name=f"nikto-{slug}",
            title=title,
            severity=severity,
            category="dast",
            description=(
                f"Nikto reported on {hostname}: {said}. Review the raw "
                f"nikto output artifact for full context including OSVDB ref "
                f"and the exact URL probed."
            ),
            tags=["nikto"],
            raw_excerpt=body[:1500],
            # (relay 436 T2) never NULL — see cs_parsers.common.
            normalized_key=deterministic_finding_key(
                "nikto", norm_key, identity, f"finding-{we_promoted}"),
        ))

    return findings, nikto_emitted, we_promoted


def extract_nikto_footer_count(stdout: str) -> int | None:
    """Extract 'N item(s) reported' from nikto's footer.
    Returns None if absent (older nikto versions, truncated output, etc.).
    """
    m = NIKTO_FOOTER_COUNT_RE.search(stdout)
    return int(m.group(1)) if m else None


def run_nikto(ctx: ScanContext) -> None:
    """Single nikto pass on a fresh IP. nikto doesn't chunk well; if
    it gets banned mid-run, we accept the loss for this pass.
    """
    log("→ nikto (single pass)")

    # #24 Phase 2 — auth-gated skip. nikto crawls attack paths against
    # the root, all of which 401/redirect to the IdP login on auth-gated
    # targets. Wastes ~7 min producing zero signal + hits target's own
    # error budget (target_error_limit). Skip explicitly: tools_run +
    # tool_status get the skipped stamp (set-equality holds), no
    # execution, no degradation. Run stays scan_quality='clean'.
    if ctx.auth_gated:
        log("  ⊘ skip nikto — asset is auth_gated (no unauth attack surface)")
        ctx.tools_run.append("nikto")
        mark_tool_skipped(ctx, "nikto", "auth_gated")
        return

    # ⛔ D-056 LOOK ONLY — screened BEFORE any network step, so a refusal sends
    # nothing. See nikto_look_only.py: allowed plugins, look categories, and
    # every test in nikto's database read first (non-plain ones skipped by ID).
    try:
        import nikto_look_only as _look
        _look_args, _refusal, _plan = _look.look_only_args(NIKTO_PROGRAM_DIR)
    except Exception as e:  # noqa: BLE001 — a broken screen must refuse, not crash or pass
        _look_args, _refusal, _plan = None, f"the look-only screen raised ({e!r})", None
    if _refusal or not _look_args:
        _refusal = _refusal or "the look-only screen returned no arguments"
        log(f"  ✗ nikto NOT run — D-056 look-only screen refused: {_refusal}")
        ctx.tools_run.append("nikto")
        mark_tool_degraded(ctx, "nikto", NIKTO_GUARD_REFUSED_REASON, stderr=_refusal)
        return
    log(f"  D-056 look-only: {_plan.kept} nikto test(s) may run, "
        f"{len(_plan.skip_ids)} skipped by ID; plugins: {', '.join(_look.ALLOWED_PLUGINS)}")

    healthy, egress_reason = ensure_healthy_egress(ctx, max_rotations=2)
    if not healthy:
        # #30 reason taxonomy: egress_unstable vs skipped_target_unreachable.
        log(f"  ✗ pre-nikto healthy gate failed ({egress_reason}) — ABORT")
        note_ban_event(ctx, {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "type": "chunk_skipped_unreachable",
            "chunk": "nikto",
            "reason": egress_reason,
        })
        if "nikto" not in ctx.tools_run:
            ctx.tools_run.append("nikto")
        mark_tool_degraded(ctx, "nikto", egress_reason)
        raise DegradedRunError(
            egress_reason,
            f"nikto after {ctx.rotation_count} rotations",
        )

    ctx.tools_run.append("nikto")
    # Bug D root cause was "crusty apt nikto fighting modern arg semantics."
    # Closed 2026-06-09 by Task #6: upstream sullo/nikto installed in the
    # scanner image (replaces apt's nikto 2.1.5 from 2014). Upstream takes
    # -useragent natively, no Getopt::Long prefix ambiguity.
    #
    # UA spoofing is LOAD-BEARING for medium-on-WAF. nikto's default UA
    # contains literal "Nikto/2.x" — instant WAF tell. Spoofing to a
    # realistic browser UA is the minimum Stage-3 guardrail before firing
    # against any owned WAF-fronted asset (cc/cmi/unimac/ccc/sciimage).
    #
    # ⚠️ NOT A FULL WAF SOLVE. If the WAF blocks on TLS/JA3 fingerprint
    # or behavior rather than signature/UA, the spoofed UA does nothing.
    # That's the open Experiment-C question (note 61): signature/UA-based
    # WAFs → this fix lands; fingerprint-based WAFs → still need
    # Playwright/real-browser path. Watch the first fire against
    # api.commandcommcentral.com (FortiGate-lenient): if it still eats a
    # 403 with this clean browser UA, the WAF trigger was never UA-based.
    # That's a finding, not a failure of Task #6.
    BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/131.0.0.0 Safari/537.36")
    # The SCREENED tree runs: perl on its nikto.pl (not whatever `nikto` is on
    # PATH), with PWD pointed at it so nikto's EXECDIR/plugins resolve there too
    # (nikto.pl setup_dirs prefers $PWD/plugins when it exists).
    cmd = [
        "perl", os.path.join(NIKTO_PROGRAM_DIR, "nikto.pl"),
        "-host", f"https://{ctx.web_host}",
        "-Pause", str(NIKTO_PAUSE_S),
        "-nointeractive", "-ask", "no",
        *_look_args,     # D-056: -Plugins / -Tuning / -Option SKIPIDS / -Option DBDIR
        # Restored by Task #6. Works on upstream nikto; apt 2.1.5 rejected this.
        "-useragent", BROWSER_UA,
        "-timeout", "15",
        "-maxtime", str(NIKTO_WALL_S - 30),
        # Bug E (2026-06-07 PM, scan_run c14e2fe2): -Format requires
        # -output FILE; without it, nikto's report plugin tries to write
        # to '' and dies at /var/lib/nikto/plugins/nikto_report_text.plugin
        # line 41 with "Unable to open '' for write:" rc=2. This is a
        # nikto config-rule (-Format pairs with -output), same on Mac/apt/
        # upstream — not an Ubuntu quirk, so the tripwire correctly
        # didn't fire. Dropping -Format restores nikto's default
        # human-readable stdout output, which is the format the runner's
        # parser at the bottom of this function already reads
        # (filters '+ '-prefixed lines, skips Target/Server/etc. headers,
        # promotes the rest as findings).
    ]
    # input_str="" — pre-empt any future prompt from hanging the runner
    # (defensive; not the cause of the current arg-rejection bug, but cheap
    # insurance for the "tool waits on stdin" class of silent failures).
    rc, stdout, stderr = run_cmd(cmd, timeout=NIKTO_WALL_S, input_str="",
                                 env_extra={"PWD": NIKTO_PROGRAM_DIR})
    ctx.artifacts.append(("nikto", "text", stdout))
    # ADR-001 Step 4 — Bug D + Bug E detector. Now reads BOTH stdout AND
    # stderr because nikto routes its `+ ERROR:` lines to stderr (verified
    # via scan_run c14e2fe2). The narrow detector only flags the literal
    # help banner phrases (Bug D) or non-maxtime "+ ERROR:" lines (Bug E),
    # never a legitimate empty/short scan output.
    # Two-layer detector (advisor 2026-06-13). Layer 1 (nikto-specific) catches
    # startup/help-banner failures unique to nikto. Layer 2 (B1 unified) catches
    # connect-refused stderr patterns that Layer 1 doesn't model.
    #
    # Priority per advisor Q3: Layer 2 health authority > Layer 1 tool-specific
    # > Layer 2 stderr backstop. nikto is single-shot (no chunk loop), so the
    # health authority signal isn't captured here — pre/post = True (assumed
    # reachable; nikto follows wafw00f + httpx + 4 nuclei chunks already
    # confirmed reachable). The stderr backstop is what matters here.
    is_degraded, reason = nikto_is_degraded(stdout, stderr, rc)
    if is_degraded:
        # Layer 1 wins — explicit tool-specific failure detected.
        # A′ (2026-06-15): pass stderr so mark_tool_degraded captures it
        # to scan_run_artifacts + GH log. This closes the [1] diagnostic
        # gap — runtime_error keys on `+ ERROR:` lines that live in
        # stderr (per Bug E comment at line 1620-1623), which was
        # captured in NO surface before A′.
        mark_tool_degraded(ctx, "nikto", reason, stderr=stderr)
        raise DegradedRunError("nikto_specific_degradation",
                               f"nikto: {reason}")

    # Layer 2 backstop — catches connect-refused noise in stderr that
    # Layer 1 didn't pattern-match. With health = True, only the stderr
    # backstop cell of is_tool_output_degraded can fire here.
    b1_reason = is_tool_output_degraded(
        tool="nikto", stdout=stdout, stderr=stderr, rc=rc,
        pre_health=True, post_health=True,
    )
    if b1_reason:
        mark_tool_degraded(ctx, "nikto", b1_reason, stderr=stderr)
        raise DegradedRunError(b1_reason, "nikto")

    # ── WALL-CLOCK CUT (spec 198, 4.7 ruling ⑨ — nikto brought into stage 1) ──
    # nikto is stdout-based like nuclei, so it has the identical false-ok shape.
    # It was included in stage 1 not on shape alone but because THIS SHIP'S OWN
    # partial-retention change makes the exposure live, verified empirically:
    #
    #   before retention:  nikto_is_degraded("", ..., rc=124) -> (True, 'no_scan_output')
    #   after  retention:  nikto_is_degraded(<partial>, ..., rc=124) -> (False, '')
    #
    # `no_scan_output` fires on `rc != 0 and "Nikto v" not in stdout`. nikto
    # prints its version banner FIRST, so any retained partial output contains
    # "Nikto v" and the guard stops firing — turning a loud degraded-abort into
    # a silent mark_tool_ok. Retaining partial output without this branch would
    # have REGRESSED nikto into the exact defect spec 198 exists to remove.
    #
    # Note nikto self-limits with `-maxtime NIKTO_WALL_S - 30`, so it normally
    # finishes 30s inside our wall clock and this branch is a backstop, not the
    # norm (unlike nuclei's SOFTENED path where the cut is deterministic).
    if rc == 124:
        mark_tool_partial(ctx, "nikto", wall_clock_degradation(NIKTO_WALL_S),
                          matches=len(ctx.findings), stderr=stderr)
        log(f"  nikto PARTIAL: wall-clock cut at {NIKTO_WALL_S}s — partial "
            f"output parsed below, but NOT counted as coverage")
    else:
        mark_tool_ok(ctx, "nikto")
    # UNCONDITIONAL stderr log. nikto's short-help bail is often rc=0
    # (the gated `if rc not in (0,124)` block below swallowed it on the
    # 2026-06-07 PM testfire re-fire after the -host fix). Perl
    # Getopt::Long prints "Unknown option: X" or "Option X is ambiguous"
    # on stderr just before the usage banner — that line names the
    # exact rejected flag, which is the only thing we need to identify
    # the next bug in the cmd. Logging unconditionally closes this
    # blind spot for every future nikto failure too.
    if stderr.strip():
        log(f"  nikto stderr ({len(stderr)}B): {stderr.strip()[:400]}")
    if rc not in (0, 124):
        log(f"  nikto rc={rc}")

    # #28 — parser extracted to parse_nikto_findings helper (see module-
    # level docstring near line 1497 for the design). Pre-#28 the
    # promotion loop was a denylist-of-prefixes + natural-language-keyword
    # severity map; that produced 4-of-6 noise findings on FortiWeb run
    # 14714f2f (Platform: + No-CGI-found promoted as findings; nikto's own
    # footer reported 4 items, parser stored 6). The shape-gate rewrite +
    # Q1 header dedup + Q2 ID-bucket severity collapses noise without
    # losing real signal.
    findings, nikto_emitted, we_promoted = parse_nikto_findings(
        stdout, ctx.hostname
    )
    ctx.findings.extend(findings)
    ctx.total_requests += we_promoted

    # Footer guard — log warning if shape-matched count diverges from
    # nikto's own footer "N item(s) reported." Catches future parser
    # drift without failing the scan (the run already produced output).
    footer_count = extract_nikto_footer_count(stdout)
    if footer_count is not None and footer_count != nikto_emitted:
        log(f"  ⚠ nikto parser drift: footer says {footer_count} item(s), "
            f"shape-matched {nikto_emitted}. Investigate parse_nikto_findings.")

    log(f"  nikto: {nikto_emitted} reported, {we_promoted} promoted "
        f"({nikto_emitted - we_promoted} dropped by policy)")


# ─── ffuf (chunked) ─────────────────────────────────────────────────────
def run_ffuf_chunk(ctx: ScanContext, words: list[str],
                   chunk_name: str) -> tuple[int, str | None, dict | None, str]:
    """Run one ffuf chunk against a wordlist subset. Returns count of
    findings emitted (any -mc-matched status: 200/204/301/302/307/401/403).

    Pre-2026-06-07 PM: this function hard-filtered to 200/204 only, silently
    discarding 30x/401/403. The 2026-06-07 demo.testfire.net validation
    (scan_run 59ad6a13) surfaced the bug — ffuf discovered /admin, /swagger,
    /static, /images (all 302→/login.jsp on a Java/Tomcat target), the
    parser correctly populated `results`, but the 200/204 filter dropped
    all 4 findings and findings_added=0. End-to-end runner proof failed
    on a real positive-control target.

    Un-filtered now — ffuf's `-mc` allowlist is the trusted source of
    truth, the Python side trusts it. All -mc-matched statuses produce
    findings, titles vary per status class so the human triage signal
    isn't homogenized.

    NOT YET FLOOD-SAFE FOR WAF-FRONTED ASSETS. The un-filter is correct
    on no-WAF targets like testfire (4 hits → 4 findings). On Cloudflare/
    FortiGate-fronted assets (cc/cmi/unimac/ccc) where 403/302 is the
    norm, this could emit dozens of low-signal findings per scan and
    re-flood the dashboard we just spent today de-phantoming. Land the
    per-scan cap + WAF-rollup logic (see Tasks #3 + #4) BEFORE medium
    runs against any owned WAF-fronted asset.

    Also pending — severity tuning (Task #5): blanket-INFO buries
    high-signal hits (401 on /admin, 200 on /.env or /.git) in the
    noise floor. Sensitive-path detection + status-aware severity
    should be the next layer once the flood guard is in.

    2026-06-13 (batch 2 per-chunk B1 wiring):
      - tools_run.append moved to caller (run_ffuf_chunked) so the
        chunk_name with #index uniqueness lands consistently.
      - chunk_name parameter threads through: existing Layer 1
        mark_tool_degraded calls now stamp chunk_name (not "ffuf") AND
        raise DegradedRunError so Bug A's first-skip-aborts discipline
        holds for tool-specific failures too.
      - Return shape extended to (interesting, out_blob, parsed, stderr)
        so the caller can run Layer 2 is_tool_output_degraded with
        proper post-tool signals.
    """
    ua = pick_ua()

    wl_path = f"/tmp/commandsentry-ffuf-wl-{random.randint(1000,9999)}.txt"
    Path(wl_path).write_text("\n".join(words) + "\n")

    out_path = f"/tmp/commandsentry-ffuf-out-{random.randint(1000,9999)}.json"
    cmd = [
        "ffuf",
        "-u", f"https://{ctx.web_host}/FUZZ",
        "-w", wl_path,
        "-rate", str(FFUF_RATE),
        "-p", FFUF_DELAY_RANGE,
        "-H", f"User-Agent: {ua}",
        "-mc", "200,204,301,302,307,401,403",
        "-fc", "404,500,502,503",
        "-t", "5", "-timeout", "15",
        "-of", "json", "-o", out_path, "-s",
    ]
    rc, stdout, stderr = run_cmd(cmd, timeout=FFUF_CHUNK_WALL_S)
    if rc not in (0, 124):
        log(f"  ffuf chunk rc={rc}: {stderr.strip()[:200]}")

    try:
        out_blob = Path(out_path).read_text()
    except Exception as e:
        log(f"  ffuf output unreadable: {e}")
        # Layer 1 (tool-specific). 2026-06-13: stamp the chunk_name (not
        # generic "ffuf") so the set-equality invariant in close_out is
        # satisfied AND raise per Bug A's first-skip-aborts discipline.
        # Previously stamped "ffuf" and returned 0 — was both the wrong
        # tool_status key AND a silent continuation that violated Bug A.
        mark_tool_degraded(ctx, chunk_name, "output_unreadable", stderr=stderr)
        raise DegradedRunError("ffuf_specific_degradation",
                               f"{chunk_name}: output_unreadable: {e!r}")

    ctx.artifacts.append(("ffuf", "json", out_blob))

    try:
        data = json.loads(out_blob)
    except Exception as e:
        log(f"  ffuf output parse failed: {e}")
        mark_tool_degraded(ctx, chunk_name, "parse_failed", stderr=stderr)
        raise DegradedRunError("ffuf_specific_degradation",
                               f"{chunk_name}: parse_failed: {e!r}")

    # ADR-001 Step 4 — structure check. results==[] is healthy ("no
    # matched paths in this chunk"); only the absence of the key entirely
    # signals a real failure. NOTE: mark_tool_ok deferred to the caller —
    # it runs the Layer 2 B1 check BEFORE deciding ok-vs-degraded, so we
    # only stamp ok at the end of the whole per-chunk pipeline.
    is_degraded, reason = ffuf_is_degraded(out_blob, data)
    if is_degraded:
        mark_tool_degraded(ctx, chunk_name, reason, stderr=stderr)
        raise DegradedRunError("ffuf_specific_degradation",
                               f"{chunk_name}: {reason}")

    results = data.get("results", [])
    ctx.total_requests += len(words)

    interesting = 0
    for r in results:
        status = r.get("status", 0)
        url = r.get("url", "")
        word = r.get("input", {}).get("FUZZ", "")
        redirect_to = r.get("redirectlocation", "") or ""
        ctx.response_codes[str(status)] += 1

        # #33 (2026-06-16) — catch-all redirect suppression. If the
        # baseline calibration at run_ffuf_chunked start detected a
        # host-wide redirect (every random path → same Location), each
        # per-path 302→same-L is non-discriminating noise. Count it
        # but don't emit a per-path finding; the collapsed summary at
        # end-of-chunked-loop emits ONE INFO covering all of them.
        # EXACT-equality semantic is locked in should_suppress_ffuf_redirect.
        redirect_to_norm = (
            _normalize_hostrewrite_redirect(redirect_to, word)
            if status in (301, 302, 307) else redirect_to
        )
        if should_suppress_ffuf_redirect(redirect_to_norm, ctx.ffuf_catchall_redirect):
            ctx.ffuf_catchall_count += 1
            continue

        # S3 Part 2 (relay 177/182) — the PATH-ECHOING sibling. Runs only if the
        # exact-equality check above did not fire, and only on a host where two
        # impossible calibration paths both came back echoed. `word` is this
        # result's own probed path; the echo param must carry IT, not merely
        # match the base. Everything else emits per-path exactly as before.
        if should_suppress_ffuf_redirect_pattern(
            redirect_to_norm, ctx.ffuf_catchall_pattern, word
        ):
            ctx.ffuf_catchall_pattern_count += 1
            continue

        # S3 Part 1 (2026-06-18) — catch-all STATUS suppression. Generalizes
        # the redirect path to any uniform non-discriminating status (403 on
        # a FortiGate-blanket-deny host, 401 on a uniformly auth-gated host,
        # 200 on a SPA / soft-404 host). Same EXACT-equality safety:
        # distinct statuses (real signal) still emit per-path. The collapsed
        # summary at end-of-chunked-loop emits ONE finding for all of them
        # (LOW for 403/401, INFO for 200/302). Locked in
        # should_suppress_ffuf_status.
        if should_suppress_ffuf_status(
            status, ctx.ffuf_catchall_status, redirect_to,
            result_size=r.get("length"), baseline_size=ctx.ffuf_catchall_size,
        ):
            ctx.ffuf_catchall_status_count += 1
            continue

        # Title + description per status class. Trust ffuf -mc as the
        # promotion gate; don't second-guess on the Python side.
        if status in (200, 204):
            title_kind = "Accessible path"
            desc_action = (
                "Review whether this endpoint is intentionally public "
                "or should be moved behind auth."
            )
        elif status in (301, 302, 307):
            title_kind = (f"Path exists (redirect → {redirect_to})"
                          if redirect_to else "Path exists (redirect)")
            desc_action = (
                f"Path /{word} responded with redirect "
                f"({redirect_to or 'unspecified location'}) — endpoint is "
                "reachable. Review whether the redirect chain leaks "
                "information about internal structure or auth flow."
            )
        elif status == 401:
            title_kind = "Auth-required endpoint"
            desc_action = (
                "Endpoint exists and requires authentication. Inventory "
                "which path is gated by which mechanism — important "
                "context for AuthN/AuthZ posture review."
            )
        elif status == 403:
            title_kind = "Forbidden endpoint"
            desc_action = (
                "Endpoint exists but is denied. Often signals "
                "misconfigured access controls or a real endpoint locked "
                "at the WAF/server layer rather than removed."
            )
        else:
            title_kind = "Path responded"
            desc_action = "Review the response."

        raw = f"GET {url} -> HTTP {status}"
        if redirect_to:
            raw += f" (Location: {redirect_to})"

        # S3 Part 2 (2026-06-18) — kill blanket INFO. Severity by
        # (path-sensitivity × status) via curated SECRET_PATHS /
        # ADMIN_PATHS matchers + the matrix in classify_ffuf_severity.
        # A real hit on /.env (HIGH) or /admin (MODERATE) now surfaces
        # above the INFO noise floor; gated sensitive paths land at
        # LOW; generic + redirects stay INFO. UPSERT_FINDING_SQL's
        # max-severity ratchet (~L2543) keeps elevated rows elevated
        # across re-scans; #35 delta-close still closes on
        # last_seen_scan_run mismatch independent of severity (verified
        # in test_classify_ffuf_severity_does_not_interfere_with_close).
        severity = classify_ffuf_severity(word, url, status)

        # T4 = A — a redirect is not a verdict; the landing page is. ONE hop, GET,
        # same-site, never retried. The severity comes from what we OBSERVED there.
        if status in (301, 302, 307):
            _fu = follow_path_redirect(ctx, word, redirect_to,
                                       bool(getattr(ctx, "is_staging", False)))
            if _fu:
                _st, _ct, _sev = _fu
                if _SEV_RANK_FFUF.get(_sev, 0) > _SEV_RANK_FFUF.get(severity, 0):
                    severity = _sev
                title_kind = (f"API documentation publicly exposed"
                              if word in ("swagger", "openapi", "graphql") and _st in (200, 204)
                              else f"{title_kind} — landed on HTTP {_st}")
                desc_action = (f"{desc_action} Followed one hop to the landing page: "
                               f"HTTP {_st} {_ct or '(no content-type)'}.")

        interesting += 1
        ctx.findings.append(MediumFinding(
            check_name=f"ffuf-found-{word}",
            title=f"{title_kind}: /{word} (HTTP {status})",
            severity=severity,
            category="info_disclosure",
            description=(
                f"Directory fuzzing discovered /{word} on {ctx.hostname} "
                f"returning HTTP {status}. {desc_action}"
            ),
            tags=["ffuf", "directory", "discovery", f"status_{status}"],
            raw_excerpt=raw,
        ))

    # Per-chunk B1 wiring (2026-06-13) — return shape extended from
    # bare `interesting` to (interesting, out_blob, data, stderr) so the
    # caller can run Layer 2 is_tool_output_degraded. data is the parsed
    # JSON (None if parse failed — but that path raised above).
    return interesting, out_blob, data, stderr


def run_ffuf_chunked(ctx: ScanContext) -> None:
    """Run ffuf in chunks of FFUF_WORDS_PER_CHUNK words each, rotating
    VPN between chunks.
    """
    log("→ ffuf (chunked with mid-scan rotation)")

    # Slice the wordlist
    chunks = [FFUF_WORDS[i:i+FFUF_WORDS_PER_CHUNK]
              for i in range(0, len(FFUF_WORDS), FFUF_WORDS_PER_CHUNK)]

    # #24 Phase 2 — auth-gated skip. ffuf wordlist (/api, /admin, /v1,
    # /login, etc.) would 401/redirect uniformly on auth-gated targets
    # — zero discrimination signal. Skip ALL chunks (not just some), but
    # stamp each one as skipped to preserve set-equality + forensic record.
    if ctx.auth_gated:
        log("  ⊘ skip ffuf (all chunks) — asset is auth_gated (no unauth path surface)")
        for i, words in enumerate(chunks):
            chunk_name = f"ffuf[{len(words)}w]#{i+1}"
            ctx.tools_run.append(chunk_name)
            mark_tool_skipped(ctx, chunk_name, "auth_gated")
        return

    # #33 + S3 Part 1 (2026-06-16/18) — ffuf catch-all calibration. Probe
    # 2 random paths BEFORE the chunk loop. Two outcomes (one or the other
    # may fire; never both — calibration is hierarchical):
    #   (a) #33 — both probes 301/302/307 to same Location → catch-all
    #       redirect baseline. Per-path 302→same-L is non-discriminating
    #       noise, gets suppressed and collapsed to ONE INFO summary.
    #   (b) S3 Part 1 — both probes same non-404 non-redirect status (403
    #       on FortiGate-blanket-deny, 401 on uniform-auth, 200 on SPA /
    #       soft-404) → catch-all status baseline. Per-path matching status
    #       gets suppressed and collapsed to ONE LOW (403/401) or INFO
    #       (200/etc) summary.
    # Calibration is chunk-agnostic — single baseline applied across all
    # chunks via ctx.ffuf_catchall_{redirect,status}. Suppression logic in
    # run_ffuf_chunk emit loop; collapsed summaries at end of this function.
    # See detect_ffuf_catchall docstring for safety analysis vs. the
    # 59ad6a13 regression (blanket -fc/-fs/-fr filter that hid real
    # /admin/swagger). Both suppression paths use EXACT-equality, never
    # blanket filtering — distinct statuses (real signal) always survive.
    (ctx.ffuf_catchall_redirect, ctx.ffuf_catchall_status,
     ctx.ffuf_catchall_size, _calib_ok, ctx.ffuf_catchall_pattern) = (
        detect_ffuf_catchall(ctx)
    )
    _probes = getattr(ctx, "ffuf_calibration_probes", None)
    log(f"  ffuf catch-all calibration probes: {describe_calibration_probes(_probes)}")
    if not _calib_ok:
        # 4.7 hole 5 — calibration probes exhausted their retries (transient or
        # dead target). FAIL CLOSED: skip ffuf entirely rather than emit per-path
        # against an UNDETECTED catch-all (that is Bug B — up to 96 phantom
        # findings/host). Mirror the auth_gated skip so set-equality holds.
        # 438 — the same fail-closed for two probes that got DIFFERENT answers,
        # under its own reason so the record says which of the two it was.
        _skip_reason = ffuf_calibration_skip_reason(_probes)
        if _skip_reason == FFUF_CALIB_ANSWERS_DIFFER:
            log("  ⊘ skip ffuf (all chunks) — two made-up paths got different answers "
                f"({describe_calibration_probes(_probes)}); the host is not answering our "
                "requests alike right now, so no per-path result would mean anything "
                "(fail-closed, 438)")
        else:
            log("  ⊘ skip ffuf (all chunks) — catch-all calibration probes failed "
                "after retries (fail-closed, 4.7 hole 5); per-path emit would risk "
                "phantom findings")
        for i, words in enumerate(chunks):
            chunk_name = f"ffuf[{len(words)}w]#{i+1}"
            ctx.tools_run.append(chunk_name)
            mark_tool_skipped(ctx, chunk_name, _skip_reason)
        return
    if ctx.ffuf_catchall_redirect:
        log(f"  ffuf catch-all calibration: host redirects random paths "
            f"→ {ctx.ffuf_catchall_redirect} (per-path matches will be "
            f"suppressed + collapsed into one summary INFO)")
    elif ctx.ffuf_catchall_pattern:
        _b, _k = ctx.ffuf_catchall_pattern
        log(f"  ffuf catch-all calibration: host ECHOES the requested path "
            f"→ {_b}?{_k}=<path> (per-path matches will be suppressed + "
            f"collapsed into one summary INFO)")
    elif ctx.ffuf_catchall_status is not None:
        log(f"  ffuf catch-all calibration: host returns HTTP "
            f"{ctx.ffuf_catchall_status} uniformly to random paths "
            f"(per-path matches at that status will be suppressed + "
            f"collapsed into one summary)")
    else:
        log("  ffuf catch-all calibration: no host-wide redirect or status "
            "catch-all detected (per-path emission unchanged)")

    for i, words in enumerate(chunks):
        # 2026-06-13: chunk_name uses #index to disambiguate ffuf[25w]#1
        # vs ffuf[25w]#2 vs ffuf[25w]#3 — duplicate-word-count chunks
        # would collapse in set(tools_run) otherwise and break the
        # close_out invariant. Naming matches the abort-path convention
        # from batch 1.
        chunk_name = f"ffuf[{len(words)}w]#{i+1}"
        log(f"chunk {i+1}/{len(chunks)}: {len(words)} words ({chunk_name})")

        healthy, egress_reason = ensure_healthy_egress(ctx, max_rotations=2)
        if not healthy:
            # #30 reason taxonomy: egress_unstable vs skipped_target_unreachable.
            log(f"  ✗ pre-chunk healthy gate failed ({egress_reason}) — ABORT ({chunk_name})")
            note_ban_event(ctx, {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "chunk_skipped_unreachable",
                "chunk": chunk_name,
                "reason": egress_reason,
            })
            if chunk_name not in ctx.tools_run:
                ctx.tools_run.append(chunk_name)
            mark_tool_degraded(ctx, chunk_name, egress_reason)
            raise DegradedRunError(
                egress_reason,
                f"{chunk_name} after {ctx.rotation_count} rotations",
            )

        # Per-chunk B1 wiring (2026-06-13). tools_run.append moved out
        # of run_ffuf_chunk; happens here BEFORE the run so the abort
        # path inside run_ffuf_chunk (output_unreadable / parse_failed /
        # ffuf_is_degraded) has the chunk_name already in tools_run.
        ctx.tools_run.append(chunk_name)
        pre_healthy = True  # we just passed ensure_healthy_egress
        interesting, out_blob, parsed, chunk_stderr = run_ffuf_chunk(
            ctx, words, chunk_name
        )
        log(f"  chunk {i+1} done: {interesting} 200/204 finding(s)")

        # Layer 2: unconditional post-chunk healthcheck + B1 detector.
        # Layer 1 (ffuf_is_degraded) ran inside run_ffuf_chunk and
        # raised on failure — if we reach here, Layer 1 cleared.
        # Retry the post-chunk probe so a single transient blip (code 0
        # tunnel timeout / momentary 5xx) doesn't discard a scan whose target
        # was reachable throughout — the docs/preview false-degrade
        # (2026-07-04). Returns on the first healthy probe, so zero added
        # latency on good hosts. A dead backend (persistent 504) fails every
        # attempt with a non-zero ban code and still degrades.
        post_chunk_healthy, post_chunk_code, _ = healthcheck_with_retry(
            lambda: healthcheck(ctx),
            attempts=POST_ROTATE_SETTLE_ATTEMPTS,
            delay_s=POST_ROTATE_SETTLE_DELAY_S,
        )
        # Lone code-0 (pure no-response) after a tool already proved the
        # target reachable this run → trust the tool output over a trailing
        # tunnel blip (mirrors the #32 pre-chunk prior-tool-success bypass).
        if not post_chunk_healthy and post_chunk_code == 0 and ctx.target_proven_reachable:
            log("  post-chunk probe failed (code 0) but a tool already "
                "proved the target reachable this run — transient blip, "
                "not degrading")
            post_chunk_healthy = True
        b1_reason = is_tool_output_degraded(
            tool=chunk_name,
            stdout=out_blob or "",
            stderr=chunk_stderr,
            rc=0,  # we'd have raised if rc had triggered Layer 1
            pre_health=pre_healthy,
            post_health=post_chunk_healthy,
        )
        if b1_reason:
            mark_tool_degraded(ctx, chunk_name, b1_reason, stderr=chunk_stderr)
            raise DegradedRunError(b1_reason, chunk_name)
        mark_tool_ok(ctx, chunk_name)
        # #32 — chunk completed cleanly → tool reached target. Establishes
        # target_proven_reachable for the prior-tool-success short-circuit.
        ctx.target_proven_reachable = True

        if i < len(chunks) - 1:
            rotate_vpn(ctx)

        if ctx.total_requests >= MAX_REQUESTS_TOTAL:
            log(f"hit hard request ceiling — stopping ffuf")
            break

    # #33 (2026-06-16) — collapsed catch-all redirect summary. Helper does
    # the emit + idempotency check. See emit_ffuf_catchall_summary docstring.
    if ctx.ffuf_catchall_count > 0 and ctx.ffuf_catchall_redirect:
        log(f"  ffuf catch-all summary: {ctx.ffuf_catchall_count} per-path "
            f"matches collapsed into 1 INFO (all → {ctx.ffuf_catchall_redirect})")
    emit_ffuf_catchall_summary(ctx)

    # S3 Part 1 (2026-06-18) — collapsed catch-all status summary. Helper
    # does the emit + idempotency check. Severity LOW for 403/401, INFO for
    # 200/etc. See emit_ffuf_catchall_status_summary docstring.
    if ctx.ffuf_catchall_status_count > 0 and ctx.ffuf_catchall_status is not None:
        log(f"  ffuf catch-all status summary: "
            f"{ctx.ffuf_catchall_status_count} per-path matches collapsed "
            f"into 1 finding (all → HTTP {ctx.ffuf_catchall_status})")
    emit_ffuf_catchall_status_summary(ctx)
    # S3 Part 2 — the path-echoing sibling of the two summaries above.
    emit_ffuf_catchall_pattern_summary(ctx)


# ─── SQL helpers (DUPED from run_light — TODO: refactor) ───────────────
#
# 2026-06-07 ADR-001: writes validation_status + scanner_version +
# validated_at on every emission.
#
# 2026-06-13 trust-layer fix (Parts 3 + 4 + Bug D):
#   • Part 3 — DERIVE-ON-WRITE semantics. The old upgrade-only CASE
#     ("once validated, stays validated") let a finding remain
#     'validated' even after the SHA it pointed at was retracted, or
#     after an unvalidated re-emit. The invariant we want everywhere is
#     simpler: validation_status follows the CURRENT scanner_version's
#     active-set membership. Re-emit at retracted/unvalidated SHA →
#     demote to 'unvalidated' + NULL validated_at. Re-emit at validated
#     SHA → promote to 'validated' + stamp validated_at=now(). This
#     keeps the implication chain airtight: derive_validation_status
#     (Part 2) filters retracted SHAs out at read-time; this UPSERT
#     re-derives at write-time; degraded_out (Part 4) demotes on
#     scan-quality flip; the re-sweep (Part 5) heals any historical
#     drift. Advisor leans 1+2 approved 2026-06-13.
#   • Bug D — populate first_detected_scan on INSERT, PRESERVE on
#     UPDATE. Before this fix the column was NEVER written by the
#     runner (only by manual backfills), which made the ce47fc27
#     scan-keyed backfill match 0 rows and turned Part 4's degraded_out
#     update keyed on `first_detected_scan = scan_run_id` into a no-op.
#     The COALESCE protects existing rows: a re-detect by a newer
#     scan_run never clobbers the original first-detection scan_run_id
#     (paired with first_detected_at LEAST semantics).
#
UPSERT_FINDING_SQL = """
INSERT INTO public.findings (
    finding_id, asset_id, title, severity, category, description,
    cwe, cve, "references", current_status, first_detected_at,
    last_observed_at, source, tags, normalized_key, params,
    validation_status, scanner_version, validated_at,
    first_detected_scan, last_seen_scan_run
)
VALUES (%(finding_id)s, %(asset_id)s, %(title)s, %(severity)s, %(category)s,
        %(description)s, %(cwe)s, %(cve)s, %(references)s, 'detected',
        now(), now(), %(source)s, %(tags)s, %(normalized_key)s, %(params)s::jsonb,
        %(validation_status)s, %(scanner_version)s,
        CASE WHEN %(validation_status)s = 'validated' THEN now() ELSE NULL END,
        %(scan_run_id)s, %(scan_run_id)s)
ON CONFLICT (finding_id) DO UPDATE SET
    title             = EXCLUDED.title,
    category          = EXCLUDED.category,
    description       = EXCLUDED.description,
    -- 302 step 3 — medium and heavy keep CVE numbers (light always has; same
    -- rule as run_light): a non-empty list wins, an empty one never blanks a
    -- list already held. Heavy is where it matters today: the light phases it
    -- runs (wpvulnerability, library_flaws) carry CVEs, and before this a
    -- finding first seen on a heavy run was stored without them.
    cve = CASE
      WHEN EXCLUDED.cve IS NOT NULL AND array_length(EXCLUDED.cve, 1) > 0
        THEN EXCLUDED.cve
      ELSE findings.cve
    END,
    current_status = CASE
      -- KB 12 job 4, plan v1.3 step 3(b) (2026-11-04): a row closed because its name stopped
      -- being deep-scanned (its site is shown and deep-scanned under the other name; tagged
      -- 'job4-name-retired' by the cleanup migration) comes back when a scan finds it again: a
      -- deep scan someone starts by hand on that name, or a site whose face changes. Every other
      -- closed_reclassified row stays closed exactly as before (20260827a, 20261103a).
      WHEN findings.current_status = 'closed_reclassified'
           AND 'job4-name-retired' = ANY (coalesce(findings.tags, '{}'::text[]))
        THEN 'detected'
      WHEN findings.current_status IN (
             'remediated', 'validated_remediated',
             'false_positive', 'wont_fix', 'accepted_risk',
             -- 20260827a — a fact re-attributed to the apex that owns it.
             -- Omit and re-detection silently undoes the Ship A1 backfill.
             'closed_reclassified',
             -- Note 129 round 7 — `regressed` is now sticky while open.
             -- Pre-round-7 a re-observation flipped regressed → detected
             -- via the ELSE branch, erasing the "this was fixed and
             -- came back" signal one scan after the regress fn set it
             -- (the cert_chain_of_trust churn 4.8 caught on
             -- ftp.sciimage.com #800 → #801). The regress fn is gated
             -- on current_status IN (remediated, validated_remediated)
             -- so it can't re-flip a sticky-regressed row → no churn
             -- in the other direction either. Regressed exits via the
             -- same paths remediated does: note-127 auto-closer (when
             -- the producer stops re-observing) or admin queue.
             'regressed'
           )
        THEN findings.current_status
      ELSE 'detected'
    END,
    severity = CASE
      WHEN (CASE findings.severity
             WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
             WHEN 'MODERATE-HIGH' THEN 3 WHEN 'MODERATE' THEN 4
             WHEN 'LOW' THEN 5 WHEN 'INFO' THEN 6 ELSE 9 END)
         > (CASE EXCLUDED.severity
             WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
             WHEN 'MODERATE-HIGH' THEN 3 WHEN 'MODERATE' THEN 4
             WHEN 'LOW' THEN 5 WHEN 'INFO' THEN 6 ELSE 9 END)
        THEN findings.severity
      ELSE EXCLUDED.severity
    END,
    first_detected_at = LEAST(findings.first_detected_at, EXCLUDED.first_detected_at),
    last_observed_at  = EXCLUDED.last_observed_at,
    tags              = EXCLUDED.tags,
    -- 4.7 I2 — parser-native class-collapse key. New value wins over NULL; a
    -- Bucket-3 nikto finding (EXCLUDED NULL) preserves the existing key so a
    -- cross-source curated key is never clobbered.
    normalized_key    = COALESCE(EXCLUDED.normalized_key, findings.normalized_key),
    -- #2.05 (Obsidian 160) — per-class target context. New non-empty wins; an empty '{}'
    -- re-emit (a non-safe-exploit re-detect of the same finding_id) preserves any existing
    -- params, mirroring the normalized_key "never clobber curated" rule directly above.
    params            = CASE WHEN EXCLUDED.params = '{}'::jsonb
                             THEN findings.params ELSE EXCLUDED.params END,
    -- Trust-layer Part 3 — derive-on-write (replaces upgrade-only CASE).
    -- validation_status follows the CURRENT scanner_version's active-set
    -- membership. Promote AND demote. Re-validation on a different
    -- emit happens naturally on the next re-detect by a validated SHA.
    validation_status = EXCLUDED.validation_status,
    -- Always record the latest emitter SHA for forensic context.
    scanner_version   = EXCLUDED.scanner_version,
    -- Trust-layer Part 3 — validated_at follows validation_status.
    -- Promote (any→validated): stamp now().
    -- Demote (validated→unvalidated): NULL the field (advisor lean 2).
    -- No transition: preserve existing value.
    validated_at = CASE
      WHEN EXCLUDED.validation_status = 'validated'
       AND findings.validation_status <> 'validated'
        THEN now()
      WHEN EXCLUDED.validation_status <> 'validated'
       AND findings.validation_status =  'validated'
        THEN NULL
      ELSE findings.validated_at
    END,
    -- Bug D — preserve original first_detected_scan. COALESCE protects
    -- against re-detect by a different scan_run clobbering the lineage.
    -- Same one-way semantics as first_detected_at (LEAST). New INSERTs
    -- get %(scan_run_id)s; subsequent UPDATEs keep the original.
    first_detected_scan = COALESCE(findings.first_detected_scan, EXCLUDED.first_detected_scan),
    -- #35 — stamp the observing scan_run on EVERY observation (EXCLUDED, not
    -- COALESCE — unlike first_detected_scan). This is the signal delta-close
    -- keys on: a finding NOT re-stamped by the current run wasn't re-observed.
    last_seen_scan_run = EXCLUDED.last_seen_scan_run
RETURNING (xmax = 0) as inserted;
"""

INSERT_ARTIFACT_SQL = """
INSERT INTO public.scan_run_artifacts (
    scan_run_id, tool_name, output_format, size_bytes, content_jsonb
)
VALUES (%(scan_run_id)s, %(tool_name)s, %(output_format)s, %(size_bytes)s, %(content_jsonb)s);
"""

CLOSE_SCAN_RUN_SQL = """
UPDATE public.scan_run
SET status            = 'complete',
    completed_at      = now(),
    duration_seconds  = EXTRACT(EPOCH FROM (now() - started_at))::int,
    tools_run         = %(tools_run)s,
    findings_added    = %(findings_added)s,
    findings_updated  = %(findings_updated)s,
    -- ADR-001 Step 4 — per-tool completeness map.
    -- {tool_name: {"ok": True} | {"degraded": "reason"}}
    tool_status       = %(tool_status)s,
    -- SPEC_SCANNER_DEGRADATION_HARDENING.md (Bug C, 2026-06-12) — VPN
    -- forensics columns. Populated for clean AND degraded scans so
    -- every "why didn't this find X" investigation reads here instead
    -- of the GH Actions log.
    egress_ip         = %(egress_ip)s,
    vpn_config_used   = %(vpn_config_used)s,
    rotation_log      = %(rotation_log)s
WHERE scan_run_id     = %(scan_run_id)s;
"""

CLOSE_SCAN_QUEUE_SQL = """
UPDATE public.scan_queue
SET status            = 'complete',
    completed_at      = now(),
    duration_seconds  = EXTRACT(EPOCH FROM (now() - started_at))::int,
    findings_count    = %(findings_count)s
WHERE queue_id        = %(queue_id)s;
"""

FAIL_SCAN_RUN_SQL = """
UPDATE public.scan_run
SET status           = 'failed',
    completed_at     = now(),
    duration_seconds = EXTRACT(EPOCH FROM (now() - started_at))::int,
    error_message    = %(error)s
WHERE scan_run_id    = %(scan_run_id)s;
"""

FAIL_SCAN_QUEUE_SQL = """
UPDATE public.scan_queue
SET status           = 'failed',
    completed_at     = now(),
    duration_seconds = EXTRACT(EPOCH FROM (now() - started_at))::int,
    error_message    = %(error)s
WHERE queue_id       = %(queue_id)s;
"""

# SPEC_SCANNER_DEGRADATION_HARDENING.md Bug A + Bug C — degraded close-out.
# Distinct from FAIL (which is operational/code error). Reads as
# "ran but didn't really scan the target."
# Migration 20260612a added 'degraded' to scan_run_status_t + scan_status_t
# and extended trg_scan_queue_sync_on_scan_run_terminal to fire on it.
DEGRADED_SCAN_RUN_SQL = """
UPDATE public.scan_run
SET status            = 'degraded',
    completed_at      = now(),
    duration_seconds  = EXTRACT(EPOCH FROM (now() - started_at))::int,
    tools_run         = %(tools_run)s,
    findings_added    = %(findings_added)s,
    findings_updated  = %(findings_updated)s,
    tool_status       = %(tool_status)s,
    error_message     = %(error)s,
    egress_ip         = %(egress_ip)s,
    vpn_config_used   = %(vpn_config_used)s,
    rotation_log      = %(rotation_log)s
WHERE scan_run_id     = %(scan_run_id)s;
"""

DEGRADED_SCAN_QUEUE_SQL = """
UPDATE public.scan_queue
SET status            = 'degraded',
    completed_at      = now(),
    duration_seconds  = EXTRACT(EPOCH FROM (now() - started_at))::int,
    findings_count    = %(findings_count)s,
    error_message     = %(error)s
WHERE queue_id        = %(queue_id)s;
"""

# Flip scan_quality on any findings already written by this scan_run.
# Idempotent. Belt + suspenders even though the trigger sync alone is
# sufficient at the scan_run level — finding-level scan_quality is what
# the re-validation UPSERT actually reads to refuse laundering.
#
# Trust-layer fix Part 4 (2026-06-13): also demote validation_status →
# 'unvalidated' and NULL validated_at. The two columns move together
# because the invariant treats them as one assertion: "this finding
# was emitted by a clean scan_run under a validated SHA." If the run
# turned degraded, that assertion no longer holds — validation_status
# must follow scan_quality. Without this, a degraded run that detected
# new findings under a validated SHA would leave those rows
# (validation_status='validated' AND scan_quality='degraded') — the
# exact contradiction class the acceptance gate is supposed to catch.
#
# Scope note: keyed on first_detected_scan = %(scan_run_id)s — touches
# ONLY the findings this scan_run first detected. Existing findings
# re-detected by this degraded run keep their prior status (a degraded
# re-detect should not retroactively degrade a prior clean detection;
# advisor scope note on #4). Pairs with Bug D fix above — before Bug D
# the column was always NULL and this query matched zero rows.
STAMP_FINDINGS_DEGRADED_SQL = """
UPDATE public.findings
   SET scan_quality      = 'degraded',
       validation_status = 'unvalidated',
       validated_at      = NULL
 WHERE first_detected_scan = %(scan_run_id)s
   AND (
         scan_quality      = 'clean'
      OR validation_status = 'validated'
       );
"""


def write_findings_and_artifacts(conn, ctx: ScanContext, Json) -> tuple[int, int]:
    inserted = 0
    updated = 0
    # ADR-001: stamp every emission with the runner's SHA + validation
    # status. validation_status is computed by querying the
    # scanner_validations table (NOT an in-code allowlist — see
    # derive_validation_status() docstring for the convergence rationale).
    scanner_version = get_scanner_version()
    validation_status = derive_validation_status(conn, ctx.intensity, scanner_version)
    log(f"  ADR-001: scanner_version={scanner_version[:12]} "
        f"validation_status={validation_status}")
    with conn.cursor() as cur:
        for f in ctx.findings:
            finding_id = f"{ctx.asset_id}:medium:{f.check_name}"
            # D-074 (2026-10-29): HIGH / CRITICAL only when it could actually be exploited.
            severity, harm_why = evidence.harm_rating(f.severity, finding_id=finding_id,
                                                      source=source_for_tier(MEDIUM), tags=f.tags)
            if harm_why:
                log(f"  D-074: {f.check_name}: {harm_why}")
            params = {
                "finding_id": finding_id,
                "asset_id": ctx.asset_id,
                "title": f.title,
                "severity": severity,
                "category": f.category,
                "description": f.description,
                "cwe": f.cwe,
                # 302 step 3 — MediumFinding has no producer of CVEs today
                # (detection-only nuclei templates carry none); [] never blanks.
                "cve": list(getattr(f, "cve", None) or []),
                "references": f.references,
                "source": source_for_tier(MEDIUM),
                "tags": f.tags,
                "normalized_key": f.normalized_key,   # 4.7 I2 — class-collapse key
                # #2.05 (Obsidian 160) — per-class target context. Medium findings carry no
                # params; default '{}' matches the findings.params column default.
                "params": Json(getattr(f, "params", None) or {}),
                "validation_status": validation_status,
                "scanner_version": scanner_version,
                # Bug D fix (paired with trust-layer Part 4) — populate
                # first_detected_scan so degraded_out's update keyed on
                # `first_detected_scan = scan_run_id` actually matches
                # rows, and so forensics queries can join findings to
                # the scan_run that first detected them. COALESCE in
                # the UPSERT preserves the original on re-detects.
                "scan_run_id": ctx.scan_run_id,
            }
            cur.execute(UPSERT_FINDING_SQL, params)
            row = cur.fetchone()
            if row and row["inserted"]:
                inserted += 1
            else:
                updated += 1

        # 302 step 1 — keep the software versions httpx saw (own savepoint).
        software_inventory.record_from_artifacts(cur, ctx, Json, log=log)

        for tool_name, output_format, content_str in ctx.artifacts:
            try:
                content_obj = json.loads(content_str)
            except Exception:
                content_obj = {"raw": content_str}
            cur.execute(INSERT_ARTIFACT_SQL, {
                "scan_run_id": ctx.scan_run_id,
                "tool_name": tool_name,
                "output_format": output_format,
                "size_bytes": len(content_str.encode("utf-8")),
                "content_jsonb": Json(content_obj),
            })
    return inserted, updated


def write_scan_metadata_artifact(conn, ctx: ScanContext, Json,
                                   start_egress: str | None,
                                   end_egress: str | None) -> None:
    meta = {
        "scan_run_id": ctx.scan_run_id,
        "asset_id": ctx.asset_id,
        "hostname": ctx.hostname,
        "tools_run": ctx.tools_run,
        "waf_detected": ctx.waf_detected,
        "waf_kind": ctx.waf_kind,
        "tech_stack": sorted(ctx.tech_stack),
        "target_class": "fortigate" if is_fortigate_target(ctx) else "standard",
        "patient_mode_effective": is_effective_patient_mode(ctx),
        "softened_rate_effective": needs_softened_rate(ctx),
        "total_requests": ctx.total_requests,
        "response_codes": dict(ctx.response_codes),
        "rotation_count": ctx.rotation_count,
        "egress_ips_seen": ctx.egress_ips_seen,
        "ban_events": ctx.ban_events,
        "start_egress": start_egress,
        "end_egress": end_egress,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        # Threshold probe results (empty list if not in probe mode).
        "threshold_probe_mode": THRESHOLD_PROBE_MODE,
        "threshold_probe_results": ctx.threshold_probe_results,
        # ADR-001 Step 4 — per-tool completeness map (Bug D + class).
        "tool_status": ctx.tool_status,
    }
    with conn.cursor() as cur:
        cur.execute(INSERT_ARTIFACT_SQL, {
            "scan_run_id": ctx.scan_run_id,
            "tool_name": "scan_metadata",
            "output_format": "json",
            "size_bytes": len(json.dumps(meta).encode("utf-8")),
            "content_jsonb": Json(meta),
        })


# ─── finding_history writer (note 129 round 7) ──────────────────────────
#
# After all transition logic runs (UPSERT + delta_close + regress in
# medium; UPSERT + regress in heavy), stamp one finding_history row
# per finding the scan re-emitted. Status captured is the FINAL
# current_status — so a finding that was flipped to 'remediated' by
# delta_close, or to 'regressed' by regress_observed_for_scan_run,
# gets that final value recorded in history (not the intermediate
# status the UPSERT wrote pre-flip).
#
# WHERE last_seen_scan_run = scan_run_id scopes the write to
# findings this scan actually re-emitted — same signal delta_close
# and regress use. ON CONFLICT (finding_id, scan_id) DO NOTHING
# guarantees idempotency: re-running the close-out (e.g., transient
# commit failure + retry) doesn't write duplicates.
#
# scan_id = scan_run_id::text is now safe because the FK to
# legacy scans was dropped in migration 20260629b. Free-text column
# accepts either an offline-import scan_id (existing rows) or a
# scan_run UUID-as-text (new rows from live runs).
#
# CLEAN PATH ONLY. Caller chooses when to invoke this — typically
# from close_out (medium) or run() clean branch (heavy) AFTER all
# status flips have landed. Calling from a degraded close-out would
# stamp history rows whose status field can't be trusted (a degraded
# scan's last_seen stamps are partial / inconsistent), so the
# convention is: don't.

# write_finding_history_for_scan_run + INSERT_FINDING_HISTORY_FOR_SCAN_RUN_SQL
# moved to scripts/scanner/finding_history_writer.py (4.7 H4, 2026-07-13) —
# shared across light/medium/heavy. Imported at the top of this module.


def close_out(conn, ctx: ScanContext, inserted: int, updated: int, Json) -> None:
    # 2026-09-07 — fold the chunk-plan diagnostics into the nuclei entries
    # BEFORE tool_status is serialised. Medium's chunks are credited inside the
    # chunk loop, not via run_phase, so phase_contract's merge never saw them
    # and planned_chunks landed on 0 of 54 medium runs in 90 days.
    apply_chunk_plan_meta(ctx)
    apply_cut_class(ctx)

    # SPEC_SCANNER_DEGRADATION_HARDENING.md Bug B2 (ruling ⑦): set-equality
    # invariant. Every tool in tools_run must have a tool_status entry.
    # This raises DegradedRunError("tool_status_invariant", ...) if it
    # fails, which the top-level run() catches and routes to degraded_out
    # — silent-skipped tools never make it past this gate.
    assert_tool_status_invariant(ctx.tools_run, ctx.tool_status)

    with conn.cursor() as cur:
        params = {
            "tools_run": ctx.tools_run,
            "findings_added": inserted,
            "findings_updated": updated,
            "findings_count": inserted + updated,
            "scan_run_id": ctx.scan_run_id,
            "queue_id": ctx.queue_id,
            # ADR-001 Step 4 — wrap with Json so psycopg writes proper jsonb.
            "tool_status": Json(ctx.tool_status or {}),
            # Bug C — VPN forensics (SPEC_SCANNER_DEGRADATION_HARDENING.md).
            "egress_ip": ctx.egress_ip_initial,
            "vpn_config_used": ctx.vpn_config_used,
            "rotation_log": Json(build_rotation_log(ctx)),
        }
        cur.execute(CLOSE_SCAN_RUN_SQL, params)
        cur.execute(CLOSE_SCAN_QUEUE_SQL, params)

        # U7 (relay 155/158) — THE ALIVE CLOCK. ⚠ Medium runs NO naabu, so it has no
        # svc_count and 155's "svc_count > 0, the same signal the promote uses" cannot
        # apply here. Its honest equivalent is a clean httpx run: httpx is an HTTP
        # prober, so httpx=ok is positive evidence the host answered. The alternative —
        # bumping because close_out was reached — would infer liveness from the absence
        # of a crash, which is the exact error class this lane exists to kill.
        if bump_alive_clock(cur, ctx.asset_id, tool_status=ctx.tool_status, logfn=log):
            # U6 — resurrection, on the SAME evidence that just bumped the clock.
            # ⛔ WITHOUT THIS LINE THE SCANNERS COULD BUMP BUT NOT REVIVE (Q7 audit, relay
            # 167): a dark asset scanned here answered, got a fresh last_alive_at, and
            # stayed `went_dark` forever — because the only resurrection path was ASM
            # discovery, which never enumerates manually-added assets at all. No-op for
            # every asset that was not dark (the WHERE matches nothing): one statement per
            # completed scan, and it cannot misfire.
            resurrect_if_dark(cur, ctx.asset_id, logfn=log)

        # #35 — live-path delta-close. Called ONLY from close_out (the clean
        # exit); degraded_out NEVER calls it, so a degraded scan can't close
        # anything — the structural safety guard against false-remediation.
        # Finer gate: ALL tools must be 'ok'. A skipped/degraded tool means a
        # partial scan that must NOT close (it didn't re-run everything). The
        # live medium writes one source per scan (commandsentry_{intensity}),
        # so one ineligible tool blocks the whole scan's closing — the safe
        # side. Runs AFTER CLOSE_SCAN_RUN_SQL (scan_run.completed_at now set =
        # remediated_at) and in the SAME txn — committed together by run().
        eligible = close_out_eligible(ctx.tool_status)
        if eligible:
            # ⛔ D-056 detection-only (2026-10-09): exploit checks no longer run,
            # so every open finding they produced is "not re-observed" on every
            # scan. Delta-close would mark all of them remediated — false. The
            # close (open → remediated) is OFF while detection-only is on. The
            # steps below it act only on findings this scan DID re-observe, so
            # they stay on.
            if delta_close_on():
                # Pass the EXACT source the writes used (f"commandsentry_{intensity}")
                # so the close scopes to write-source by construction — not re-derived
                # from scan_run.intensity (avoids any standard/medium normalization gap).
                cur.execute(
                    "SELECT delta_close_for_scan_run(%s, %s) AS n_closed",
                    (ctx.scan_run_id, source_for_tier(MEDIUM)),
                )
                # conn is dict_row — read the aliased column by NAME, not [0]
                # (indexing a dict-row with 0 raises KeyError(0)).
                _dc_row = cur.fetchone()
                n_closed = (_dc_row["n_closed"] if _dc_row else 0) or 0
                if n_closed:
                    log(f"delta-close: {n_closed} finding(s) marked remediated "
                        f"(open, not re-observed this clean scan)")
                else:
                    log("delta-close: 0 closed (nothing went stale this scan)")
            else:
                log("delta-close: OFF — D-056 (nuclei detection-only, nikto look-only); "
                    "findings from retired attack checks are no longer re-checked, "
                    "so none may be closed as remediated")

            # Alerter regressed-semantics fix (spec 2026-07-11, 4.7 Q3): settle
            # BEFORE regress_observed. A finding regressed on a PRIOR scan that is
            # re-observed now settles regressed→confirmed ('regressed' is a one-scan
            # transition state, not sticky). Safe here because this scan hasn't
            # produced any fresh regressions yet, so every 'regressed' row is prior.
            # Same source token + clean-path gate as the close/regress around it.
            cur.execute(
                "SELECT settle_regressed_for_scan_run(%s, %s) AS n_settled",
                (ctx.scan_run_id, source_for_tier(MEDIUM)),
            )
            _st_row = cur.fetchone()
            n_settled = (_st_row["n_settled"] if _st_row else 0) or 0
            if n_settled:
                log(f"settle-regressed: {n_settled} prior-regressed finding(s) "
                    f"re-observed → flipped back to 'confirmed'")

            # Note 129 round 6 — sibling reopen path. delta_close handles
            # "open + not seen → remediated"; regress_observed_for_scan_run
            # handles the inverse "remediated + seen → regressed" (notes
            # 126 invariant: remediated_at cleared on the flip). Disjoint
            # WHERE clauses (open-set vs remediated-set, <> vs =) so
            # order-independent and idempotent — once regressed, subsequent
            # scans skip the row. Same source token + clean-path gate as
            # the close above.
            cur.execute(
                "SELECT regress_observed_for_scan_run(%s, %s) AS n_regressed",
                (ctx.scan_run_id, source_for_tier(MEDIUM)),
            )
            _rg_row = cur.fetchone()
            n_regressed = (_rg_row["n_regressed"] if _rg_row else 0) or 0
            if n_regressed:
                log(f"regress-on-observed: {n_regressed} previously-remediated "
                    f"finding(s) re-emitted → flipped to 'regressed', "
                    f"remediated_at cleared (audit rows in admin_audit_log)")
            else:
                log("regress-on-observed: 0 flipped (no returned remediated findings)")

            # Alerter regressed-semantics fix (spec 2026-07-11, 4.7 Q4): stamp
            # last_regressed_at for findings THIS scan just flipped to 'regressed',
            # so the "was regressed" signal survives a later settle→confirmed. Only
            # sets it where unset. (risk/posture are open-set-neutral to the flip;
            # this is purely the portal display signal.)
            cur.execute(
                "UPDATE public.findings SET last_regressed_at = now() "
                "WHERE current_status = 'regressed' AND last_regressed_at IS NULL "
                "AND source::text = %s AND last_seen_scan_run = %s",
                (source_for_tier(MEDIUM), ctx.scan_run_id),
            )

            # Note 129 round 7 — finding_history per re-emitted finding.
            # Runs AFTER delta_close + regress so the recorded status is
            # FINAL for this scan (remediated/regressed/whatever).
            # Same eligibility gate as close + regress (delta_close_
            # eligible) — degraded/skipped tool blocks all three.
            n_history = write_finding_history_for_scan_run(
                conn, ctx.scan_run_id,
                notes=f"observed by run_medium scan_run {ctx.scan_run_id}",
            )
            if n_history:
                log(f"finding-history: {n_history} observation row(s) "
                    f"written (scan_id={ctx.scan_run_id})")
            else:
                log("finding-history: 0 rows written (no re-emitted findings)")
        else:
            log("delta-close + regress-on-observed + finding-history: skipped "
                "— scan not fully clean (a tool degraded/skipped); neither "
                "close, reopen, nor observation history will fire on partial "
                "evidence")


def fail_out(conn, ctx: ScanContext, error: str) -> None:
    with conn.cursor() as cur:
        params = {
            "error": error,
            "scan_run_id": ctx.scan_run_id,
            "queue_id": ctx.queue_id,
        }
        cur.execute(FAIL_SCAN_RUN_SQL, params)
        cur.execute(FAIL_SCAN_QUEUE_SQL, params)


def flush_artifacts_to_db(conn, ctx: ScanContext, Json) -> int:
    """Write any artifacts collected in ctx.artifacts to scan_run_artifacts.

    Used by degraded_out (and safe to call from any path that needs to
    flush partial artifacts after an abort). Returns the number of
    artifacts successfully written.

    Per-artifact try/except — a single bad blob does NOT kill the whole
    flush. This is critical in degraded_out where the caller is already
    in error-handling mode: a raise mid-flush would lose the entire
    scan_run / scan_queue degraded-stamping path and leave the queue
    row stuck at 'running'.

    2026-06-15 (Task #21 [1b]): added to plug the forensics gap surfaced
    by myordersauth prod (d0cbe39e) + test (bd2cef8f) 2026-06-14. Before
    this, raise DegradedRunError → conn.rollback() discarded every
    ctx.artifacts row written pre-abort, and degraded_out never re-wrote
    them. Result: scan_run_artifacts had 0 rows for every degraded
    scan_run despite wafw00f / httpx / nuclei chunks / etc. having
    appended their outputs to ctx.artifacts. The runs we most need to
    debug had zero stored forensics.

    NOT called from write_findings_and_artifacts — the clean path uses
    its own inline loop because all-or-nothing semantics there are
    correct (if an artifact insert fails clean-path, we WANT close_out
    to fail-and-degrade, which routes us here, which then per-artifact
    retries). Don't unify the two — different correctness models.
    """
    written = 0
    with conn.cursor() as cur:
        for tool_name, output_format, content_str in ctx.artifacts:
            try:
                try:
                    content_obj = json.loads(content_str)
                except Exception:
                    content_obj = {"raw": content_str}
                cur.execute(INSERT_ARTIFACT_SQL, {
                    "scan_run_id": ctx.scan_run_id,
                    "tool_name": tool_name,
                    "output_format": output_format,
                    "size_bytes": len(content_str.encode("utf-8")),
                    "content_jsonb": Json(content_obj),
                })
                written += 1
            except Exception as e:
                # Per-artifact insulation. log + continue. degraded_out
                # CANNOT raise mid-flush or we lose the scan_run /
                # scan_queue stamping (queue row sticks at 'running',
                # partial unique index blocks future scans on the asset).
                log(f"flush_artifacts: skipped {tool_name!r} due to {e!r}")
    return written


def reconcile_tool_status_invariant(ctx: ScanContext) -> None:
    """Force set(tools_run) == set(tool_status.keys()) on ctx, in place.

    Called from degraded_out BEFORE the persist write so the persisted
    scan_run row is always invariant-clean regardless of which abort
    path fired. assert_tool_status_invariant only runs in close_out (the
    clean path); the degraded path used to skip it entirely, which let
    set-equality gaps persist silently (see scan_run
    648313cd-d734-4b7f-b639-1f272dfdb48e, 2026-06-13: tools_run had 3
    entries, tool_status had 4 keys, no error surfaced).

    Reconciles, does NOT raise (we're already degrading; raising a
    second time wouldn't add signal). Two directions:

      1. tool_status-only keys → append to tools_run. The stamp is
         already there (probably from a pre-chunk gate that aborted
         BEFORE the per-chunk tools_run.append); we trust the stamp
         and let tools_run catch up.

      2. tools_run-only entries → stamp `degraded:no_status_recorded`.
         These are tools that ran but the post-run mark_tool_ok /
         mark_tool_degraded never landed (interrupted between append
         and stamp — rare, but possible). Marking degraded preserves
         the launder-block lock: any finding from this scan_run is
         already scan_quality=degraded via STAMP_FINDINGS_DEGRADED_SQL,
         and the tool_status reflects that we don't fully trust its
         output.

    Fix A (line ~1351, nuclei pre-chunk abort) makes case 1 not happen
    in steady state, so this reconcile is the safety net not the
    workhorse. Belt + suspenders, advisor-approved 2026-06-13.
    """
    tools_set  = set(ctx.tools_run)
    status_set = set(ctx.tool_status.keys())

    # Case 1: stamped but not in tools_run → append to tools_run.
    for missing_in_tools in (status_set - tools_set):
        ctx.tools_run.append(missing_in_tools)

    # Case 2: in tools_run but not stamped → stamp degraded:no_status_recorded.
    for missing_in_status in (tools_set - status_set):
        mark_tool_degraded(ctx, missing_in_status, "no_status_recorded")


def degraded_out(conn, ctx: ScanContext, error: str,
                 inserted: int, updated: int, Json) -> None:
    """Stamp scan_run.status='degraded', scan_queue.status='degraded',
    (chunk-plan diagnostics are folded in first — a degraded run is
    precisely the one whose plan composition is worth explaining)
    AND flip findings.scan_quality='degraded' for any findings already
    written by this scan_run.

    Spec: SPEC_SCANNER_DEGRADATION_HARDENING.md. Distinct from fail_out
    (which is operational error). Reads as "ran but didn't really scan."

    Caller (run() top-level) catches DegradedRunError, then either:
      (a) finishes the write phase up to this point (any partial
          findings get written THEN flipped to scan_quality=degraded), OR
      (b) skips the write phase entirely and calls this directly.

    Either way, the re-validation UPSERT in scanner_validations land
    will refuse to flip these findings to validated because the
    `WHERE scan_quality='clean'` filter excludes them.

    2026-06-13: pre-persist invariant reconcile. Forces
    set(tools_run) == set(tool_status.keys()) before the row hits the
    DB so the degraded scan_run row is always set-consistent regardless
    of which abort path fired. Cheap safety net behind Fix A. See
    reconcile_tool_status_invariant docstring for the full rationale.
    """
    apply_chunk_plan_meta(ctx)
    apply_cut_class(ctx)

    # Pre-persist reconcile — forces the invariant on ctx BEFORE the
    # row is persisted. Reconciles instead of raising (we're already
    # degrading) so the abort path can't leave inconsistent state.
    reconcile_tool_status_invariant(ctx)

    # Task #21 [1b] — flush forensic artifacts collected pre-abort.
    # Before this, raise DegradedRunError → conn.rollback() discarded
    # every ctx.artifacts row, and degraded scan_runs had 0 rows in
    # scan_run_artifacts. nikto stdout, wafw00f, httpx, nuclei chunk
    # output — all lost. Now we re-flush from ctx (in-memory list, not
    # affected by rollback) before stamping the degraded state. Best-
    # effort: per-artifact try/except in flush_artifacts_to_db means
    # one bad blob doesn't crash the stamping that follows.
    artifacts_written = flush_artifacts_to_db(conn, ctx, Json)
    log(f"degraded_out: flushed {artifacts_written}/{len(ctx.artifacts)} "
        f"forensic artifact(s) before stamping")

    with conn.cursor() as cur:
        params = {
            "error": error,
            "tools_run": ctx.tools_run,
            "findings_added": inserted,
            "findings_updated": updated,
            "findings_count": inserted + updated,
            "scan_run_id": ctx.scan_run_id,
            "queue_id": ctx.queue_id,
            "tool_status": Json(ctx.tool_status or {}),
            "egress_ip": ctx.egress_ip_initial,
            "vpn_config_used": ctx.vpn_config_used,
            "rotation_log": Json(build_rotation_log(ctx)),
        }
        cur.execute(DEGRADED_SCAN_RUN_SQL, params)
        cur.execute(DEGRADED_SCAN_QUEUE_SQL, params)
        # Belt + suspenders: flip scan_quality on any partial findings.
        cur.execute(STAMP_FINDINGS_DEGRADED_SQL,
                    {"scan_run_id": ctx.scan_run_id})


# ─── Main ───────────────────────────────────────────────────────────────
def derive_hostname(asset: dict) -> str:
    name = (asset.get("name") or "").strip()
    if name and " " not in name:
        return name
    return asset["asset_id"]


def run(descriptor_path: str, dsn: str) -> int:
    psycopg, dict_row, Json = _import_deps()

    log(f"reading descriptor: {descriptor_path}")
    try:
        descriptor = json.loads(Path(descriptor_path).read_text())
    except Exception as e:
        log(f"descriptor read/parse failed: {e}")
        return 1

    if descriptor.get("intensity") not in ("medium", "standard"):
        log(f"WARNING: descriptor intensity is '{descriptor.get('intensity')}', not 'medium'")

    # ─── ROE / ownership pull-time gate (S3 safety interlock) ───────────
    # MUST run before ANY target-bound network op (no DNS, no curl, no
    # tool — nothing). Catches direct-REST + SQL-Editor inserts that
    # bypassed the portal-side helper. Fails closed on any uncertainty
    # (db error / missing asset / unknown ownership / NULL → BLOCK).
    #
    # On block: stamps scan_run + scan_queue to failed with
    # error_message='roe_block: ownership=...', best-effort SendGrid
    # alert via portal /api/roe-block-alert. Caller exit code splits on
    # GateResult.is_routine_refusal():
    #   - True (ownership_not_allowed) → exit 0. The scanner correctly
    #     refused the request — that's success, not failure. Routine
    #     refusals shouldn't fire "Scanner: All jobs have failed."
    #   - False (asset_not_found, db_error, gate exception) → exit 1.
    #     Gate failed closed because something was broken; the GH
    #     Actions run should go RED so we notice.
    #
    # The DB stamp + SendGrid alert happen in BOTH cases — those are the
    # durable audit + visibility surfaces and don't depend on exit code.
    #
    # Site rationale: descriptor parse + intensity check are local-only;
    # ScanContext construction below is in-memory; capture_egress_ip
    # hits a third-party (ifconfig.me) NOT the scan target — but to
    # keep the gate the first thing that happens after we know what
    # asset we're being asked to scan, we run it here, before any
    # network op of any kind.
    try:
        from roe_gate import check_ownership_or_block, check_retired_or_block
    except ImportError as e:
        log(f"FATAL: roe_gate module not importable: {e!r} — aborting (fail-closed, exit 1)")
        return 1
    # Open a transient DB connection just for the gate. We can't use the
    # main run-phase connection (it's lazy-opened at write time, post-scan).
    gate_conn = None
    try:
        gate_conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False)
        gh_url = os.environ.get("GITHUB_SERVER_URL") and os.environ.get("GITHUB_REPOSITORY") and os.environ.get("GITHUB_RUN_ID")
        gh_run_url = (
            f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
            if gh_url
            else None
        )
        # Surface the actual ingress in the alert: read scan_queue.source
        # so "Triggered via: workflow_dispatch" / "manual" is meaningful
        # instead of the generic "Likely causes" list. Best-effort — if
        # this lookup fails, the alert still fires with queue_source=None
        # and the template falls back gracefully.
        queue_source = None
        try:
            with gate_conn.cursor() as cur:
                cur.execute(
                    "SELECT source FROM public.scan_queue WHERE queue_id = %s",
                    (descriptor["queue_id"],),
                )
                qrow = cur.fetchone()
                if qrow is not None:
                    queue_source = qrow["source"] if isinstance(qrow, dict) else qrow[0]
        except Exception as e:
            log(f"[gate] could not read scan_queue.source for alert enrichment: {e!r}")

        block = check_ownership_or_block(
            conn=gate_conn,
            asset_id=descriptor["asset_id"],
            intensity=descriptor["intensity"],
            scan_run_id=descriptor["scan_run_id"],
            queue_id=descriptor["queue_id"],
            github_run_url=gh_run_url,
            queue_source=queue_source,
        )
        if block is None:
            # KB 12 job 4 step 5 (plan v4.1 C5): retired means retired. Same gate
            # connection, still before anything is sent to the target.
            block = check_retired_or_block(
                conn=gate_conn,
                asset_id=descriptor["asset_id"],
                intensity=descriptor["intensity"],
                scan_run_id=descriptor["scan_run_id"],
                queue_id=descriptor["queue_id"],
            )
    except Exception as e:
        log(f"FATAL: ROE gate raised: {e!r} — aborting (fail-closed, exit 1)")
        try:
            if gate_conn is not None:
                gate_conn.close()
        except Exception:
            pass
        return 1
    finally:
        try:
            if gate_conn is not None:
                gate_conn.close()
        except Exception:
            pass

    if block is not None:
        log(
            f"ROE BLOCK — asset={block.asset_id} intensity={block.intensity} "
            f"ownership={block.ownership!r} reason={block.reason}"
        )
        log(f"  message: {block.message}")
        log("  zero target-bound tools ran. scan_run + scan_queue stamped failed.")
        if block.is_routine_refusal():
            # Policy-compliant refusal — DB stamp + alert fired; workflow
            # goes GREEN so routine blocks don't pollute the failure-email
            # signal. Real failures (asset_not_found, db_error) still go
            # RED via the else branch.
            log("  routine refusal — exit 0 (workflow stays green).")
            return 0
        log("  gate failed closed on uncertainty — exit 1 (workflow goes red).")
        return 1

    # ─── Gate cleared — proceed with normal medium scan ─────────────────
    asset = descriptor["asset"]
    ctx = ScanContext(
        descriptor=descriptor,
        hostname=derive_hostname(asset),
        asset_id=descriptor["asset_id"],
        scan_run_id=descriptor["scan_run_id"],
        queue_id=descriptor["queue_id"],
        intensity=descriptor["intensity"],
        # Live scan progress (note 103) — flush_progress reads this to
        # open its short-lived autocommit conn per call. None elsewhere
        # (validate-mode + tests) → flush_progress is a no-op.
        dsn=dsn,
    )
    log(f"asset_id={ctx.asset_id} hostname={ctx.hostname} scan_run_id={ctx.scan_run_id}")

    # ─── #24 Phase 2 — read auth_gated from asset_surface ────────────────
    # Local-only DB query (no target-bound op) — fine to run before the
    # validate-mode pre-flight. Transient connection, mirrors ROE gate
    # pattern. Fail-safe: any failure or missing row → False (run all
    # tools). NEVER silently skip when uncertain — defaulting to "skip
    # everything" on a read error would erase scan coverage.
    try:
        auth_conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=True)
        try:
            with auth_conn.cursor() as cur:
                cur.execute(
                    "SELECT auth_gated FROM public.asset_surface WHERE asset_id = %s",
                    (ctx.asset_id,),
                )
                row = cur.fetchone()
                if row is not None:
                    ctx.auth_gated = bool(
                        row["auth_gated"] if isinstance(row, dict) else row[0]
                    )
        finally:
            auth_conn.close()
    except Exception as e:
        log(f"auth_gated read failed (defaulting to False — fail-safe): {e!r}")
    if ctx.auth_gated:
        log(f"asset is auth_gated — will SKIP nikto + ffuf + nuclei attack/cve/"
            f"exposure/wordpress/iis/php/drupal/joomla chunks. Keep wafw00f + "
            f"httpx + nuclei[medium:tech]. Recommend authenticated DAST.")

    # ─── Validate-mode flag read — actual assert deferred until inside `try` below ─
    # If skip_vpn=true was set on the workflow_dispatch input, the runner
    # is NOT on Mullvad and would scan from the GH Actions datacenter
    # egress. That's only safe against allowlisted public training
    # targets. Anything else → DegradedRunError, status='degraded',
    # exit 1. Fires BEFORE capture_egress_ip + any tool call.
    #
    # Negative-test fix 2026-06-12 (post first negative-test run):
    # The assert call MUST run INSIDE the `try` block so DegradedRunError
    # is caught by the `except DegradedRunError` handler and routed to
    # degraded_out (which stamps scan_run.status='degraded' + scan_queue
    # via trigger + scan_quality on any findings). Without that, the
    # exception escapes, Python crashes with a traceback, and the
    # always() cleanup stamps the row as generic 'failed' — which loses
    # the validate-mode signal AND undermines the launder-block lock.
    # First negative test exposed exactly this bookkeeping bug.
    skip_vpn = os.environ.get("SKIP_VPN", "").lower() in ("true", "1", "yes")
    # Batch 2 step c — tie ctx.validate_mode to the same SKIP_VPN env so
    # rotate_vpn + ensure_healthy_egress can't diverge from the interlock.
    # Single source of truth: SKIP_VPN env reaches BOTH the allowlist
    # interlock AND the rotation/retry suppression. Setting one without
    # the other would either (a) try to rotate a non-existent tunnel
    # during a legit validate run, or (b) skip rotation during a normal
    # run — neither is acceptable.
    ctx.validate_mode = skip_vpn
    if skip_vpn:
        log(f"validate_mode active — skip_vpn={skip_vpn}; "
            f"VALIDATION_TARGETS={sorted(VALIDATION_TARGETS)}; "
            f"rotation SUPPRESSED, health retries = 0 "
            f"(no rotation against tunnel-less direct egress)")

    start_egress = capture_egress_ip()
    if start_egress:
        ctx.egress_ips_seen.append(start_egress)
        log(f"pre-scan egress IP: {start_egress}")
        # SPEC_SCANNER_DEGRADATION_HARDENING.md Bug C — persist the
        # initial egress + VPN config so scan_run.egress_ip and
        # vpn_config_used aren't NULL when VPN is up. Previously
        # captured locally only; now stored on ctx for close_out /
        # degraded_out to write.
        ctx.egress_ip_initial = start_egress
    ctx.vpn_config_used = capture_vpn_config_used()
    if ctx.vpn_config_used:
        log(f"vpn config in use: {ctx.vpn_config_used}")

    # DB connection deferred until write phase. Scan #35 (2026-05-30)
    # showed Supabase closes idle connections after 7+ min, and we
    # used to open at scan-start which idled the whole Medium tier.
    # Now we open right before the writes.
    conn = None

    end_egress = None
    try:
        # ─── Phase 0: validate-mode safety interlock (batch 2 step a) ──
        # Runs INSIDE the try block so DegradedRunError lands in the
        # `except DegradedRunError` handler below and routes cleanly to
        # degraded_out (which stamps scan_run.status='degraded' +
        # propagates to scan_queue via the 20260612b trigger). Placed
        # BEFORE detect_waf — the first target-bound op.
        #
        # ALWAYS call the assert — when skip_vpn=False it short-circuits
        # without checking the allowlist. Single safety primitive,
        # single source of truth, no caller-side conditionals to drift.
        assert_validate_mode_target_allowed(ctx.hostname, skip_vpn)
        if skip_vpn:
            log(f"validate_mode pre-flight OK — {ctx.hostname!r} in allowlist")

        # ─── Phase 0a′: start-of-scan reachability check (push-421) ───
        # The FIRST step that touches the target: after the tunnel is up,
        # before resolve_web_host's canonical probe. If the start exit can't
        # reach the target but the internet can, try up to 2 backup exits;
        # if none answers, stop here recorded degraded (never clean). It
        # knocks ctx.hostname, the asset itself, so resolve_web_host then runs
        # on the exit that settled (on a blind exit its probe would get
        # nothing and the scan would lose its canonical host). A canonical
        # host is accepted either on the hostname's own addresses (then the
        # knock reached the same boxes) or as another owned asset (then its
        # own reachability is left to the mid-run checks, as before this
        # push) — canonical_host.redirect_target_authorized. Inside the try so the
        # raise lands in `except DegradedRunError` → degraded_out. Mid-run
        # rotation (ensure_healthy_egress, D1) is unchanged.
        start_ok, start_reason = start_reachability_check(ctx, ctx.hostname)
        if not start_ok:
            raise DegradedRunError(start_reason,
                                   start_check_summary(ctx.start_check))

        # ─── Phase 0b: canonical-host resolution (4.7 rulings 77-79) ───
        # Runs AFTER the VPN is up and the start check has settled the exit
        # (so the probe shares the scan's egress) and BEFORE detect_waf,
        # because every HTTP-layer phase downstream reads ctx.web_host.
        #
        # NOTE the allowlist assert above deliberately stays on ctx.hostname:
        # validate-mode is a safety allowlist about which ASSET may be
        # scanned at all, and must not be satisfied by a derived host.
        resolve_web_host(ctx)

        # ─── Phase 1: WAF detection ─────────────────────────────────
        log("→ detect_waf")
        detect_waf(ctx)
        # E1 (Obsidian 146) + relay 217: the stack_id_wafw00f persist now lives
        # INSIDE detect_waf, so every caller gets it — the registry (heavy) as
        # well as this linear body. The separate call that used to sit here is
        # DELETED, not moved: keeping it would persist twice on the medium path.
        log("→ detect_tech_stack")
        detect_tech_stack(ctx)

        # ─── Live scan progress (note 103) — write planned_steps ────
        # Now that Phase 1 has populated tech_stack + waf_detected, and
        # auth_gated was read at descriptor-load time, build_chunk_plan
        # produces the actual nuclei chunk names. Write once — drives
        # the portal denominator. Best-effort: write failure logs +
        # continues (planned_steps stays NULL on scan_run, portal
        # renders "Scanning…" without a total — graceful degrade).
        ctx.planned_steps = build_planned_steps(ctx)
        log(f"planned_steps ({len(ctx.planned_steps)} total): "
            f"{ctx.planned_steps}")
        flush_planned_steps(ctx)

        # ─── Phase 1.5: nuclei corpus pre-warm ─────────────────────
        # ⛔ EXPLICIT CALL, NOT REGISTRY DISPATCH. run_medium has NO registry
        # dispatch — no run_phases, no phases_for_tier, no `import
        # phase_registry`. Registering a phase at MEDIUM therefore reaches
        # HEAVY (which reads the registry cumulatively) and NOT medium.
        #
        # That gap is not cosmetic: DEEP_SWEEP_TIER is "medium", so every
        # automatic deep scan is a medium. Without this call the medium tier
        # (a) pays the ~12s template download inside NUCLEI_CHUNK_WALL_S on the
        # crit/high chunk again, and (b) NEVER RUNS THE INPUT FLOOR — leaving
        # the empty/partial-corpus-recorded-as-clean path open on exactly the
        # tier automatic scanning uses.
        #
        # The registration in phase_registry.py is KEPT: heavy reaches it by
        # registry, medium by this call. scanner.yml invokes run_light /
        # run_medium / run_heavy mutually exclusively (gated on `intensity`),
        # so it cannot double-fire. Same placement pattern as
        # persist_stack_id_wafw00f above.
        prewarm_corpus(ctx)

        # ─── Phase 2: nuclei (chunked + rotation) ──────────────────
        if ctx.total_requests < MAX_REQUESTS_TOTAL:
            run_nuclei_chunked(ctx)
        else:
            log("skipping nuclei — total request ceiling already hit")

        if THRESHOLD_PROBE_MODE:
            log("THRESHOLD PROBE MODE — skipping nikto + ffuf (isolating nuclei rate variable)")
        else:
            # Rotate before nikto (single-pass tool gets a fresh IP)
            rotate_vpn(ctx)

            # ─── Phase 3: nikto (single pass) ──────────────────────────
            if ctx.total_requests < MAX_REQUESTS_TOTAL:
                run_nikto(ctx)
            else:
                log("skipping nikto — total request ceiling already hit")

            # Rotate before ffuf
            rotate_vpn(ctx)

            # ─── Phase 4: ffuf (chunked + rotation) ────────────────────
            if ctx.total_requests < MAX_REQUESTS_TOTAL:
                run_ffuf_chunked(ctx)
            else:
                log("skipping ffuf — total request ceiling already hit")

        # ─── Phase 5: capture end egress + write ───────────────────
        end_egress = capture_egress_ip()
        if end_egress and end_egress not in ctx.egress_ips_seen:
            ctx.egress_ips_seen.append(end_egress)
            log(f"final egress IP: {end_egress}")

        log(f"checks complete; {len(ctx.findings)} finding(s), "
            f"{len(ctx.artifacts)} artifact(s), "
            f"{ctx.total_requests} request(s), "
            f"{ctx.rotation_count} rotation(s), "
            f"{len(ctx.egress_ips_seen)} distinct egress IP(s), "
            f"{len(ctx.ban_events)} ban event(s)")

        # DB write phase — lazy-open + retry-once-on-failure.
        # Layer 1: lazy connection (eliminates the 7-min idle problem)
        # Layer 2: retry once with fresh conn if write fails mid-phase
        #          (handles transient network blips, Supabase reboots,
        #          mid-write connection drops)
        # Howie 2026-05-30: "I love the lazy approach, but I think
        # there's a need for both" — belt and suspenders.
        inserted = 0
        updated = 0
        MAX_WRITE_ATTEMPTS = 2
        for attempt in range(1, MAX_WRITE_ATTEMPTS + 1):
            try:
                log(f"opening DB connection (attempt {attempt}/{MAX_WRITE_ATTEMPTS})")
                conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False)
                inserted, updated = write_findings_and_artifacts(conn, ctx, Json)
                write_scan_metadata_artifact(conn, ctx, Json, start_egress, end_egress)
                close_out(conn, ctx, inserted, updated, Json)
                conn.commit()
                log(f"upserted findings: {inserted} new, {updated} existing")
                log("scan_run + scan_queue closed out successfully")
                return 0
            except (psycopg.OperationalError, psycopg.InterfaceError) as db_err:
                log(f"DB write attempt {attempt} failed: {db_err!r}")
                try:
                    if conn:
                        conn.close()
                except Exception:
                    pass
                conn = None
                if attempt == MAX_WRITE_ATTEMPTS:
                    log("write retries exhausted — re-raising for fail_out")
                    raise
                # Backoff before retry: 3s, 6s
                backoff = 3 * attempt
                log(f"retrying after {backoff}s...")
                time.sleep(backoff)

    except DegradedRunError as e:
        # SPEC_SCANNER_DEGRADATION_HARDENING.md Bug A / B / C.
        # Distinct from the generic FATAL path: degradation means the
        # runner correctly detected "we're not actually scanning the
        # target." Stamp scan_run.status='degraded' (NOT 'failed'),
        # flip findings.scan_quality='degraded' on any partial writes,
        # exit 1 so the GH Actions run goes RED. Workflow exit 1 is
        # the right signal: degradation IS a failure of the scan even
        # though the runner didn't crash.
        log(f"DEGRADED: {e.reason} — {e.context}")
        log(f"  tools_run at abort: {ctx.tools_run}")
        log(f"  tool_status keys:    {sorted(ctx.tool_status.keys())}")
        log(f"  rotation_count:      {ctx.rotation_count}")
        log(f"  ban_events:          {len(ctx.ban_events)}"
            f"{' (capped — rotation storm)' if ctx.rotation_storm else ''}")
        if conn is None:
            try:
                conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False)
            except Exception as e2:
                log(f"could not open DB to mark scan degraded: {e2!r}")
                return 1
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            # No partial-write commit here — degraded scans don't produce
            # trusted findings. inserted=0 / updated=0 reflects what is
            # PERSISTED to the DB after the txn rollback above (line 2301
            # `conn.rollback()` discards any uncommitted findings from
            # write_findings_and_artifacts when the close-out invariant
            # raised mid-write). Three of the four raise sites (the
            # chunk-skip aborts at 1244/1370/1684) happen pre-write, so
            # there's nothing to roll back for those. The fourth — the
            # assert_tool_status_invariant call inside close_out (line
            # 1991) — fires AFTER write_findings_and_artifacts BUT the
            # rollback above is what discards those rows; do NOT remove
            # that rollback in a future cleanup or junk findings start
            # committing on invariant failures.
            degraded_out(conn, ctx, f"degraded: {e.reason}: {e.context}",
                         inserted=0, updated=0, Json=Json)
            conn.commit()
            log(f"scan_run + scan_queue stamped degraded; "
                f"findings.scan_quality flipped if any.")
        except Exception as e2:
            log(f"degraded_out also failed: {e2!r}")
            return 1  # degraded BOOKKEEPING failed — a real error, workflow goes red
        # Degraded recorded cleanly = a VALID outcome (status=degraded persisted). Exit 0
        # so GitHub doesn't flag the run as failed (was `return 1` → email flood; Obsidian
        # 156, 4.7 Q1). Downstream keys on scan_run.status, not the process exit code.
        return 0
    except Exception as e:
        log(f"FATAL: {e!r}")
        # Try to mark the run failed even if the FATAL happened mid-scan.
        # Open a fresh DB connection if we don't have one yet.
        if conn is None:
            try:
                conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False)
            except Exception as e2:
                log(f"could not open DB to mark scan failed: {e2!r}")
                return 1
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            fail_out(conn, ctx, f"run_medium fatal: {e!r}")
            conn.commit()
        except Exception as e2:
            log(f"fail_out also failed: {e2!r}")
        return 1
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


import evidence  # noqa: E402  (job 3s: the KEV fallback, set in main)

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Phase 4a Medium tier scanner with mid-scan VPN rotation.",
    )
    parser.add_argument("descriptor",
                        help="Path to JSON descriptor from poll_queue.py")
    parser.add_argument("--dsn", default=os.environ.get("SUPABASE_DSN"),
                        help="Postgres DSN (or set SUPABASE_DSN)")
    args = parser.parse_args()
    # KB 12 job 3s: the KEV list already held in cve_enrichments, for when CISA's
    # download fails — installed once here, where the real DSN is (phases run through
    # legacy_adapter see ctx.dsn = None).
    if args.dsn:
        evidence.set_kev_fallback(evidence.db_kev_reader(args.dsn))
    # S1: the WordPress check (a light phase this run inherits) reads each matched
    # flaw's published record (cveawg.mitre.org).
    evidence.enable_cna_reads()

    if not args.dsn:
        print("error: --dsn or SUPABASE_DSN required", file=sys.stderr)
        sys.exit(2)

    sys.exit(run(args.descriptor, args.dsn))


if __name__ == "__main__":
    main()
