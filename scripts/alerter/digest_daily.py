"""digest_daily.py — the daily digest as a to-do list (KB 12 job 3l, slice 1, design D).

Howie, 2026-10-22 08:50: "This entire email needs to be simplified and redesigned."
14:45: "Let's have it be colorful. Let's have it have HTML. It can even have a little bit
of effects. There has to be a way that we can convey the information in a clever and
well-designed way, instead of throwing together a bunch of data that is almost impossible
to understand." 15:12, on design D ("your list"): "Happy, I'm thrilled."

Reworked after Howie read the first test sends (2026-10-22 19:08–19:57): "We don't have any
tickets"; "Too many of the items are complete repeats"; "What do I have to do with this risk
level?"; "What was fixed? … I have no idea what actually happened here"; and the standard for
every item: "identify it to the best of our knowledge, provide what the risk is, and provide
what the remediation is" — for business owners and the Command / Unimac IT team, who "just
need a quick glance".

WHAT THIS IS. Pure functions, no database and no network. run_alerter.py reads the same
rows it always read (plus each live site's rating now and at the window's start,
certificates about to expire with their real end date, each host's previous deep scan, and
each listed finding's remediation, description and CVEs) and hands them here. The daily:

    headline        the day's job ("Today: renew the certificate on pm.unimacgraphics.com.")
    Needs you today coverage gaps, CRITICAL / HIGH / MODERATE-HIGH new or regressed
                    findings, a firewall that stopped blocking, certificates <= 14 days
    This week       MODERATE new or regressed findings, findings confirmed again, sites
                    that got riskier unexplained, unrecognized block pages, new or dark hosts
    Fixed since     each real fix, saying what and where
    yesterday
    one plain line  minor (LOW) items by name, only ones that are new on that site and
                    never in a scanner's own words; INFO is never mentioned

Every finding item says what we found, what it means, and the fix and who does it, in
digest_words' plain words; one problem across sites is one item (www. folded into its
site). Only what is known: "version not shown" rows are never listed, counted or
mentioned, and do not set a site's level (SQL_SITE_RATINGS). No risk tally: where every site
stands is the Monday weekly's.

EMAIL-SAFE BY CONSTRUCTION. Tables, inline styles, bgcolor; no flex, no grid, no script; a
fluid 640 px column that never runs off a phone; site names that never break mid-word. The
logo is an inline image (cid:brandlogo) that mailer.py attaches; the brand (name, colors,
logo) is a data file per repo, scripts/alerter/brand/brand.json, so this code is identical
in both repos.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from html import escape, unescape

import digest_words as dw_words
import told as told_rule

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - Python < 3.9
    ZoneInfo = None  # type: ignore

BRAND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "brand")
LOGO_CID = "brandlogo"

SEV_ORDER = {"CRITICAL": 1, "HIGH": 2, "MODERATE-HIGH": 3, "MODERATE": 4, "LOW": 5, "INFO": 6}
DO_TODAY_SEVERITIES = ("CRITICAL", "HIGH", "MODERATE-HIGH")
TICKET_SEVERITIES = ("MODERATE",)
CERT_DAYS = 14          # a certificate this close to expiring is a "do today"
# 2027-01-02: one heads-up, once, for a certificate somebody has to renew by hand. Before it, the
# daily filed "expires in about 58 days" under "no action needed", one host at a time as each
# was scanned, and then said nothing until day 14: on Jan 2 two certificates covering 14 of
# Command's hosts ended Feb 3 and no email said so.
CERT_HEADS_UP_DAYS = 30
# A certificate issued for 90 days (Let's Encrypt, Google) is replaced by a machine, usually
# around day 30, so a heads-up there would cry wolf. Issued for longer than this: usually by hand.
CERT_AUTOMATIC_DAYS = 95
DEEP_SCAN_GAP_DAYS = 30  # "first deep scan since <date>" when the previous one is this old

# The bar's bands, worst first: (key, words, fill, text on fill). Colors that must be
# told apart also differ in lightness (berry, burnt orange, amber, yellow, mint, pale
# green, grey). CRITICAL and MODERATE-HIGH have their own bands (checker minor 7);
# "not rated" splits honestly into never-scanned and everything-resolved (minor 8).
BANDS = (
    ("critical", "critical", "#8B1A4A", "#FFFFFF"),
    ("high", "high", "#C2410C", "#FFFFFF"),
    ("modhigh", "moderate-high", "#F08C00", "#2E1A00"),
    ("moderate", "moderate", "#FFD43B", "#3A2E00"),
    ("low", "low", "#63E6BE", "#083B2C"),
    ("clear", "all clear", "#D3F0DF", "#0B4A31"),
    ("unscanned", "not scanned yet", "#D9DEE5", "#2B3747"),
)
BAND_RANK = {k: i for i, (k, *_r) in enumerate(BANDS)}
BAND_FILL_TEXT = {k: (fill, text) for k, _w, fill, text in BANDS}
BAND_TITLE = {"critical": "Critical", "high": "High", "modhigh": "Moderate-high", "moderate": "Moderate",
              "low": "Low", "clear": "All clear", "unscanned": "Not scanned yet"}
SEV_STYLE = {  # (pill fill, pill text, card tint)
    "CRITICAL": ("#8B1A4A", "#FFFFFF", "#F9E8EF"),
    "HIGH": ("#C2410C", "#FFFFFF", "#FFF1E8"),
    "MODERATE-HIGH": ("#F08C00", "#2E1A00", "#FFF4E0"),
    "MODERATE": ("#FFD43B", "#3A2E00", "#FFF8D6"),
    "LOW": ("#63E6BE", "#083B2C", "#EAFBF4"),
}
SEV_WORD = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE-HIGH": "Moderate-high",
            "MODERATE": "Moderate", "LOW": "Low", "INFO": "Info"}
INK, MUTED, RULE, PAGE = "#0F1B2D", "#4A5668", "#E4E9F0", "#E9EEF5"
GOOD = "#0B7A55"
CHIP_BG, CHIP_TEXT = "#EAF1FB", "#0A4595"   # 2026-11-11 redesign: the site pills and the fix panel
FONT = "-apple-system, BlinkMacSystemFont, 'Helvetica Neue', Helvetica, Arial, sans-serif"
# Howie, 2026-10-24 13:23, on Bricolage Grotesque: "the font is weird. For example, look at that F.
# It's really strange." Public Sans is the face he approved that day (job 3l, 2026-10-26).
DISPLAY = "'Public Sans', 'Helvetica Neue', Helvetica, Arial, sans-serif"

DEFAULT_BRAND = {
    "short_name": "Sentry", "band_bg": "#0A4595", "band_text": "#FFFFFF",
    "band_muted": "#D5E2F5", "band_border": "", "button": "#0A4595",
    "logo_file": "", "logo_alt": "", "logo_width": 160, "tz": "America/New_York",
}


# ── brand ─────────────────────────────────────────────────────────────────────
def load_brand(directory: str = BRAND_DIR) -> dict:
    """brand.json beside its logo. A missing or broken file falls back to a plain brand
    with no logo: the digest still goes out (decoration never costs the send)."""
    brand = dict(DEFAULT_BRAND)
    try:
        with open(os.path.join(directory, "brand.json"), encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            brand.update({k: v for k, v in data.items() if v is not None})
    except (OSError, ValueError):
        pass
    brand["logo_bytes"] = b""
    if brand.get("logo_file"):
        try:
            with open(os.path.join(directory, brand["logo_file"]), "rb") as f:
                brand["logo_bytes"] = f.read()
        except OSError:
            brand["logo_bytes"] = b""
    return brand


def inline_images(brand: dict) -> list[tuple[str, bytes, str]]:
    """What mailer.send_email(inline_images=...) needs for this brand."""
    data = brand.get("logo_bytes") or b""
    if not data:
        return []
    mime = "image/png" if str(brand.get("logo_file", "")).lower().endswith(".png") else "image/jpeg"
    return [(LOGO_CID, data, mime)]


def local_time(dt: datetime, brand: dict) -> datetime:
    if ZoneInfo is None:  # pragma: no cover
        return dt
    try:
        return dt.astimezone(ZoneInfo(brand.get("tz") or "America/New_York"))
    except Exception:  # pragma: no cover - unknown zone name
        return dt


def _clock(dt: datetime) -> str:
    """'8:09 AM'"""
    h = dt.hour % 12 or 12
    return f"{h}:{dt.minute:02d} {'AM' if dt.hour < 12 else 'PM'}"


def _day(dt: datetime) -> str:
    """'Oct 9'"""
    return f"{dt:%b} {dt.day}"


# ── KB 12, the Command daily (Howie 2026-11-09 08:23; 13 - Digests, Command daily 1-4) ─────────
# The window is everything since the last daily that went out, so on a morning after one or more
# that were not approved it is longer than a day: "since yesterday" would be untrue.
def since_words(window_start, window_end, brand: dict) -> str:
    """'yesterday' (a day or so), 'Friday' (within the week), 'Nov 2' (longer). PURE."""
    if window_start is None or window_end is None:
        return "yesterday"
    if window_end - window_start <= timedelta(hours=30):
        return "yesterday"
    start = local_time(window_start, brand)
    if window_end - window_start < timedelta(days=6):
        return f"{start:%A}"
    return _day(start)


def weekly_words(local_end) -> str:
    """Where the standing picture comes from. On Monday the weekly is built minutes after the
    daily, so it is today's, not 'Monday'. PURE."""
    if local_end is not None and local_end.weekday() == 0:
        return "Where every site stands, and why, comes in today's weekly review."
    return "Where every site stands, and why, comes in the weekly review on Monday."


STILL_OPEN_MAX = 3


def _first_sentence(text: str) -> str:
    t = " ".join((text or "").split())
    for stop in (". ", "? ", "! "):
        i = t.find(stop)
        if 0 < i:
            return t[: i + 1]
    return t if not t or t[-1] in ".?!" else t + "."


_VERB = re.compile(r"This site (is|has|uses|allows|runs|shows|serves|accepts|offers|lets|sends|returns|reveals|"
                   r"answers|loads|lists|exposes|redirects|supports) (.*)$", re.S)


_THIS_SITE = re.compile(r"\b([Tt])his site('s)?\b")


def still_who(sites) -> tuple:
    """The sites, named (round 5 and 5b: one sentence naming the sites): up to three by name,
    plain names before deeper ones and addresses; past three, 'and N other sites'. PURE."""
    s = sorted(set(sites or []), key=lambda x: (x.count("."), x))
    if len(s) <= 3:
        return where_words(sorted(s)), len(s)
    return f"{s[0]}, {s[1]}, {s[2]} and {_n(len(s) - 3)} other sites", len(s)


def _plural(verb: str) -> str:
    return {"is": "are", "has": "have"}.get(verb, verb[:-1] if verb.endswith("s") else verb)


def still_line(item: dict, plain: dict | None = None) -> str:
    """One sentence for an open problem that is not today's news, naming where it is, in the
    saved plain words (4u, 'the daily email's words come in line with the panel's) when the
    finding has them, else the alerter's own plain title. PURE."""
    plain = plain or {}
    who, n = still_who(item.get("sites") or [])
    # among the item's findings, prefer words that start from the site ("This site is ...")
    said = [_first_sentence(plain[f]) for f in item.get("finding_ids", []) if plain.get(f)]
    what = next((w for w in said if _VERB.match(w) or w.startswith("This site's ")), said[0] if said else "")
    if not what:
        t = (item.get("title") or "").strip().rstrip(".")
        return f"{t} ({'on ' if n else ''}{who})." if who else f"{t}."
    m = _VERB.match(what)
    if m:
        verb = m.group(1) if n == 1 else _plural(m.group(1))
        return f"{who} {verb} {m.group(2)}"           # a site name keeps its own case
    if what.startswith("This site's "):
        rest = what[len("This site's "):]
        return f"{who}'s {rest}" if n == 1 else f"On {who}, the {rest}"
    # "this site" elsewhere in the sentence (review, push-424): one site is named in its place;
    # several become "each of these sites" (it keeps the singular verb), named after the sentence
    if who and _THIS_SITE.search(what):
        if n == 1:
            return _THIS_SITE.sub(lambda m: who + (m.group(2) or ""), what)
        each = _THIS_SITE.sub(lambda m: ("Each" if m.group(1) == "T" else "each") + (" site's" if m.group(2) else " of these sites"), what)
        return f"{each[:-1]} ({who})."
    return f"{what[:-1]} (on {who})." if who else what


# ── the Still open cards (Howie 2026-11-11 07:27: "It is so poorly designed ... make this
# entire thing look better"; 07:37 on the mock: "I love it. Let's build this.") ─────────────
# One card per open problem: how many sites, the grade, since when, a title, one sentence of
# what it is, the sites, the fix. The words are the ones the rest of the email already uses
# (digest_words: title, why, fix); a problem with no booked words gets its saved plain sentence
# (4u) for "what it is". Two card titles are said here because their scanner titles are jargon
# and their words are not booked: the Slack and weekly tests pin them as unbooked, so this
# table is for the card alone.
STILL_CARD_TITLES = (
    (re.compile(r"^DNS missing SPF record"), ("Nothing stops email that pretends to be from this site",
                                              "Nothing stops email that pretends to be from these sites")),
    (re.compile(r"^DNS missing DMARC record"), ("Forged email in this site's name isn't rejected",
                                                "Forged email in these sites' names isn't rejected")),
)

def still_what(item: dict, plain: dict | None = None) -> str:
    """One sentence of what the problem is, with no site named (the card lists them): the
    booked why when there is one, else the saved plain sentence, said for one site or for
    each of several. '' when neither exists. PURE."""
    if item.get("body"):
        return item["body"]
    plain = plain or {}
    said = [_first_sentence(plain[f]) for f in item.get("finding_ids", []) if plain.get(f)]
    what = next((w for w in said if _VERB.match(w) or w.startswith("This site's ")), said[0] if said else "")
    if not what or len(item.get("sites") or []) <= 1:
        return what
    return _THIS_SITE.sub(lambda m: ("Each" if m.group(1) == "T" else "each")
                          + (" site's" if m.group(2) else " of these sites"), what)


def still_card(item: dict, plain: dict | None = None) -> dict:
    """The card's facts for one open problem. PURE."""
    sites = sorted(set(item.get("sites") or []), key=lambda x: (is_address(x), x.count("."), x))
    n = len(sites)
    addresses = bool(sites) and all(is_address(x) for x in sites)       # IPv4 or IPv6 (review 428)
    title = item.get("title") or ""
    if not item.get("family"):
        for rx, (one, many) in STILL_CARD_TITLES:
            if rx.match(title):
                title = one if n <= 1 else many
                break
    return {
        "title": title.strip().rstrip("."), "what": still_what(item, plain), "sites": sites,
        "count": n, "unit": ("server" if addresses else "site") + ("" if n == 1 else "s"),
        "note": ("" if not addresses else "This server has no name, only an address." if n == 1
                 else "These servers have no name, only an address."),
        "since": item.get("since"), "do": item.get("do") or "",
        "fix_label": fix_label(item).rstrip(":") if item.get("do") else "",
    }


# ── sites: from the evidence (KB 12 job 4, push B) ────────────────────────────
# Howie, 2026-10-24 21:44: "it's the same damn box it's the same site." Ruled 2026-10-25
# 08:46 (D1): a www name and its plain name are one site only on evidence seen on both
# names (public.site_members, read through the v_site_of view, migration 20261025b) —
# never because of what the names look like. run_alerter loads the map once per run with
# set_site_map(); every site_of() call below reads it.
_SITE_MAP: dict | None = None


def set_site_map(rows) -> None:
    """Rows of SQL_SITE_MAP: (asset_id, site_asset_id) for each name the evidence puts on
    another name's site. None — the read failed, or migration B isn't applied yet — keeps
    the old name rule, so a failed read never un-merges a site."""
    global _SITE_MAP
    _SITE_MAP = None if rows is None else {str(a).strip(): str(s).strip() for a, s in rows}


def site_of(asset_id: str, names) -> str:
    """The site a host belongs to, when that site is also a live asset in `names`.
    With the evidence loaded: www.example.com -> example.com only if site_members says
    they are one site; the three Unimac www.<sub> names (wildcard DNS, job 4 D5) stay
    themselves. Without it (set_site_map(None), tests, a failed read): the old name rule,
    'www.example.com' -> 'example.com' when the plain name is also a live asset."""
    a = (asset_id or "").strip()
    if _SITE_MAP is not None:
        s = _SITE_MAP.get(a)
        return s if s and s in names else a
    if a.lower().startswith("www.") and a[4:] in names:
        return a[4:]
    return a


def band_of(rating: str | None, ever_found: bool) -> str:
    r = (rating or "").upper()
    if r == "CRITICAL":
        return "critical"
    if r == "HIGH":
        return "high"
    if r == "MODERATE-HIGH":
        return "modhigh"
    if r == "MODERATE":
        return "moderate"
    if r in ("LOW", "INFO"):
        return "low"
    return "clear" if ever_found else "unscanned"


def site_bands(rows) -> tuple[dict, dict]:
    """Rows of SQL_SITE_RATINGS: (asset_id, rating_now, ever_found, rating_then).
    Returns ({site: band now}, {site: band then}); a site takes the worst of its hosts.
    'then' is rebuilt from findings at the window's start (rating = worst open finding,
    job 3m), with the same band words."""
    rows = list(rows or [])
    names = {r[0] for r in rows}
    now: dict = {}
    then: dict = {}
    for aid, rating, ever, before in rows:
        s = site_of(aid, names)
        b_now = band_of(rating, bool(ever))
        b_then = band_of(before, bool(ever))
        if s not in now or BAND_RANK[b_now] < BAND_RANK[now[s]]:
            now[s] = b_now
        if s not in then or BAND_RANK[b_then] < BAND_RANK[then[s]]:
            then[s] = b_then
    return now, then


def band_counts(bands: dict) -> dict:
    out = {k: 0 for k, *_r in BANDS}
    for b in bands.values():
        out[b] = out.get(b, 0) + 1
    return out


RATED = ("critical", "high", "modhigh", "moderate", "low")


def site_moves(now_b: dict, then_b: dict) -> list[tuple[str, str, list]]:
    """[(band then, band now, [sites])] for every rated site whose band changed, riskier
    moves first. A site that had no rating before is new, not a move."""
    moves: dict = {}
    for s_, b in now_b.items():
        a = then_b.get(s_)
        if a is None or a == b or a not in RATED or b not in RATED + ("clear",):
            continue
        moves.setdefault((a, b), []).append(s_)
    out = [(a, b, sorted(v)) for (a, b), v in moves.items()]
    out.sort(key=lambda t: (BAND_RANK[t[1]] > BAND_RANK[t[0]], -len(t[2]), BAND_RANK[t[1]]))
    return out


def change_words(now_counts: dict, then_counts: dict, now_b=None, then_b=None,
                 since: str = "yesterday") -> str:
    """'Since yesterday, 2 sites got riskier (Moderate to Moderate-high).' or 'No site's
    risk level changed since yesterday.' Said by site, not by tally: "moderate 18 to 16"
    left Howie asking whether sites got worse, better, or went dark (10-22)."""
    if now_b is None or then_b is None:
        diffs = [k for k in RATED if then_counts.get(k, 0) != now_counts.get(k, 0)]
        return f"No site's risk level changed since {since}." if not diffs else ""
    mv = site_moves(now_b, then_b)
    if not mv:
        return f"No site's risk level changed since {since}."
    parts = []
    for a, b, sites in mv:
        n = len(sites)
        verb = "got riskier" if BAND_RANK[b] < BAND_RANK[a] else "got safer"
        who = sites[0] if n == 1 else f"{_n(n)} sites"
        parts.append(f"{who} {verb} ({BAND_TITLE[a]} to {BAND_TITLE[b]})")
    return f"Since {since}, " + "; ".join(parts) + "."


def counts_words(counts: dict) -> str:
    """'4 critical, 13 high, 28 moderate, 2 low, 4 not scanned yet' (zeros left out)."""
    parts = [f"{counts[k]} {w}" for k, w, *_r in BANDS if counts.get(k)]
    return ", ".join(parts) if parts else "none"


# ── findings, grouped by problem ──────────────────────────────────────────────
_TAIL = re.compile(r"\s*\((?:\d+ reports?|\d+ rows merged)\)\s*$", re.I)


def problem_key(title: str | None) -> str:
    t = unescape(title or "").strip()
    return _TAIL.sub("", t).lower()


SOURCE_WORDS = {
    "advisory_watch": "daily advisory check",
    "commandsentry_heavy": "deep scan", "commandsentry_medium": "medium scan",
    "commandsentry_light": "quick scan",
}


def source_words(source: str | None) -> str:
    s = (source or "").strip().lower()
    if s in SOURCE_WORDS:
        return SOURCE_WORDS[s]
    for tail, words in (("heavy", "deep scan"), ("medium", "medium scan"), ("light", "quick scan")):
        if s.endswith(tail):
            return words
    return s.replace("_", " ") or "a scan"


def first_step(remediation: str | None, limit: int = 200) -> str:
    """The first concrete step of a finding's remediation text, as one sentence."""
    t = unescape(remediation or "").strip()
    if not t:
        return ""
    t = t.split("\n", 1)[0].strip()
    t = re.sub(r"^\s*(?:\d+[.)]|[-*•])\s*", "", t)
    # a sentence ends at . ! ? followed by a capital (or the end): "vs. prevention" goes on
    # (or the next numbered step: "… the console. 2. Switch it")
    m = re.match(r"(.+?[.!?])(?=\s+(?:[A-Z(\"']|\d+[.)]\s)|$)", t)
    if m and len(m.group(1)) >= 20:
        t = m.group(1)
    if len(t) > limit:
        t = t[: limit - 1].rsplit(" ", 1)[0] + "…"
    return t


WHO_WORDS = {"it": "your IT team", "wordpress": "the company that runs your WordPress sites"}


def fix_label(item: dict, kinds=("finding", "cert", "enforcement")) -> str:
    """'The fix, for your IT team:' — or 'First step, for your IT team:' when the line is the
    scanner's own first step (`do_raw`), which is often preparation, not the change itself
    (3l, Howie 2026-11-03 12:07, W3: it must never pretend to be the whole fix). PURE."""
    who = WHO_WORDS.get(item.get("who") or "", "")
    head = "First step" if item.get("do_raw") else "The fix"
    return f"{head}, for {who}:" if who and item.get("kind") in kinds else f"{head}:"


def group_problems(rows, names, prev_deep=None, hints=None, window_start=None, tag="",
                   details=None, own=None):
    """Finding rows (finding_id, asset_id, title, severity, status, source, ts) ->
    [item], one per problem, worst first, each in digest_words' plain words: what we found
    (title), what it means (body), the fix (do) and who does it (who). Grouped by family, so
    every advisory about one WordPress plugin is one item. `details` {finding_id:
    (description, [cve])} lets a plugin advisory be judged: one whose affected range excludes
    the version we saw is dropped (10-22: four of five Slider Revolution advisories did not
    cover 6.7.58), and the ones that apply say what an attacker could do. "Version not
    shown" rows are not passed here at all. `own` {finding_id: (what, fix)} holds the
    findings the scanner worded itself (run_alerter.own_words): a problem whose findings
    all carry the same own words says those, not the family's (Howie 2026-11-12 18:40: "b")."""
    prev_deep = prev_deep or {}
    hints = hints or {}
    details = details or {}
    own = own or {}
    groups: dict = {}
    for r in rows or []:
        fid, aid, title, sev = r[0], r[1], r[2], (r[3] or "").upper()
        src = r[5] if len(r) > 5 else None
        adv = None
        if dw_words.plugin_of(title):
            desc, cves = details.get(fid, ("", []))
            adv = dw_words.advisory(title, desc)
            if adv["applies"] is False:
                continue          # its own range excludes the version we saw
            adv["cves"] = sorted(set(adv["cves"]) | set(cves or []))
        g = groups.setdefault(dw_words.family_key(title), {
            "severity": sev, "raw": unescape(title or "").strip(), "sites": set(),
            "assets": set(), "finding_ids": [], "sources": set(), "tag": tag, "advs": [],
        })
        if SEV_ORDER.get(sev, 9) < SEV_ORDER.get(g["severity"], 9):
            g["severity"] = sev
        g["sites"].add(site_of(aid, names))
        g["assets"].add(aid)
        g["finding_ids"].append(fid)
        g["sources"].add(src)
        if adv is not None:
            adv["site"] = site_of(aid, names)
            g["advs"].append(adv)
    items = []
    for g in groups.values():
        w = dw_words.words(g["raw"], len(g["sites"]))
        note = ""
        if any(source_words(s) == "deep scan" for s in g["sources"]) and window_start is not None:
            gaps = []
            for a in g["assets"]:
                if a not in prev_deep:
                    continue  # unknown: say nothing rather than guess
                p = prev_deep[a]
                if p is None:
                    gaps.append(None)
                elif window_start - p >= timedelta(days=DEEP_SCAN_GAP_DAYS):
                    gaps.append(p)
            if gaps:
                note = ("New because this was its first deep scan ever." if None in gaps else
                        f"New because this was its first deep scan since {_day(min(gaps))}; "
                        f"it may have been there a while.")
        body, do, forward = w["why"], w["do"], ""
        do_raw = False            # True: the fix is the scanner's own first step, not plain words
        if g["advs"]:
            body, do, forward = _plugin_words(g["advs"], sorted(g["sites"]), dw_words.plugin_of(g["raw"]))
        else:
            said = {own.get(f) for f in g["finding_ids"]}
            if len(said) == 1 and None not in said:
                body, do = said.pop()         # the finding's own two sentences, as written
        if not do:
            steps = {first_step(hints.get(f, "")) for f in g["finding_ids"]}
            if len(steps) == 1:
                do = steps.pop()
                do_raw = bool(do)
        items.append({
            "kind": "finding", "severity": g["severity"], "title": w["title"], "family": w["key"],
            "body": body, "sites": sorted(g["sites"]), "finding_ids": g["finding_ids"],
            "why": note, "do": do, "do_raw": do_raw, "who": w.get("who", "it"), "forward": forward,
            "tag": g["tag"], "fixed_words": w["fixed"],
            "headline": w.get("headline", "").replace("{where}", where_words(sorted(g["sites"]))),
        })
    items.sort(key=lambda i: (SEV_ORDER.get(i["severity"], 9), -len(i["sites"]), i["title"]))
    return items


# 3w: the booked words (Howie 2026-10-30 11:58, "Perfect, book it"), as one sentence with
# the hosts after "on": "Google Cloud Armor, Google's web firewall, is blocking our probes on
# uat and bitec. That's good news: it's switched on and doing its job." Keyed by the product
# the classifier confirmed; only Cloud Armor is named this way today.
GUARD_WORDS = {
    "Google Cloud Armor": {
        "what": "Google Cloud Armor, Google's web firewall, is blocking our probes",
        "why": "That's good news: it's switched on and doing its job.",
    },
}


def where_words(sites: list) -> str:
    """'pm.unimacgraphics.com' / 'bitec and highcom (prodexlabs.com)' / 'five sites' — short
    enough for a headline."""
    if len(sites) == 1:
        return sites[0]
    if len(sites) > 3:
        return f"{_n(len(sites))} sites"
    doms = {".".join(x.split(".")[-2:]) for x in sites}
    if len(doms) == 1 and all(x.count(".") >= 2 for x in sites):
        d = doms.pop()
        short = [x[: -(len(d) + 1)] for x in sites]
        return (" and ".join(short) if len(short) == 2 else f"{short[0]}, {short[1]} and {short[2]}") + f" ({d})"
    return " and ".join(sites) if len(sites) == 2 else f"{sites[0]}, {sites[1]} and {sites[2]}"


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def _plugin_words(advs: list, sites: list, plugin: dict) -> tuple[str, str, str]:
    """(what it means, the fix, a paragraph to forward) for one WordPress plugin's advisories
    that apply. The fix is the newest fixed version any of them names, or removal when one
    has no fix at all."""
    name = plugin["name"]
    risks = []
    for a in advs:
        if a["risk"] and a["risk"] not in risks:
            risks.append(a["risk"])
    fixes = sorted({a["fixed_in"] for a in advs if a["fixed_in"]}, key=_vkey)
    unfixed = any(a["fixed_in"] is None for a in advs)
    cves = sorted({c for a in advs for c in a["cves"]})
    seen = sorted({a["seen"] for a in advs if a["seen"]}, key=_vkey)
    body = (" ".join(risks[:2]) if risks else
            "It has a published security flaw, and nobody is fixing it: there is no patched version." if unfixed else
            "It has a published security flaw, and a fixed version exists.")
    if unfixed:
        do = f"Replace {name} with a maintained plugin, or remove it. No update is coming."
    else:
        do = f"Update {name} to version {fixes[-1]} or later."
    where = ", ".join(sites)
    ver = f" (version {' / '.join(seen)})" if seen else ""
    forward = (f"Our security scanning found {name}{ver} on {where}. It has a published security flaw"
               + (f" ({', '.join(cves)})" if cves else "") + ". "
               + (risks[0] + " " if risks else "")
               + ("There is no fixed version: please remove the plugin or replace it with a maintained one."
                  if unfixed else f"Please update {name} to {fixes[-1]} or later and let us know when it's done."))
    return body, do, forward


def cert_expiry(row) -> datetime | None:
    """SQL_CERTS_EXPIRING row (asset_id, title, last_observed_at[, not_after]) -> when it
    expires. The certificate's own end date when the deep scan recorded it ('2026-10-26
    17:53', UTC); otherwise the '(N)' whole days the TLS check wrote, counted from when it
    looked — which can land a day early (pm.unimacgraphics.com: "(9)" on Oct 16 read as
    Sunday; the certificate ends Monday 1:53 PM)."""
    if len(row) > 3 and row[3]:
        try:
            return datetime.strptime(str(row[3]).strip()[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    m = re.search(r"\((\d+)\)\s*$", (row[1] or "") if len(row) > 1 else "")
    if not m or len(row) < 3 or row[2] is None:
        return None
    return row[2] + timedelta(days=int(m.group(1)))


def cert_days_left(row, now: datetime) -> int | None:
    """Whole days left at `now` (negative: already expired)."""
    exp = cert_expiry(row)
    return None if exp is None else (exp - now).days


def _utc(text) -> datetime | None:
    """testssl's '2027-02-03 18:09' (UTC), or None."""
    try:
        return datetime.strptime(str(text or "").strip()[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def by_certificate(rows, now: datetime, brand: dict, names) -> list:
    """SQL_CERTS_EXPIRING rows (asset_id, title, last_observed_at, not_after, not_before, name,
    fingerprint) -> one entry per CERTIFICATE, soonest first: {'key', 'name', 'hosts', 'left',
    'exp' (local), 'by_hand'}. One certificate on eight hosts is one renewal, not eight. A row
    without a fingerprint (the deep scan's record is gone) stands for itself. PURE."""
    out: dict = {}
    for r in rows or []:
        exp = cert_expiry(r)
        if exp is None:
            continue
        name, fp = (r[5] if len(r) > 5 else None), (r[6] if len(r) > 6 else None)
        key = fp or f"{r[0]}|{exp:%Y-%m-%d}"
        start = _utc(r[4]) if len(r) > 4 else None
        g = out.setdefault(key, {"key": key, "name": name or "", "hosts": set(), "exp_utc": exp,
                                 "by_hand": bool(start and (exp - start).days > CERT_AUTOMATIC_DAYS)})
        g["hosts"].add(site_of(r[0], names))
        g["exp_utc"] = min(g["exp_utc"], exp)
    for g in out.values():
        g["left"] = (g["exp_utc"] - now).days
        g["exp"] = local_time(g["exp_utc"], brand)
        g["hosts"] = sorted(g["hosts"], key=lambda h: (is_address(h), h))     # names, then addresses
    return sorted(out.values(), key=lambda g: (g["exp_utc"], g["name"], g["key"]))


def cert_hosts_words(cert: dict) -> str:
    """'api, test and www, and the addresses 24.38.70.14 and 24.157.51.86' — under a wildcard
    certificate's own name the shared ending is said once, by the name. PURE."""
    tail = cert["name"][1:] if cert["name"].startswith("*.") else ""
    named = [h[:-len(tail)] if tail and h.endswith(tail) else h for h in cert["hosts"] if not is_address(h)]
    addrs = [h for h in cert["hosts"] if is_address(h)]
    return ", and ".join(x for x in (
        _and(named), (f"the address{'es' if len(addrs) != 1 else ''} " + _and(addrs)) if addrs else "") if x)


def cert_heads_up(certs: list, told) -> tuple:
    """(one This-week card or None, [told records]): the certificates renewed by hand that end in
    CERT_DAYS+1 to CERT_HEADS_UP_DAYS days, each said once. `told` None = no record = said. PURE."""
    due = [c for c in certs if c["by_hand"] and CERT_DAYS < c["left"] <= CERT_HEADS_UP_DAYS
           and told_rule.cert_key(c["key"]) not in (told or {})]
    if not due:
        return None, []
    n, hosts = len(due), sorted({h for c in due for h in c["hosts"]})
    first = due[0]["exp"]
    same_day = all(c["exp"].date() == first.date() for c in due)
    day = f"{first:%A}, {_day(first)}"
    label = [c["name"] or c["hosts"][0] for c in due]
    title = (f"The {label[0]} certificate expires {day}" if n == 1 else
             f"{_n(n).capitalize()} certificates expire {day}" if same_day else
             f"{_n(n).capitalize()} certificates expire soon, the first on {day}")
    return ({"kind": "cert", "severity": "MODERATE", "title": title,
             "body": (f"{'It covers' if n == 1 else 'Between them they cover'} {len(hosts)} "
                      f"host{'s' if len(hosts) != 1 else ''}. After that, anyone who connects gets a security "
                      f"warning first. Certificates like {'this' if n == 1 else 'these'} are usually renewed by "
                      f"hand, and a month is plenty of time, which is how they get missed."),
             "lines": [f"{l}: {cert_hosts_words(c)}" + ("" if same_day else f" (expires {_day(c['exp'])})")
                       for l, c in zip(label, due)],
             "sites": hosts, "who": "it", "why": "", "tag": "",
             "do": (f"Renew {'it' if n == 1 else 'them'} before then, and install the new "
                    f"one{'' if n == 1 else 's'} on every host listed."),
             "headline": f"renew {'the ' + label[0] + ' certificate' if n == 1 else _n(n) + ' certificates'} "
                         f"before {_day(first)}"},
            [(told_rule.cert_key(c["key"]), "MODERATE", "daily") for c in due])


def deny_words(denies) -> str:
    """'HTTP 403 x3' — the shape of the deny pages nobody recognized."""
    by: dict = {}
    for d in denies or []:
        if isinstance(d, dict):
            by[d.get("status")] = by.get(d.get("status"), 0) + 1
    return "; ".join(f"HTTP {k}" + (f" x{n}" if n > 1 else "") for k, n in sorted(by.items(), key=lambda kv: str(kv[0]))) or "no page captured"


# ── the model ─────────────────────────────────────────────────────────────────
def _dedupe(rows, seen: set) -> list:
    out = []
    for r in rows or []:
        if r[0] in seen:
            continue
        seen.add(r[0])
        out.append(r)
    return out


# ── KB 12 job 3t, as changed by job 4x: a host that stopped answering, said once ─────
# D5 (Howie, 2026-10-26 07:16: "The daily email gets a line when the host stops responding. It
# continues for ... 7 days, and then it's gone") is SUPERSEDED by job 4x (Howie, 2026-11-05
# 07:29: "We need to kill this repetitiveness"; test.commandcommcentral.com was in 5 of 7
# dailies). A silent host is said once, under This week, with what to do about it; again only
# when what is known changes or after 30 days (told.decide_quiet). Rows come from
# public.v_asset_reachability (migration 20261026a), the view the portal's banner reads:
#   (asset_id, last_answer_at, reason, notice_since, leaves_on)
def not_responding_body(n: int) -> str:
    """What the reader can do about it (Howie 2026-11-05: an email should say what to do)."""
    # 11-05 09:2x: test.commandcommcentral.com was not retired; its name had moved to an address
    # where nothing answers (Sentry's own discovery history). So the ask covers both cases.
    if n == 1:
        return ("Sentry has had no answer from it for more than a day. If this machine is retired, "
                "ask your IT team to remove its name; if it is still in use, ask them to check it. "
                "Sentry mentions it once; it drops off the portal on its own unless it answers again.")
    return ("Sentry has had no answer from these for more than a day. If any of these machines is "
            "retired, ask your IT team to remove its name; if it is still in use, ask them to check "
            "it. Sentry mentions each once; each drops off the portal on its own unless it answers again.")


NOT_RESPONDING_BODY = not_responding_body(2)      # the name job 3t's callers and tests import
REASON_WORDS = {
    "name_gone": "Its name no longer exists on the internet.",
    "no_answer": "Its name still points to an address, but nothing answers there.",
    "never_answered": "Sentry has never had an answer from it.",
}


def checks_stopped_item(reach_checks, brand):
    """Plan v1.2 ("Sentry itself says when the checks have stopped"): `reach_checks` is the
    view's (checks_fresh, newest check) row. When the checks are stale, the view flags nobody
    and the writer removes nobody, so the daily says why instead of going quiet. None when the
    checks are fresh or could not be read. PURE."""
    if not reach_checks or reach_checks[0] is not False:
        return None
    newest = reach_checks[1] if len(reach_checks) > 1 else None
    when = (f"The last one ran {_day(local_time(newest, brand))}, {_clock(local_time(newest, brand))}. "
            if newest is not None else "They have not run yet. ")
    return {
        "kind": "coverage", "severity": "",
        "title": "Sentry's reachability checks have stopped",
        "body": ("A gap in our own checking, not a problem found on any host. " + when
                 + "Until they run again, no host is marked not responding and none leaves the portal."),
        "lines": [], "note": "", "sites": [], "why": "", "do": "", "tag": "",
    }


# 3l, 2026-11-03 (Howie 12:00 W1, 12:06 W2): a host Sentry knows only by its address has no
# name, so "Its name still points to an address" is wrong for it.
ADDRESS_REASON_WORDS = {
    "no_answer": "Nothing answers at this address.",
    "never_answered": "Sentry has never had an answer from this address.",
}


def is_address(aid: str | None) -> bool:
    """True for a bare IP address (v4 or v6). PURE."""
    try:
        ipaddress.ip_address((aid or "").strip())
        return True
    except ValueError:
        return False


def is_stock_name(reverse_name: str | None, address: str) -> bool:
    """True when a reverse-lookup name is the provider's stock name built from the address
    itself ('6.65.119.52.naturalwireless.com' for 52.119.65.6, '189d3346.cst.lightpath.net'
    for 24.157.51.70, 'c-24-157-51-70.example.net'), or when there is none: either way it is
    not a name anyone gave the machine. 'mail.commandweb.com' is a real name. PURE."""
    p = (reverse_name or "").strip().lower().rstrip(".")
    if not p:
        return True
    try:
        a = ipaddress.ip_address(address.strip())
    except ValueError:
        return False
    tokens = re.split(r"[.\-]", p)
    if a.version == 4:
        octets = [str(int(o)) for o in str(a).split(".")]
        for seq in (octets, octets[::-1]):
            for i in range(len(tokens) - 3):
                if [t.lstrip("0") or "0" for t in tokens[i:i + 4]] == seq:
                    return True
        hexed = "".join(f"{int(o):02x}" for o in octets)
        return any(hexed in t for t in tokens)
    flat = a.exploded.replace(":", "")
    return flat in p.replace(".", "").replace("-", "") or flat[::-1] in p.replace(".", "")


def network_words(org: str | None) -> str:
    """'Natural Wireless, LLC' -> 'Natural Wireless'; 'Cablevision Systems Corp.' ->
    'Cablevision Systems'. PURE."""
    o = (org or "").strip()
    o = re.sub(r",?\s+(?:L\.?L\.?C\.?|Inc\.?|Incorporated|Corp\.?|Corporation|Ltd\.?|Limited|Co\.?)$", "",
               o, flags=re.I)
    return o.strip(" ,")


def fold_quiet(rows, where) -> list:
    """SQL_NOT_RESPONDING rows -> [(row, label, is_address)], one per machine. PURE.

    `where` is SQL_QUIET_WHERE's map {asset_id: {"addresses", "names", "network",
    "reverse_name"}}, or None when it was not read (then every host keeps its own line and no
    claim is made about names). W1 (Howie 12:00): a silent name whose recorded address is
    itself a silent host is ONE line, name first — 'test.commandcommcentral.com
    (52.119.65.6)' — and the address's own line goes. They fold only when discovery recorded
    the name pointing to that address. W2 (12:06): a lone silent address says what is known:
    the name(s) of ours that point to it, else a real reverse-lookup name, else whose network
    it is on and that none of our names point there."""
    rows = list(rows or [])
    if where is None:
        return [(r, r[0], is_address(r[0])) for r in rows]
    quiet = {r[0] for r in rows}
    folded, under_a_name = {}, set()
    for r in rows:
        aid = r[0]
        if is_address(aid):
            continue
        addrs = [a for a in ((where.get(aid) or {}).get("addresses") or [])
                 if a in quiet and is_address(a)]
        if addrs:
            folded[aid] = addrs
            under_a_name.update(addrs)
    out = []
    for r in rows:
        aid = r[0]
        if aid in folded:
            out.append((r, f"{aid} ({', '.join(folded[aid])})", False))
            continue
        if aid in under_a_name:
            continue                                   # said once, under its name
        if not is_address(aid):
            out.append((r, aid, False))
            continue
        w = where.get(aid) or {}
        names = [n for n in (w.get("names") or []) if n and n != aid]
        if names:
            shown = ", ".join(names[:3]) + (" and others" if len(names) > 3 else "")
            note = f"{shown} point{'s' if len(names) == 1 else ''} here"
        elif w.get("reverse_name") and not is_stock_name(w["reverse_name"], aid):
            note = f"listed as {w['reverse_name'].strip().rstrip('.')}"
        elif network_words(w.get("network")):
            note = f"on {network_words(w.get('network'))}'s network; none of our names point here"
        else:
            note = "none of our names point here"
        out.append((r, f"{aid} ({note})", True))
    return out


def not_responding_line(row, brand, label: str | None = None, address: bool | None = None) -> str:
    """'valorep.prodexlabs.com: no answer since Oct 22, 2:25 PM. Its name no longer exists on
    the internet. Leaves the portal on Nov 2.' — `label` (fold_quiet) replaces the bare id at
    the front; an address gets ADDRESS_REASON_WORDS. PURE."""
    aid, last_answer, reason, _notice, leaves_on = row[:5]
    head_name = label or aid
    if address is None:
        address = is_address(aid)
    if last_answer is not None:
        t = local_time(last_answer, brand)
        head = f"{head_name}: no answer since {_day(t)}, {_clock(t)}."
    else:
        head = f"{head_name}: no answer from Sentry's checks."
    words = (ADDRESS_REASON_WORDS if address else REASON_WORDS).get(reason or "", "")
    tail = f" Leaves the portal on {_day(local_time(leaves_on, brand))}." if leaves_on is not None else ""
    return head + (f" {words}" if words else "") + tail


def build_model(*, window_start, window_end, new_findings, confirmed, regressed,
                high_risk, new_assets, dark_assets, stale_assets, canary_violations,
                baseline, came_back=None, fixed=None, enforcement_flips=None,
                unrecognized_pages=None, sites=None, certs=None, prev_deep=None,
                hints=None, brand=None, stale_words=None, stale_intro="",
                stale_note="", details=None, told=None, not_responding=None,
                reach_checks=None, quiet_where=None, gaps_to_approver=False,
                port_notices=None, own=None, plain=None, open_before=None) -> dict:
    """Everything the two renderers need, decided once. PURE.

    `open_before` [(asset_id, title)]: what was already open on these hosts when the window
    began; a minor problem that was there then is not news now, whatever id it was filed under.
    `plain` {finding_id: plain_what}: the portal's plain sentence, for a minor finding the words
    table does not cover.

    Job 3s ("say it once"): `told` is the record of what was told ({finding_id: row});
    None = no record (table missing or unreadable) = today's email, unfiltered. With a
    record, a problem is listed only when it is NEW, got WORSE or CAME BACK; anything told
    before and unchanged waits for the weekly ("Still open, no change", or its reminder).
    `told_full` lists the findings behind every problem card shown, for run_alerter to
    record after the send.

    Job 4x (Howie 2026-11-05 07:29: "We're not telling people that our own product isn't
    working right"): with `gaps_to_approver` (an approver is set), Sentry's own gaps (lost
    sight of hosts, the reachability checks stopped, the inventory tripwire) go to
    model["ours"], for the approver's strip only: never in `do`, the subject, the headline or
    either rendering. Without an approver they stay as they were, so a gap is never lost."""
    brand = brand or dict(DEFAULT_BRAND)
    came_back = came_back or []
    fixed = fixed or []
    enforcement_flips = enforcement_flips or []
    unrecognized_pages = unrecognized_pages or []
    site_rows = list(sites or [])
    names = {r[0] for r in site_rows} | {r[1] for r in (new_findings or [])} | \
            {r[1] for r in (regressed or [])} | {r[1] for r in (confirmed or [])} | \
            {r[1] for r in fixed}
    # names drives www. folding only; a host missing from site_rows folds the same way.

    seen: set = set()
    changed = _dedupe(list(regressed or []), seen)          # came back first: their tag wins
    created = _dedupe(list(new_findings or []), seen)
    reconfirmed = _dedupe(list(confirmed or []), seen)

    # Only what is known (Howie, 10-22: "There are risks and there are things that are
    # known, that's all"): "Runs X, version not shown" is not listed, counted or mentioned.
    changed = [r for r in changed if not dw_words.is_guess(r[2])]
    created = [r for r in created if not dw_words.is_guess(r[2])]
    reconfirmed = [r for r in reconfirmed if not dw_words.is_guess(r[2])]

    def pick(rows, sevs):
        return [r for r in rows if (r[3] or "").upper() in sevs]

    member_sev = {r[0]: (r[3] or "").upper() for r in changed + created + reconfirmed}
    shown: list = []

    def rule(items, came_back_event=False):
        """Job 3s: keep NEW / WORSE / CAME BACK; drop what was told and has not changed (a
        reminder that is due belongs to the weekly). A REGRESSED event is a came-back by
        definition, even if no run saw the finding closed in between."""
        if told is None:
            shown.extend(items)
            return items
        keep = []
        for g in items:
            if came_back_event:
                verdict, reason = "full", "back"
            else:
                verdict, reason = told_rule.decide(g, told, window_end, member_sev, "serious")
            if verdict != "full" or reason == "due":
                continue
            if reason == "worse" or (reason == "back" and not g.get("tag")):
                g["tag"] = told_rule.tag_for(reason, g, told, "serious", _day)
            keep.append(g)
        shown.extend(keep)
        return keep

    do, ticket, done, ours = [], [], [], []
    gaps = ours if gaps_to_approver else do       # job 4x: Sentry's own gaps

    # Job 3t: a host that is not responding is said once in its own block below; it is not
    # also "lost sight of" (that block means a gap in OUR checking) or "stopped answering".
    not_responding = list(not_responding or [])
    quiet_ids = {r[0] for r in not_responding}
    stale_assets = [r for r in (stale_assets or []) if r[0] not in quiet_ids]
    dark_assets = [r for r in (dark_assets or []) if r[0] not in quiet_ids]

    # 1. our own coverage, first: a gap in our checking hides everything below it
    if stale_assets or canary_violations:
        lines = []
        for r in stale_assets or []:
            if stale_words:
                aid, seen_w, scan_w = stale_words(r)
                # notes 320/321: say which of the two checks is overdue, in words
                seen_w += ", overdue" if (len(r) > 5 and r[5]) else ""     # 4x: one bracket, not two
                scan_w += ", overdue" if (len(r) > 7 and (r[6] or r[7])) else ""
                lines.append(f"{aid}: {seen_w}; {scan_w}")
            else:
                lines.append(str(r[0]))
        for r in canary_violations or []:
            lines.append(f"{r[0]}: expected live and ours, filed as {r[1]} / {r[2]}")
        n = len(stale_assets or []) + len(canary_violations or [])
        body = stale_intro or "A gap in our own checking, not a problem found on these hosts."
        gaps.append({
            "kind": "coverage", "severity": "",
            "title": f"Sentry lost sight of {n} host{'s' if n != 1 else ''}",
            "body": body + " Until it closes, they get no new findings.",
            "lines": lines, "note": (f"Overdue means: {stale_note}." if stale_note else ""),
            "sites": [], "why": "", "do": "", "tag": "",
        })

    # 1b. job 3t: the reachability checks themselves stopped (then nobody is flagged, 1c is empty)
    checks_stopped = checks_stopped_item(reach_checks, brand)
    if checks_stopped:
        gaps.append(checks_stopped)

    # 1c. job 4x (supersedes D5): a host that stopped answering, said once, under This week
    # (appended to `ticket` below, after the findings). `told` None = no record = said, as
    # findings are.
    quiet_item, quiet_told = None, []
    if not_responding:
        # W1/W2 (2026-11-03): one line per machine; `quiet_where` None = not read = no fold
        lines = []
        for r, label, addr in fold_quiet(not_responding, quiet_where):
            reason = (r[2] or "").upper()
            if told is not None and told_rule.decide_quiet(r[0], reason, told, window_end)[0] != "full":
                continue
            lines.append(not_responding_line(r, brand, label, addr))
            quiet_told.append((told_rule.quiet_key(r[0]), reason, "daily"))
        n = len(lines)
        if n:
            quiet_item = {
                "kind": "not_responding", "severity": "",
                # the title stays job 3t's: the voice (digest_voice.PLAIN) and Slack key on it
                "title": f"{n} host{' is' if n == 1 else 's are'} not responding",
                "body": not_responding_body(n),
                "lines": lines,
                "note": "", "sites": [], "why": "", "do": "", "tag": "",
            }

    # 2. findings that need you today
    do += rule(group_problems(pick(changed, DO_TODAY_SEVERITIES), names, prev_deep, hints,
                              window_start, tag="Came back after being fixed", details=details, own=own), True)
    do += rule(group_problems(pick(created, DO_TODAY_SEVERITIES), names, prev_deep, hints,
                              window_start, details=details, own=own))

    # 3. a web firewall that stopped blocking — said once, for all its sites, and not at
    # all for a site whose firewall finding is already on the list (the 10-22 Prodex test
    # send said "not blocking" three times about two sites).
    on_list = {x for i in do if str(i.get("family", "")).startswith("waf") for x in i.get("sites", [])}
    stopped_rows = {}
    for r in enforcement_flips:
        if not r[4] and site_of(r[0], names) not in on_list:
            stopped_rows.setdefault(site_of(r[0], names), r)
    stopped = sorted(stopped_rows)
    if stopped:
        it = dw_words._it(len(stopped))

        def went(r):
            return (f"our harmless test attacks got through on {_day(r[3])}"
                    + (f"; the test before, {_day(r[6])}, was turned away" if r[6] is not None else ""))
        one = stopped_rows[stopped[0]]
        do.append({"kind": "enforcement", "severity": "HIGH",
                   "title": (f"The web firewall on {stopped[0]} stopped blocking" if len(stopped) == 1 else
                             f"Web firewalls stopped blocking on {_n(len(stopped))} sites"),
                   "body": ((went(one)[0].upper() + went(one)[1:] + ". ") if len(stopped) == 1 else "")
                           + "Either it was switched off or someone told it to just watch. (We measure "
                             "whether something turns our test attacks away; we don't name a product.)",
                   "lines": [] if len(stopped) == 1 else [f"{x}: {went(stopped_rows[x])}" for x in stopped],
                   "sites": stopped, "who": "it",
                   "do": f"Check that the firewall in front of {it['it']} is on and set to block.",
                   "why": "", "tag": "", "family": "waf-stopped",
                   "headline": f"check the web firewall in front of {where_words(stopped)} is on and blocking"})

    # 4. certificates about to expire — one item, however many (two near-identical cards
    # for ftp. and pm. on 10-22 read as the same thing twice), counted by certificate: one
    # certificate on eight hosts is one renewal
    all_certs = by_certificate(certs, window_end, brand, names)
    soon = [c for c in all_certs if c["left"] <= CERT_DAYS]
    if soon:
        def when(c):
            on = f"{c['exp']:%A}, {_day(c['exp'])}"
            return (f"expired {on}" if c["left"] < 0 else "expires today" if c["left"] == 0 else
                    f"expires {on} ({c['left']} day{'s' if c['left'] != 1 else ''})")

        def what(c):
            return c["hosts"][0] if len(c["hosts"]) == 1 else (c["name"] or c["hosts"][0])
        first = soon[0]
        if len(soon) == 1:
            title = f"Renew the certificate on {first['hosts'][0]}" if len(first["hosts"]) == 1 else \
                    f"Renew the {what(first)} certificate, on {len(first['hosts'])} hosts"
            body = (f"It {when(first)}. After that, every browser that visits gets a "
                    f"full-page security warning, which is a great way to lose a customer.")
            lines = [] if len(first["hosts"]) == 1 else [f"{what(first)}: {cert_hosts_words(first)}"]
        else:
            title = f"Renew {_n(len(soon))} certificates, the first by {first['exp']:%A}"
            body = ("After each one lapses, every browser that visits gets a full-page security "
                    "warning. They don't renew themselves out of guilt.")
            lines = [f"{what(c)}: {when(c)}" + (f", on {cert_hosts_words(c)}" if len(c["hosts"]) > 1 else "")
                     for c in soon]
        do.append({"kind": "cert", "severity": "HIGH" if first["left"] <= 3 else "MODERATE-HIGH",
                   "title": title, "body": body, "lines": lines, "who": "it",
                   "do": ("Install a renewed certificate before it lapses. If the same certificate covers other "
                          "servers (a *.yourdomain certificate usually does), install the new one on all of them."),
                   "sites": [h for c in soon for h in c["hosts"]], "certs": len(soon), "why": "", "tag": ""})
    # A certificate's own warning row is the certificate cards' business (above and the heads-up
    # below), never a finding card or a minor line beside them: it is a countdown, not a change.
    # A certificate whose start date was not recorded gets no heads-up (by hand or by machine?
    # unknown), so its row stays and speaks for it.
    near = {h for c in soon for h in c["hosts"]}
    counted = {r[0] for r in certs or [] if (len(r) > 4 and _utc(r[4])) or site_of(r[0], names) in near}
    changed, created, reconfirmed = (
        [r for r in rows if not ((dw_words.family_of(r[2])[0] or {}).get("key") == "cert-expiring"
                                 and (r[1] in counted or (r[3] or "").upper() == "LOW"))]
        for rows in (changed, created, reconfirmed))

    # This week (was "Worth a ticket" — Howie, 10-22: "We don't have any tickets")
    ticket += rule(group_problems(pick(changed, TICKET_SEVERITIES), names, prev_deep, hints,
                                  window_start, tag="Came back after being fixed", details=details, own=own), True)
    ticket += rule(group_problems(pick(created, TICKET_SEVERITIES), names, prev_deep, hints,
                                  window_start, details=details, own=own))
    ticket += rule(group_problems(pick(reconfirmed, DO_TODAY_SEVERITIES + TICKET_SEVERITIES),
                                  names, prev_deep, hints, window_start,
                                  tag="Confirmed by a second scan", details=details, own=own))
    cert_item, cert_told = cert_heads_up(all_certs, told)
    if cert_item:
        ticket.append(cert_item)
    if quiet_item:
        ticket.append(quiet_item)
    # Ratings that went up: only the sites today's list does not already explain (the
    # header bar says "critical 0 to 4"; repeating each site's reason under the item that
    # caused it is the noise this redesign removes).
    explained = {s for i in do for s in i.get("sites", [])}
    def _top(r):
        t = unescape(r[4] or "").split("top: ", 1)
        return t[1] if len(t) == 2 else ""
    rose = [r for r in high_risk or [] if site_of(r[0], names) not in explained
            and not dw_words.is_guess(_top(r))]
    if rose:
        lines = []
        for r in rose:
            top = unescape(r[4] or "").split("top: ", 1)
            lines.append(f"{site_of(r[0], names)} is now {SEV_WORD.get((r[3] or '').upper(), r[3])}"
                         + (f", because of: {dw_words.words(top[1])['title']}" if len(top) == 2 else ""))
        ticket.append({"kind": "rating", "severity": "",
                       "title": ("A site got riskier" if len(rose) == 1 else f"{_n(len(rose)).capitalize()} sites got riskier"),
                       "body": "Its risk level is its worst open problem, and that got worse." if len(rose) == 1 else
                               "A site's risk level is its worst open problem; on these, that got worse.",
                       "lines": lines, "sites": [], "why": "", "do": "", "tag": ""})
    for r in unrecognized_pages:
        if len(r) > 5 and r[5]:
            continue                     # 3w: a NAMED block is good news, said below with the rest
        ticket.append({"kind": "blockpage", "severity": "",
                       "title": f"Something unrecognized is blocking in front of {r[0]}",
                       "body": f"On {_day(r[3])} it turned away the attack-style test strings with a "
                               f"page no vendor the block-page library knows ({deny_words(r[4])}). "
                               f"The page is saved with the scan, to add to the library.",
                       "sites": [r[0]], "why": "", "do": "", "tag": ""})
    if new_assets:
        ticket.append({"kind": "assets", "severity": "",
                       "title": f"{len(new_assets)} new host{'s' if len(new_assets) != 1 else ''} found",
                       "lines": [f"{r[0]}: first seen {_day(r[3])}"
                                 + (f", rated {SEV_WORD.get(str(r[4]).upper(), r[4]).lower()}"
                                    if r[4] and str(r[4]).upper() not in ("NONE", "UNKNOWN") else ", not rated yet")
                                 for r in new_assets], "sites": [], "why": "", "do": "", "tag": ""})
    if dark_assets:
        def _last(r):
            v = r[4] if isinstance(r[4], dict) else {}
            try:        # the database's own timestamp, never printed as it is (Dec 30 sent
                t = datetime.fromisoformat(str(v.get("last_seen") or ""))     # "2026-12-16T02:40:43.445309+00:00")
            except ValueError:
                return "last answer unknown"
            t = local_time(t if t.tzinfo else t.replace(tzinfo=timezone.utc), brand)
            return f"last answered {_day(t)}, {_clock(t)}"
        ticket.append({"kind": "dark", "severity": "",
                       "title": f"{len(dark_assets)} host{'s' if len(dark_assets) != 1 else ''} stopped answering",
                       "lines": [f"{r[0]}: {_last(r)}" for r in dark_assets], "sites": [], "why": "",
                       "do": "", "tag": ""})

    # Off your plate
    # a guess that went away was never listed, so its going is not news either
    fixed_problems = [r for r in fixed if (r[3] or "").upper() not in ("INFO", "LOW")
                      and not dw_words.is_guess(r[2])]
    # A firewall that started blocking is ONE piece of news. The enforcement flip below says it
    # with its dates; the closed firewall finding on the same site would say it again ("the web
    # firewall now blocks our test attacks" next to "web firewalls started blocking"). Howie
    # 2026-10-30 08:26, on that morning's #on-call post: "you say the same line twice."
    # 3w (Howie 2026-10-30, the words booked 11:58): a block Sentry has NAMED Google Cloud
    # Armor (run_alerter.measured_block_pages: this capture shows its three signs and an
    # earlier deep scan did too) is one good-news line for all its sites, said once: a site in
    # it is neither "started blocking" below nor a closed firewall finding here.
    guard = {}
    for r in unrecognized_pages:
        if len(r) > 5 and r[5]:
            guard.setdefault(r[5], {}).setdefault(site_of(r[0], names), r)
    guarded = {s for by in guard.values() for s in by}
    started_now = {site_of(r[0], names) for r in enforcement_flips if r[4]}
    blocking_now = started_now | guarded
    # A named guard is news only where something changed in this window: its block started
    # (a flip), or its "watching, not blocking" firewall finding closed (2026-12-03, below).
    guard_news = started_now | {x for g in group_problems(fixed_problems, names)
                                if g.get("family") in WAF_FAMILIES for x in g["sites"]}
    for g in group_problems(fixed_problems, names)[:8]:
        if g.get("family") in WAF_FAMILIES and blocking_now:
            g = dict(g, sites=[s for s in g["sites"] if s not in blocking_now])
            if not g["sites"]:
                continue
        what = g["fixed_words"]
        line = (f"{what[0].upper() + what[1:]} on {', '.join(g['sites'])}." if what != "fixed" else
                f"Fixed on {', '.join(g['sites'])}: {g['title']}.")
        # the hosts travel as data too, not only inside the title: the voice's check and the Slack
        # half read them (10-30: with none, every line naming bitec/highcom was refused, the
        # backup's own included, and the whole morning went to the backup)
        done.append({"kind": "fixed", "title": line, "lines": [], "sites": list(g["sites"])})
    if came_back:
        done.append({"kind": "back", "title": f"{len(came_back)} host{'s' if len(came_back) != 1 else ''} answering again",
                     "lines": [f"{r[0]}: stopped answering {_day(r[4])}, answering again {_day(r[3])}"
                               for r in came_back]})
    for product, by in sorted(guard.items()):         # 3w: the named guard line (above)
        # 2026-12-03 (Howie, 09:56: "I don't need to be told that water is wet over and over
        # and over again"). A site that was already blocking is not news: every weekly rescan
        # of l3h-ss and time re-announced Cloud Armor for a month (blocked Nov 3, 10, 17, 24,
        # Dec 1). The line names only a site whose block STARTED in this window (a flip: the
        # test before got through, or this was its first test) or whose "watching, not
        # blocking" finding closed in it.
        gs = sorted(x for x in by if x in guard_news)
        if not gs:
            continue
        done.append({"kind": "guard", "product": product,
                     "title": GUARD_WORDS[product]["what"],
                     "why": GUARD_WORDS[product]["why"],
                     "lines": [f"{x}: turned our test attacks away on {_day(by[x][3])}" for x in gs],
                     "sites": gs})
    started_rows = {}
    for r in enforcement_flips:
        if r[4] and site_of(r[0], names) not in guarded:
            started_rows.setdefault(site_of(r[0], names), r)
    if started_rows:
        def how(r):
            if r[5] is None:
                return f"turned our test attacks away on {_day(r[3])}, the first time we tested"
            return (f"turned our test attacks away on {_day(r[3])}"
                    + (f"; the test before, {_day(r[6])}, got through" if r[6] is not None else ""))
        started = sorted(started_rows)
        done.append({"kind": "blocking",
                     "title": (f"A web firewall started blocking on {started[0]}" if len(started) == 1 else
                               f"Web firewalls started blocking on {_n(len(started))} sites"),
                     "lines": [f"{x}: {how(started_rows[x])}." for x in started]})

    # The quiet line
    minor = minor_items(pick(changed, ("LOW",)), pick(created, ("LOW",)), names, open_before, plain)
    low = sum(len(sites_) for sites_, _t in minor)
    info = len(pick(created + changed, ("INFO",)))

    # The bar
    now_b, then_b = site_bands(site_rows)
    now_c, then_c = band_counts(now_b), band_counts(then_b)

    n_do, n_ticket = len(do), len(ticket)
    return {
        "brand": brand, "window_start": window_start, "window_end": window_end,
        "local_end": local_time(window_end, brand),
        "do": do, "ticket": ticket, "done": done, "low": low, "info": info,
        "sites_total": len(now_b), "counts": now_c, "counts_then": then_c,
        "bands_now": now_b, "bands_then": then_b,
        "since": since_words(window_start, window_end, brand),
        "change": change_words(now_c, then_c, now_b, then_b, since_words(window_start, window_end, brand)) if now_b else "",
        "degraded": bool(not gaps_to_approver and (stale_assets or canary_violations or checks_stopped)),
        "headline": headline(n_do, n_ticket, do, ticket, since=since_words(window_start, window_end, brand),
                             minor=len(minor)),
        "still_open": [],
        "minor": minor,
        "port_notices": [{"finding_id": r[0], "name": r[1], "port": r[2], "kind": r[3]}
                         for r in (port_notices or [])],
        "baseline": baseline or {},
        "told_full": told_rule.records(shown, member_sev, "daily") + quiet_told + cert_told,
        "ours": ours,
    }


# Finding families whose going away IS a firewall starting to block (digest_words keys).
WAF_FAMILIES = frozenset({"waf-absent", "waf-absent-signin", "waf-not-blocking", "waf-partial"})

_WORDS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")


def _n(n: int) -> str:
    return _WORDS[n] if 0 <= n < len(_WORDS) else str(n)


def open_words(bl: dict) -> str:
    """'4 critical, 16 high, 187 moderate, 406 low' — moderate-high only when there is one."""
    parts = [f"{bl.get('critical_open', 0)} critical", f"{bl.get('high_open', 0)} high"]
    if bl.get("mod_high_open"):
        parts.append(f"{bl['mod_high_open']} moderate-high")
    parts += [f"{bl.get('moderate_open', 0)} moderate", f"{bl.get('low_open', 0)} low"]
    return ", ".join(parts)


def _and(items) -> str:
    """'a', 'a and b', 'a, b and c'"""
    xs = list(items)
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1] if xs else ""


def minor_items(changed, created, names, open_before=None, plain=None) -> list:
    """[(sites, words)] — the minor (LOW) problems that are news, one entry per problem. PURE.

    2027-01-02, Howie on that morning's Command daily ("It's pretty crappy"). All three of its
    minor items were wrong: two were one cookie, already open on both sites since December and
    filed again under a new id, printed as the scanner's own output line; the third was a
    countdown. So: a problem already open on that site when the window began is not news
    (`open_before`; one that was fixed and came back is); the same problem on several sites is
    one entry; and a scanner's line is never printed: the words table says it, or the portal's
    plain sentence does, or the line only points at the portal."""
    had = {(site_of(a, names), dw_words.family_key(t)) for a, t in open_before or []}
    out: dict = {}
    for r, back in [(r, True) for r in changed] + [(r, False) for r in created]:
        site, fam = site_of(r[1], names), dw_words.family_key(r[2])
        if not back and (site, fam) in had:
            continue
        if dw_words.is_raw(r[2]):
            # its own entry: two scanner lines nothing translates are not known to be one problem
            said = re.split(r"(?<=[.!?])\s", ((plain or {}).get(r[0]) or "").strip())[0].rstrip(".")
            out[("raw", r[0])] = ({site}, said)
        else:
            out.setdefault(fam, (set(), dw_words.words(r[2])["title"]))[0].add(site)
    return [(sorted(sites), words) for sites, words in out.values()]


def minor_words(minor: list, alone: bool = True) -> str:
    """'Minor: unimacgraphics.com sets a cookie (sid) without one of the browser's safety switches.'
    `alone` False (the email has other items above) says 'Also new, minor: ...'."""
    if not minor:
        return ""
    lead = "Minor" if alone else "Also new, minor"
    if len(minor) <= 3:
        def one(sites, t):
            if not t:
                return f"one more on {_and(sites)}, described in the portal"
            who = sites[0] if len(sites) == 1 else f"{_and(sites)}: each one"
            if t.startswith("its "):
                return f"{who}'s {t[4:]}"
            if t.startswith("it "):
                return f"{who} {t[3:]}"
            return f"{_and(sites)}: {t[0].lower() + t[1:] if re.match(r'(?:An?|The|This|These|It) ', t) else t}"
        return f"{lead}: " + "; ".join(one(s_, t) for s_, t in minor) + "."
    return f"{lead}: {_n(len(minor))} small things, listed in the portal."


def headline(n_do: int, n_ticket: int, do=None, ticket=None, still=None, since: str = "yesterday",
             minor: int = 0) -> str:
    """The first thing read says what to do. One item: name it (Howie, 10-22, on "One thing
    for today. That's it." above a block of numbers: "What do I have to do with this?")."""
    def first(items):
        t = (items[0].get("headline") or items[0]["title"]) if items else ""
        return t[0].lower() + t[1:] if t and not t[1:2].isupper() else t
    if n_do == 1 and do:
        h = f"Today: {first(do)}."
        return h + (f" Plus {_n(n_ticket)} for this week." if n_ticket else "")
    if n_do:
        return (f"{_n(n_do).capitalize()} thing{'s' if n_do != 1 else ''} for today"
                + (f", {_n(n_ticket)} for this week." if n_ticket else "."))
    if n_ticket == 1 and ticket:
        return f"Nothing urgent today. This week: {first(ticket)}."
    if n_ticket:
        return (f"Nothing urgent today. {_n(n_ticket).capitalize()} thing{'s' if n_ticket != 1 else ''} "
                f"for this week.")
    # Never "Nothing needs you" while problems are open (round 4, Oct 25; Command daily 1).
    if still:
        n = len(still)
        return (f"Nothing new since {since}. {_n(n).capitalize()} thing{'s' if n != 1 else ''} "
                f"still open, below.")
    # 2027-01-02: "Nothing new since Wednesday" sat above "Also found today". One of them was wrong.
    if minor:
        return f"{_n(minor).capitalize()} small thing{'s' if minor != 1 else ''} since {since}, nothing urgent."
    return f"Nothing new since {since}."


def with_still_open(model: dict, picks: list, plain: dict | None = None) -> dict:
    """Adds the 'still open' lines (Command daily 3: every day, worst first, one sentence each) to
    a built model, re-says the headline, and records each finding behind a line under its own
    told key once the email goes out (the 7-day gap is read from those rows). PURE."""
    lines = [{"text": still_line(i, plain), "severity": i.get("severity"),
              "finding_ids": list(i.get("finding_ids") or []), "card": still_card(i, plain)}
             for i in (picks or [])[:STILL_OPEN_MAX]]
    model["still_open"] = lines
    model["headline"] = headline(len(model["do"]), len(model["ticket"]), model["do"], model["ticket"],
                                 still=lines, since=model.get("since", "yesterday"),
                                 minor=len(model.get("minor") or []))
    # "daily": digest_told.last_full_in admits only 'daily' and 'weekly' (20261023c); the key's
    # still-open: prefix is what keeps these rows apart.
    model["told_full"] = list(model.get("told_full") or []) + [
        (told_rule.still_key(f), (l.get("severity") or "").upper(), "daily")
        for l in lines for f in l["finding_ids"]]
    return model


def hero_words(model: dict) -> tuple:
    """(headline, the one job, its sites) for the top of the HTML email. With exactly one thing
    to do, the headline counts it and the line under it names it, its sites as pills (2026-11-11:
    a site inside the big headline turned into a hard-to-read link). The first thing read still
    says what to do (10-22). Any other day, or a headline someone else set, is left as it is. PURE."""
    do, ticket = model.get("do") or [], model.get("ticket") or []
    still = model.get("still_open") or []
    said = headline(len(do), len(ticket), do, ticket, still=still, since=model.get("since", "yesterday"),
                    minor=len(model.get("minor") or []))
    if model.get("headline") != said:
        return model.get("headline", ""), "", []
    one = do[0] if len(do) == 1 else ticket[0] if not do and len(ticket) == 1 else None
    if one is None:
        return said, "", []
    job = (one.get("headline") or one.get("title") or "").strip().rstrip(".")
    if not job:
        return said, "", []
    # a job that starts with a site's name keeps the name as it is (review 428: capitalized, it
    # was no longer recognized as the site and lost its pill)
    names_first = any(job.startswith(s_) for s_ in (one.get("sites") or []) if s_)
    job = job if names_first or job[1:2].isupper() else job[0].upper() + job[1:]
    if do:
        head = "One thing for today." + (f" Plus {_n(len(ticket))} for this week." if ticket else "")
    else:
        head = "Nothing urgent today. One job for this week."
    return head, job + ".", [s_ for s_ in (one.get("sites") or []) if s_ and s_ in job]


def subject(model: dict, product_name: str) -> str:
    """'[PRODEXsentry] Prodex, Thursday: 1 for today, 2 this week'. The [name] prefix is
    kept so mail filters on it keep working; '(!) Coverage gap.' leads when Sentry has
    lost sight of hosts."""
    b = model["brand"]
    day = f"{model['local_end']:%A}"
    n_do, n_ticket = len(model["do"]), len(model["ticket"])
    if n_do and n_ticket:
        what = f"{n_do} for today, {n_ticket} this week"
    elif n_do:
        what = f"{n_do} for today"
    elif n_ticket:
        what = f"nothing urgent, {n_ticket} this week"
    elif model.get("still_open"):
        what = f"nothing new, {len(model['still_open'])} still open"
    elif model.get("minor"):
        what = f"{len(model['minor'])} small thing{'s' if len(model['minor']) != 1 else ''}"
    else:
        what = "nothing new"
    prefix = f"[{product_name}] " if product_name else ""
    gap = "(!) Coverage gap. " if model["degraded"] else ""
    return f"{prefix}{gap}{b.get('short_name', 'Sentry')}, {day}: {what}"


# ── HTML ──────────────────────────────────────────────────────────────────────
# Job 3r (Howie 2026-10-23 07:21–07:25): an out-of-date finding with a known fix, open more
# than 30 days, is MODERATE but "shouldn't be the same as another moderate … some kind of
# indication that there is still some action required". Its own calm color: not an alarm.
OVERDUE_DAYS = 30
OVERDUE_FILL, OVERDUE_TINT = "#6E56A6", "#F3F0FA"


def overdue_pill() -> str:
    return (f'<span style="display:inline-block;background:{OVERDUE_FILL};color:#FFFFFF;font-size:12px;'
            f'font-weight:700;line-height:18px;padding:2px 9px;border-radius:999px;">Overdue</span>')


# Howie, 2026-10-23 07:58: "inject a little bit of my cynicism and sarcasm into this … something
# funny like that that will get the IT team's attention." One line per Overdue item, never the
# same line twice in one email (the 10-22 rule: no copy-paste sameness). Never in the paragraph
# that gets forwarded to the WordPress company: that one stays polite.
# Howie, 08:01: "give the reader a little bit more in terms of what they should do or who they
# should contact … is there nobody maintaining the WordPress site, or who maintains this?" So
# each line asks the question AND says the next step, addressed by who does the fix.
OVERDUE_NUDGES = {
    "wordpress": (
        "Is anyone actually maintaining this WordPress site? Whoever it is, send them the paragraph "
        "below. If nobody here knows who that is, that's the bigger problem.",
        "Could somebody please get in touch with whoever maintains this damn site? Forward them the "
        "paragraph below. They're clearly not doing their jobs.",
        "What are we spending our money on? Send the paragraph below to the company that runs the "
        "site and ask them for a date.",
        "Sitting here since {since}. It's an afternoon's work for whoever runs the site. Forward the "
        "paragraph below and ask when it'll be done.",
        "We'd say this is a gentle reminder, but it stopped being gentle around {since}. The "
        "paragraph below is ready to send.",
    ),
    "it": (
        "Who on the IT team owns this? Whoever it is: the fix is below, and it's been waiting since {since}.",
        "Is anyone responsible for this server? The fix is below. It's been {age}.",
        "Still here. Still waiting. If this belongs to someone outside IT, tell them; the fix is below.",
        "Sitting here since {since}. The fix below is routine. Who's picking it up?",
    ),
}


def overdue_nudge(item: dict, i: int) -> str:
    """The i-th Overdue line for whoever does the fix (Howie's voice): the question, then the
    next step. PURE."""
    since = item["overdue_since"]
    end = item.get("as_of") or since
    days = max(0, (end - since).days)
    age = f"{days // 30} months" if days >= 60 else f"{days} days"
    lines = OVERDUE_NUDGES.get(item.get("who") or "it", OVERDUE_NUDGES["it"])
    return lines[i % len(lines)].format(since=_day(since), age=age)


def overdue_words(item: dict) -> str:
    """'Moderate. Known since Jun 2; still needs someone to act.'"""
    sev = SEV_WORD.get(item.get("severity") or "", "")
    return (f"{sev + '. ' if sev else ''}Known since {_day(item['overdue_since'])}; "
            f"still needs someone to act.")


def _pill(sev: str) -> str:
    fill, text, _tint = SEV_STYLE.get(sev, ("#D9DEE5", INK, "#F4F7FB"))
    return (f'<span style="display:inline-block;background:{fill};color:{text};font-size:12px;'
            f'font-weight:700;line-height:18px;padding:2px 9px;border-radius:999px;">'
            f'{escape(SEV_WORD.get(sev, sev.title()))}</span>')


def _tag(text: str, bg: str, fg: str) -> str:
    return (f'<span style="display:inline-block;white-space:nowrap;background:{bg};color:{fg};font-family:{FONT};'
            f'font-size:12px;font-weight:800;line-height:18px;padding:3px 11px;border-radius:999px;">{escape(text)}</span>')


def _noauto(name: str) -> str:
    """A site name a mail program won't turn into a blue link: a zero-width joiner after each dot."""
    return escape(name).replace(".", ".&#8288;")


def _site_names(sites, color: str = CHIP_TEXT, limit: int = 12) -> str:
    """Which site a card is about, said first and in the largest type on the card. Howie, 2026-11-17, on
    the names as small pills under the words: "in too-small letters. It's hard to determine, in the
    world, which asset they're talking about." One site: its name alone. Several: one bullet each, a
    size down (and one more down from five up, so a long list stays a list). A long name may wrap,
    after a dot only, never inside a word."""
    sites = list(sites)
    if not sites:
        return ""
    def name(s):       # the word joiner keeps a mail program from linking the name; the zero-width space lets a line end there
        return escape(s).replace(".", ".&#8288;&#8203;")
    # last resort, for a single word wider than a phone's card: break inside it rather than push the email sideways
    WRAP = "overflow-wrap:anywhere;word-break:break-word;"
    if len(sites) == 1:
        return (f'<div class="s1" style="font-family:{DISPLAY};font-size:22px;line-height:1.25;font-weight:800;'
                f'color:{color};{WRAP}">{name(sites[0])}</div>')
    size, cls = (19, "s2") if len(sites) <= 4 else (16, "s3")
    rows = "".join(
        f'<tr><td width="18" valign="top" class="{cls}" style="font-family:{DISPLAY};font-size:{size}px;line-height:1.4;'
        f'font-weight:800;color:{color};">&bull;</td><td valign="top" class="{cls}" style="font-family:{DISPLAY};'
        f'font-size:{size}px;line-height:1.4;font-weight:800;color:{color};{WRAP}">{name(x)}</td></tr>' for x in sites[:limit])
    more = (f'<div style="font-family:{FONT};font-size:14px;line-height:1.5;font-weight:700;color:{color};padding:2px 0 0 18px;">'
            f'and {len(sites) - limit} more</div>' if len(sites) > limit else "")
    return f'<table role="presentation" cellpadding="0" cellspacing="0" border="0">{rows}</table>{more}'


def _fix_panel(label: str, text: str, bg: str = "") -> str:
    """The fix, in its own panel: the label on its own line, the words under it."""
    bg = bg or CHIP_BG
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{bg}" '
            f'style="background:{bg};border-radius:10px;margin-top:14px;"><tr><td style="padding:13px 16px 14px;">'
            f'<div style="font-family:{FONT};font-size:13px;line-height:18px;font-weight:800;color:{CHIP_TEXT};">'
            f'{escape(label)}</div><div style="font-family:{FONT};font-size:15px;line-height:1.5;color:{INK};'
            f'padding-top:3px;">{escape(text)}</div></td></tr></table>')


def _mix(a: str, b: str, t: float) -> str:
    """Color a moved the fraction t toward color b ('#RRGGBB'). PURE."""
    pa, pb = (int(a[i:i + 2], 16) for i in (1, 3, 5)), (int(b[i:i + 2], 16) for i in (1, 3, 5))
    return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(pa, pb))


def _tiles(model: dict, b: dict) -> str:
    """The numbers under the headline: urgent today, for this week, and (when the email has
    them) still open and fixed. A tile with something in it is white; an empty one is dim."""
    tiles = [(len(model.get("do") or []), "urgent today"), (len(model.get("ticket") or []), "for this week")]
    if model.get("still_open"):
        tiles.append((len(model["still_open"]), "still open, no change"))
    if model.get("done"):
        tiles.append((len(model["done"]), f"fixed since {model.get('since', 'yesterday')}"))
    if not any(n for n, _l in tiles):
        return ""            # a day with nothing in it: the headline says so, no row of zeros
    cells = []
    for n, label in tiles:
        # a tile with something in it is the band's colors reversed (white on Command's blue band,
        # ink on Prodex's white one); an empty one is the band, a shade toward its text
        bg, fg, sub_ = ((b["band_text"], b["band_bg"], b["band_bg"]) if n else
                        (_mix(b["band_bg"], b["band_text"], 0.09), b["band_text"], b["band_muted"]))
        cells.append(
            f'<td valign="top" style="padding:0 5px;"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0" bgcolor="{bg}" style="background:{bg};border-radius:12px;"><tr>'
            f'<td class="tile" style="padding:14px 16px 13px;"><div style="font-family:{DISPLAY};font-size:38px;'
            f'line-height:38px;font-weight:800;color:{fg};">{n}</div><div style="font-family:{FONT};font-size:13px;'
            f'line-height:17px;font-weight:700;color:{sub_};padding-top:4px;">{escape(label)}</div></td></tr></table></td>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'style="table-layout:fixed;"><tr>{"".join(cells)}</tr></table>')


def _still_card(l: dict) -> str:
    """One open problem as a card: the count on a solid block, then the site (or sites) it is on,
    the grade, since when, a title, what it is, the fix."""
    c = l["card"]
    sev = (l.get("severity") or "").upper()
    fill, text, _tint = SEV_STYLE.get(sev, ("#D9DEE5", INK, "#F4F7FB"))
    tags = _tag(SEV_WORD.get(sev, sev.title()), fill, text) if sev in SEV_STYLE else ""
    if c.get("since"):
        tags += ("&nbsp; " if tags else "") + _tag(f"Open since {_day(c['since'])}", "#DDE4EE", INK)
    names = _site_names(c.get("sites") or [])
    parts = [names,
             f'<div style="padding-top:{10 if names else 0}px;">{tags}</div>' if tags else "",
             f'<div style="font-family:{FONT};font-size:16px;line-height:1.35;font-weight:700;color:{INK};'
             f'padding-top:10px;">{escape(c["title"])}</div>']
    if c.get("what"):
        parts.append(f'<div style="font-family:{FONT};font-size:15px;line-height:1.55;color:#2B3747;padding-top:6px;">'
                     f'{escape(c["what"])}</div>')
    if c.get("note"):
        parts.append(f'<div style="font-family:{FONT};font-size:13px;line-height:1.5;color:{MUTED};padding-top:8px;">'
                     f'{escape(c["note"])}</div>')
    if c.get("do"):
        parts.append(_fix_panel(c["fix_label"], c["do"]))
    return (f'<tr><td class="px" style="padding:0 32px 14px;"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0" bgcolor="#F4F7FB" style="background:#F4F7FB;border-radius:14px;"><tr>'
            f'<td class="cnt" width="92" valign="top" bgcolor="{fill}" style="background:{fill};border-radius:14px 0 0 14px;'
            f'padding:20px 6px;text-align:center;"><div style="font-family:{DISPLAY};font-size:40px;line-height:40px;'
            f'font-weight:800;color:{text};">{c["count"]}</div><div style="font-family:{FONT};font-size:13px;'
            f'line-height:16px;font-weight:800;color:{text};padding-top:3px;">{escape(c["unit"])}</div></td>'
            f'<td width="100%" valign="top" class="card" style="padding:18px 22px 20px;">{"".join(parts)}</td></tr></table></td></tr>')


def _p(text: str, color: str = INK, size: int = 15, extra: str = "") -> str:
    return (f'<p style="margin:6px 0 0;font-family:{FONT};font-size:{size}px;line-height:1.55;'
            f'color:{color};{extra}">{text}</p>')


def _h2(text: str) -> str:
    return (f'<tr><td class="px" style="padding:26px 32px 10px;"><h2 style="margin:0;font-family:{DISPLAY};'
            f'font-size:22px;line-height:1.2;font-weight:700;color:{INK};">{escape(text)}</h2></td></tr>')


def _ring(color: str, filled: bool = False) -> str:
    if filled:
        return (f'<td width="30" valign="top" style="padding:2px 0 0;"><div style="width:24px;height:24px;'
                f'border-radius:12px;background:{color};color:#FFFFFF;font-size:15px;line-height:24px;'
                f'text-align:center;font-family:{FONT};font-weight:700;">&#10003;</div></td>')
    return (f'<td width="30" valign="top" style="padding:2px 0 0;"><div style="width:20px;height:20px;'
            f'border-radius:12px;border:2px solid {color};"></div></td>')


def chips(sites, limit: int = 12) -> str:
    """Site names as pills that wrap between names, never inside one (Howie, 10-22: it
    'wraps around in the middle of words')."""
    out = "".join(
        f'<span style="display:inline-block;white-space:nowrap;margin:6px 6px 0 0;font-family:{FONT};font-size:13px;'
        f'font-weight:600;color:{INK};background:#FFFFFF;border:1px solid #D6DEE8;border-radius:999px;'
        f'padding:3px 10px;">{escape(s)}</span>' for s in list(sites)[:limit])
    if len(sites) > limit:
        out += f'<span style="font-family:{FONT};font-size:13px;color:{MUTED};"> and {len(sites) - limit} more</span>'
    return f'<div style="margin-top:2px;">{out}</div>'


def band_chip(band: str, size: int = 12) -> str:
    fill, text = BAND_FILL_TEXT[band]
    return (f'<span style="display:inline-block;white-space:nowrap;background:{fill};color:{text};font-family:{FONT};'
            f'font-size:{size}px;font-weight:700;line-height:18px;padding:1px 8px;border-radius:4px;">'
            f'{escape(BAND_TITLE[band])}</span>')


def tally(counts: dict, then: dict | None = None, since: str = "", on_dark: bool = True,
          brand: dict | None = None) -> str:
    """Every live site, counted by risk level, each box labeled (Howie, 10-22, on the bar:
    "there's no legend. I have no idea what it means"). With `then`, each box also says
    what it was. Boxes are table cells: they shrink on a phone, never spill off it."""
    cells = []
    for k, _w, fill, text in BANDS:
        n, was = counts.get(k, 0), (then or {}).get(k, 0)
        if not n and not was:
            continue
        sub = ""
        if then is not None:
            sub = (f'<div style="font-size:11px;line-height:14px;opacity:.85;white-space:nowrap;">'
                   f'{"no change" if n == was else f"was {was}"}</div>')
        cells.append(
            f'<td valign="top" style="padding:0 3px 0 0;"><div style="background:{fill};color:{text};border-radius:8px;'
            f'padding:8px 6px 7px;text-align:center;font-family:{FONT};">'
            f'<div style="font-family:{DISPLAY};font-size:24px;line-height:26px;font-weight:800;">{n}</div>'
            f'<div style="font-size:12px;line-height:15px;font-weight:700;">{escape(BAND_TITLE[k])}</div>{sub}</div></td>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'style="table-layout:fixed;"><tr>{"".join(cells)}</tr></table>')


RISK_LEVEL_WORDS = ("Each site's risk level is the worst problem we can see on it right now. "
                    "Riskier means that worst problem got worse; safer means it got better or went away.")


def _card(item: dict, portal: str) -> str:
    sev = item.get("severity") or ""
    fill, _t, tint = SEV_STYLE.get(sev, ("#0A4595", "#FFFFFF", "#EEF3FA"))
    ring = fill if sev else "#0A4595"
    if item.get("kind") == "coverage":      # our own blind spot: berry, no severity pill
        ring, tint = "#8B1A4A", "#F9E8EF"
    # job 4x: a host that stopped answering is a This-week item, said once: the calm default
    # colour, no longer job 3t's red (it read as an alarm every morning).
    if item.get("overdue_since"):           # job 3r: known, has a fix, sitting — calm violet
        ring, tint = OVERDUE_FILL, OVERDUE_TINT
    head = escape(item["title"])
    if item.get("kind") == "finding" and item.get("finding_ids") and portal:
        head = (f'<a href="{escape(portal)}/findings/{escape(item["finding_ids"][0])}" '
                f'style="color:{INK};text-decoration:none;">{head}</a>')
    # 2026-11-11 redesign: the header is a solid block in the card's own color (the grade's, or
    # berry / violet / blue for the three kinds above), the grade a white pill on it.
    on = _t if ring == fill and sev in SEV_STYLE else "#FFFFFF"
    pill = (_tag("Overdue", "#FFFFFF", OVERDUE_FILL) if item.get("overdue_since")
            else _tag(SEV_WORD.get(sev, sev.title()), "#FFFFFF", INK) if sev in SEV_STYLE else "")
    head = head.replace(f'style="color:{INK};text-decoration:none;"', f'style="color:{on};text-decoration:none;"')
    # 2026-11-17: the site (or sites) leads the header, in the largest type; the title sits under it
    names = (_site_names(item["sites"], on) if item.get("sites") and item.get("kind") in ("finding", "enforcement")
             else "")
    top = (names + (f'<div style="padding-top:{10 if names else 0}px;">{pill}</div>' if pill else "")
           + (f'<div style="font-family:{FONT};font-size:16px;line-height:1.35;font-weight:700;color:{on};'
              f'padding-top:{9 if pill or names else 0}px;">{head}</div>' if names else
              f'<div style="font-family:{DISPLAY};font-size:20px;line-height:1.25;font-weight:800;color:{on};'
              f'padding-top:{9 if pill else 0}px;">{head}</div>'))
    parts = []
    if item.get("overdue_since"):
        parts.append(_p(escape(overdue_words(item)), OVERDUE_FILL, 13, "font-weight:700;"))
        if item.get("nudge"):
            parts.append(_p(escape(item["nudge"]), OVERDUE_FILL, 14, "font-style:italic;margin-top:4px;"))
    if item.get("tag"):
        parts.append(_p(escape(item["tag"]) + ".", MUTED, 13, "font-weight:600;"))
    if item.get("body"):
        lead = (f'<div style="font-family:{FONT};font-size:13px;line-height:18px;font-weight:800;color:{INK};'
                f'padding-top:12px;">What it means</div>' if item.get("kind") == "finding" else "")
        parts.append(lead + _p(escape(item["body"]), "#2B3747", 15, "margin-top:3px;" if lead else ""))
    for label, sites in item.get("groups", []):
        parts.append(_p(f'<span style="font-weight:700;">{escape(label)}</span>', INK, 14, "margin-top:10px;")
                     + chips(sites))
    if item.get("lines"):
        def _line(l):
            head, sep, rest = l.partition(": ")
            m = re.match(r"^(\S+) (\([^)]*\))$", head) if sep else None
            if m:      # W1/W2: 'name (52.119.65.6)': the name bold, what we know about it plain
                return (f'<span style="font-weight:700;">{escape(m.group(1))}</span> '
                        f'{escape(m.group(2))}: {escape(rest)}')
            return (f'<span style="font-weight:700;">{escape(head)}</span>: {escape(rest)}' if sep and " " not in head
                    else escape(l))
        parts.append("".join(_p(_line(l), "#2B3747", 14, "margin-top:4px;") for l in item["lines"][:12]))
        if len(item["lines"]) > 12:
            parts.append(_p(f"and {len(item['lines']) - 12} more", MUTED, 13))
    if item.get("note"):
        parts.append(_p(escape(item["note"]), MUTED, 13))
    if item.get("do"):
        parts.append(_fix_panel(fix_label(item).rstrip(":"), item["do"], "#FFFFFF"))
    if item.get("forward"):
        parts.append(f'<div style="margin-top:10px;padding:10px 12px;background:#FFFFFF;border:1px dashed #C9D3E0;'
                     f'border-radius:8px;font-family:{FONT};font-size:13px;line-height:1.5;color:#2B3747;">'
                     f'<div style="font-weight:700;color:{INK};margin-bottom:2px;">Ready to forward to them:</div>'
                     f'{escape(item["forward"])}</div>')
    if item.get("why"):
        parts.append(_p(escape(item["why"]), MUTED, 13))
    body = "".join(parts)
    foot = (f'<tr><td class="card" bgcolor="{tint}" style="background:{tint};border-radius:0 0 14px 14px;'
            f'padding:12px 22px 20px;">{body}</td></tr>' if body else "")
    return (f'<tr><td class="px" style="padding:0 32px 14px;"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0"><tr><td class="card" bgcolor="{ring}" style="background:{ring};'
            f'border-radius:{"14px 14px 0 0" if body else "14px"};padding:14px 22px 15px;">{top}</td></tr>'
            f'{foot}</table></td></tr>')


def _done_row(item: dict) -> str:
    lines = "".join(_p(escape(l), "#2B3747", 14, "margin-top:3px;") for l in item.get("lines", [])[:10])
    return (f'<tr><td class="px" style="padding:0 32px 12px;"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0"><tr>{_ring(GOOD, filled=True)}<td valign="top" style="padding-left:12px;">'
            f'<div style="font-family:{FONT};font-size:15px;line-height:1.5;font-weight:700;color:{INK};">'
            f'{escape(item["title"])}</div>{lines}</td></tr></table></td></tr>')


def render_html(model: dict, *, portal_url: str = "", product_name: str = "") -> str:
    b = model["brand"]
    end = model["local_end"]
    portal = (portal_url or "").rstrip("/")
    logo = (f'<img src="cid:{LOGO_CID}" width="{int(b.get("logo_width") or 160)}" alt="{escape(b.get("logo_alt") or b["short_name"])}" '
            f'style="display:block;border:0;height:auto;max-width:{int(b.get("logo_width") or 160)}px;">'
            if b.get("logo_bytes") else
            f'<span style="font-family:{DISPLAY};font-size:22px;font-weight:800;color:{b["band_text"]};">'
            f'{escape(b["short_name"])}</span>')
    border = f'border-bottom:1px solid {b["band_border"]};' if b.get("band_border") else ""
    hero, job, job_sites = hero_words(model)
    tiles = _tiles(model, b)
    job_html = ""
    if job:
        said = escape(job)
        for s_ in sorted(job_sites, key=len, reverse=True):
            said = said.replace(escape(s_), (
                f'<span style="display:inline-block;white-space:nowrap;background:{b["band_text"]};color:{b["band_bg"]};'
                f'font-weight:800;font-size:15px;border-radius:999px;padding:2px 12px;">{_noauto(s_)}</span>'), 1)
        job_html = (f'<div style="font-family:{FONT};font-size:17px;line-height:1.6;color:{b["band_muted"]};'
                    f'padding-top:10px;">{said}</div>')
    rows = []
    rows.append(
        f'<tr><td bgcolor="{b["band_bg"]}" style="background:{b["band_bg"]};{border}border-radius:14px 14px 0 0;">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">'
        f'<tr><td class="px" style="padding:22px 32px 0;" valign="middle">{logo}</td>'
        f'<td class="px" style="padding:22px 32px 0;font-family:{FONT};font-size:13px;line-height:1.4;color:{b["band_muted"]};white-space:nowrap;" '
        f'align="right" valign="middle">{end:%a}, {end:%b} {end.day}, {_clock(end)}</td></tr>'
        f'<tr><td colspan="2" class="px" style="padding:20px 32px 6px;"><h1 style="margin:0;font-family:{DISPLAY};'
        f'font-size:36px;line-height:1.06;font-weight:800;letter-spacing:-0.02em;color:{b["band_text"]};">'
        f'{escape(hero)}</h1>{job_html}</td></tr>'
        + (f'<tr><td colspan="2" class="px5" style="padding:16px 27px 26px;">{tiles}</td></tr>' if tiles else
           '<tr><td colspan="2" style="padding:0 0 18px;font-size:0;line-height:0;">&nbsp;</td></tr>') +
        f'</table></td></tr>')
    if model["do"]:
        rows.append(_h2("Needs you today"))
        rows += [_card(i, portal) for i in model["do"]]
    if model["ticket"]:
        rows.append(_h2("This week"))
        rows += [_card(i, portal) for i in model["ticket"]]
    if model["done"]:
        rows.append(_h2(f"Fixed since {model.get('since', 'yesterday')}"))
        rows += [_done_row(i) for i in model["done"]]
    if model.get("still_open"):
        n_still = len(model["still_open"])
        rows.append(
            f'<tr><td class="px" style="padding:26px 32px 4px;"><h2 style="margin:0;font-family:{DISPLAY};font-size:22px;'
            f'line-height:1.2;font-weight:700;color:{INK};">Still open &nbsp;<span style="display:inline-block;'
            f'background:{INK};color:#FFFFFF;font-size:15px;line-height:20px;border-radius:999px;padding:3px 12px;'
            f'vertical-align:middle;">{n_still}</span></h2></td></tr>'
            f'<tr><td class="px" style="padding:0 32px 14px;font-family:{FONT};font-size:15px;line-height:1.5;'
            f'color:{MUTED};">Not new, and nothing changed since {escape(model.get("since", "yesterday"))}. '
            f'{"It waits" if n_still == 1 else "Each one waits"} on someone to act.</td></tr>')
        rows += [_still_card(l) if l.get("card") else
                 f'<tr><td class="px" style="padding:0 32px 4px;">{_p(escape(l["text"]), "#2B3747", 15, "margin-top:8px;")}</td></tr>'
                 for l in model["still_open"]]
    quiet = []
    if model.get("minor"):
        quiet.append(minor_words(model["minor"], alone=not (model["do"] or model["ticket"])))
    quiet.extend(f"New service answering on {n['name']}: {n['port']}/tcp ({n['kind']})."
                 for n in model.get("port_notices", []))
    if quiet:
        rows.append(f'<tr><td class="px" style="padding:18px 32px 0;">{"".join(_p(escape(q), MUTED, 14) for q in quiet)}</td></tr>')
    if portal:
        rows.append(
            f'<tr><td class="px" style="padding:22px 32px 28px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            f'border="0"><tr><td align="center" bgcolor="{b["button"]}" style="background:{b["button"]};border-radius:12px;">'
            f'<a href="{escape(portal)}" style="display:block;padding:16px 18px;font-family:{FONT};'
            f'font-size:17px;font-weight:800;color:#FFFFFF;text-decoration:none;">Open the portal &rarr;</a>'
            f'</td></tr></table></td></tr>')
    footer = (f"Sent by {escape(product_name or b['short_name'])} at {_clock(end)}. "
              f"{weekly_words(end)}")
    rows.append(f'<tr><td bgcolor="#F4F7FB" class="px" style="background:#F4F7FB;border-radius:0 0 14px 14px;padding:14px 32px;'
                f'font-family:{FONT};font-size:12px;line-height:1.5;color:{MUTED};">{footer}</td></tr>')

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light"><title>{escape(model["headline"])}</title>
<link href="https://fonts.googleapis.com/css2?family=Public+Sans:wght@700;800&amp;display=swap" rel="stylesheet">
<style>
@keyframes grow{{from{{transform:scaleX(0)}}to{{transform:scaleX(1)}}}}
.seg{{transform-origin:left center;animation:grow .9s cubic-bezier(.3,.7,.2,1) both}}
@media (prefers-reduced-motion:reduce){{.seg{{animation:none}}}}
@media (max-width:620px){{h1{{font-size:30px !important}} .px{{padding-left:18px !important;padding-right:18px !important}} .px5{{padding-left:13px !important;padding-right:13px !important}} .card{{padding-left:16px !important;padding-right:16px !important}} .cnt{{width:64px !important}} .s1{{font-size:19px !important}} .s2{{font-size:17px !important}} .s3{{font-size:15px !important}} .tile{{padding:12px 10px 11px !important}}}}
</style></head>
<body style="margin:0;padding:0;background:{PAGE};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{PAGE}" style="background:{PAGE};">
<tr><td align="center" style="padding:20px 8px 28px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#FFFFFF" style="width:100%;max-width:640px;background:#FFFFFF;border-radius:14px;">
{"".join(rows)}
</table>
</td></tr></table>
</body></html>"""


# ── plain text ────────────────────────────────────────────────────────────────
def render_text(model: dict, *, portal_url: str = "", product_name: str = "") -> str:
    b, end = model["brand"], model["local_end"]
    out = [f"{product_name or b['short_name']} — {b['short_name']}, {end:%A} {end:%B} {end.day}, {_clock(end)}", "",
           model["headline"], ""]

    def block(title, items):
        if not items:
            return
        out.append(title.upper())
        for i in items:
            sev = SEV_WORD.get(i.get("severity") or "", "")
            out.append(f"  [ ] {('[' + sev + '] ') if sev else ''}{i['title']}")
            if i.get("tag"):
                out.append(f"      {i['tag']}.")
            if i.get("body"):
                out.append(f"      {'What it means: ' if i.get('kind') == 'finding' else ''}{i['body']}")
            if i.get("sites") and i.get("kind") in ("finding", "enforcement"):
                out.append(f"      Sites: {', '.join(i['sites'])}")
            for label, sites in i.get("groups", []):
                out.append(f"      - {label}: {', '.join(sites)}")
            for l in i.get("lines", [])[:20]:
                out.append(f"      - {l}")
            if i.get("note"):
                out.append(f"      {i['note']}")
            if i.get("do"):
                out.append(f"      {fix_label(i)} {i['do']}")
            if i.get("forward"):
                out.append(f"      Ready to forward: {i['forward']}")
            if i.get("why"):
                out.append(f"      {i['why']}")
            if i.get("finding_ids"):     # plaintext keeps the ids: it is what gets grepped (152 P2)
                out.append(f"      ({', '.join(i['finding_ids'][:6])}"
                           f"{', …' if len(i['finding_ids']) > 6 else ''})")
        out.append("")

    block("Needs you today", model["do"])
    block("This week", model["ticket"])
    if model["done"]:
        out.append(f"FIXED SINCE {model.get('since', 'yesterday').upper()}")
        for i in model["done"]:
            out.append(f"  [x] {i['title']}")
            for l in i.get("lines", [])[:10]:
                out.append(f"      - {l}")
        out.append("")
    if model.get("still_open"):
        out.append("STILL OPEN")
        for l in model["still_open"]:
            out.append(f"  - {l['text']}")
        out.append("")
    if model.get("minor"):
        out.append(minor_words(model["minor"], alone=not (model["do"] or model["ticket"])))
    for n in model.get("port_notices", []):
        out.append(f"New service answering on {n['name']}: {n['port']}/tcp ({n['kind']}).")
    if portal_url:
        out.append(f"Open the portal: {portal_url.rstrip('/')}")
    # W4 (Howie 2026-11-03 12:11): this is when Sentry wrote it, not when it went out (it goes
    # out when Howie approves), so it says how fresh the facts are.
    out.append(f"Sentry's checks as of {_clock(end)}. {weekly_words(end)}")
    return "\n".join(out)
