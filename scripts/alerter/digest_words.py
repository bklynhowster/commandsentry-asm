"""digest_words.py — what a finding means, in plain words (KB 12 job 3l, Howie's review).

Howie, 2026-10-22, on the first test sends: "Too many of the items are complete repeats";
"What the hell does up or down actually mean?"; "doesn't give me the instructions"; "You can
even put a little cynicism or sarcasm or humor here, but you can't have each one be a repeat
of the one before it." And on who reads it (19:34–19:37): "We're aiming this at business
owners ... the Command Unimac IT team"; the WordPress sites are run by an outside company and
nobody inside "has any idea how WordPress works"; "we need to just provide better telemetry,
better intelligence that says where the risk is, not where it might be"; "If there is a
WordPress site where we discover a major vulnerability, we should identify it to the best of
our knowledge, provide what the risk is, and provide what the remediation is."

So every item answers three questions, in words a business owner reads:
    title   what we found
    why     what it means for the business (dry humor allowed here, never in `do`)
    do      the fix
    who     who does the fix: "it" (your IT team) or "wordpress" (the company that runs
            your WordPress sites — the email gives a paragraph to forward to them)
    fixed   how to say it went away ("a web firewall is now in place")

GUESSES ARE NOT FINDINGS. "Runs X, version not shown" is Sentry unable to see something,
not risk; `is_guess` marks it and the emails leave it out entirely — not listed, not
counted, not mentioned, and not used for a site's level (Howie, 10-22: "There are risks and
there are things that are known, that's all"). Job 3r takes it out of the portal's ratings.

WORDPRESS PLUGIN ADVISORIES are read, not echoed: `advisory()` takes the version we saw and
the advisory's own affected range and says whether it applies. On 10-22 four of five Slider
Revolution advisories matched 6.7.58 only because the check read "older than 7.0.11" and not
"from 7.0.0" — the arbitrary-file-upload one among them. An advisory whose range excludes
the version we saw is dropped; one we cannot judge is kept. PURE: no database, no network.
"""
from __future__ import annotations

import re
from html import unescape

PLUGIN_NAMES = {"revslider": "Slider Revolution", "mega_main_menu": "Mega Main Menu"}

# {it}: "this site" / "these sites"; {them}: "it" / "them"; {x}: the regex's first group
FAMILIES = (
    # 351 (2026-10-26): measured at a sign-in. Before the general entry, which would say the
    # test attacks "walked straight in": here they got as far as the login, like any visitor.
    {"key": "waf-absent-signin", "match": r"^No enforcing WAF in front of the sign-in", "who": "it",
     "title": "No web firewall in front of the sign-in on {it}",
     "why": "Our harmless test attacks got the same treatment as a normal visitor: straight to the "
            "login page. Nothing in front of the login said no. We have no account, so we can't see "
            "what's behind it. Neither can an attacker without one, which is the whole point of a login.",
     "do": "Put a web application firewall in front of {it} (Cloudflare, an Azure Application "
           "Gateway WAF, Google Cloud Armor, or similar), or limit who can reach the sign-in (a VPN or "
           "an allow-list) if only your own people use {them}.",
     "fixed": "a web firewall now stands in front of the sign-in",
     "headline": "put a web firewall in front of the sign-in on {where}"},
    {"key": "waf-absent", "match": r"^No enforcing WAF", "who": "it",
     "title": "No web firewall in front of {it}",
     "why": "Our harmless test attacks walked straight in. Nothing between {it} and the internet "
            "said no, so a real attack would get the same welcome.",
     "do": "Put a web application firewall in front of {it} (Cloudflare, an Azure Application "
           "Gateway WAF, or similar), or take {it} off the public internet if nobody outside needs {them}.",
     "fixed": "a web firewall is now in place",
     "headline": "put a web firewall in front of {where}"},
    {"key": "waf-not-blocking", "match": r"^WAF detected but not blocking", "who": "it",
     "title": "A web firewall is there, but it's only watching",
     "why": "Something sits in front of {it} and let every one of our harmless test attacks through. "
            "A guard who waves everyone in.",
     "do": "Switch the firewall on {it} from detect (monitor) mode to block (prevent) mode. "
           "The next deep scan will check.",
     "fixed": "the web firewall now blocks our test attacks",
     "headline": "switch the web firewall on {where} from watch mode to block mode"},
    {"key": "waf-partial", "match": r"^WAF enforcement is partial: (.+)", "who": "it",
     "title": "The web firewall stops some attacks, not all",
     "why": "{x}. The ones that get through are the ones that matter.",
     "do": "Turn on the firewall's rules for the kind of attack that got through.",
     "fixed": "the web firewall now blocks every kind of test attack",
     "headline": "turn on the missing firewall rules for {where}"},
    # job 3r: the advisory watch's out-of-date rows ("Runs PHP 8.1.2: out of date — …; update it")
    {"key": "out-of-date", "match": r"^Runs (.+?)(?: \d[\w.]*)?(?:, firmware built \w+ \d{4})?: out of date", "who": "it",
     "title": "{x} is out of date",
     "why": "Later versions fix published flaws in it. Nobody has proved {it} can be attacked this way; "
            "it's simply older than the fix.",
     "do": "Update {x} on {it} to a current version.",
     "fixed": "{x} is up to date",
     "headline": "update {x} on {where}"},
    {"key": "version-unknown", "match": r"^Runs (.+?), version not shown", "who": "it", "guess": True,
     "title": "Runs {x}; we can't see which version",
     "why": "", "do": "", "fixed": "we can now see it's on a patched version"},
    {"key": "cert-revocation", "match": r"^Certificate revocation checking unavailable", "who": "it",
     "title": "Its certificate can't be checked for revocation",
     "why": "If the certificate were ever stolen, browsers would have no way to learn it had been cancelled.",
     "do": "Replace the certificate on {it} with one from a public certificate authority.",
     "fixed": "its certificate is checkable again",
     "headline": "replace the certificate on {where}"},
    {"key": "cert-lifespan", "match": r"cert_extlifeSpan: (\d+) days", "who": "it",
     "title": "A certificate good for {years} years",
     "why": "It will outlive the hardware it's on. Browsers distrust certificates like this, and nobody issues them on purpose.",
     "do": "Replace the certificate on {it} with a normal one-year certificate.",
     "fixed": "the decades-long certificate is gone",
     "headline": "replace the decades-long certificate on {where}"},
    {"key": "cert-chain", "match": r"Incomplete TLS Certificate Chain", "who": "it",
     "title": "Its certificate is missing a link",
     "why": "Some browsers and apps can't verify it, so they warn or refuse to connect.",
     "do": "Install the intermediate certificate on {it} so the full chain is served.",
     "fixed": "the certificate chain is complete",
     "headline": "install the missing intermediate certificate on {where}"},
    {"key": "cert-expiring", "match": r"^TLS certificate expiring soon .*\((\d+)\)", "who": "it", "minor": True,
     "title": "its certificate expires in about {x} days",
     "why": "", "do": "Renew it before then.", "fixed": "the certificate is renewed"},
    {"key": "ocsp", "match": r"^OCSP stapling not enabled", "who": "it", "minor": True,
     "title": "it doesn't staple its certificate status (a speed nicety, not a hole)",
     "why": "", "do": "", "fixed": "certificate status is stapled"},
    {"key": "caa", "match": r"^No CAA DNS record", "who": "it", "minor": True,
     "title": "its domain doesn't limit which companies may issue it certificates",
     "why": "", "do": "", "fixed": "a CAA record is in place"},
    {"key": "hsts", "match": r"^HSTS not enabled", "who": "it", "minor": True,
     "title": "it doesn't tell browsers to always use a secure connection (HSTS)",
     "why": "", "do": "", "fixed": "HSTS is on"},
    {"key": "cookie-scripts", "match": r"\bCookie (\S+) created without the httponly flag", "who": "it",
     "minor": True,
     "title": "it sets a cookie ({x}) that scripts on the page are allowed to read",
     "why": "", "do": "", "fixed": "the cookie ({x}) is hidden from scripts"},
    {"key": "cookie-plain", "match": r"\bCookie (\S+) created without the secure flag", "who": "it",
     "minor": True,
     "title": "it sets a cookie ({x}) that can travel over an unencrypted connection",
     "why": "", "do": "", "fixed": "the cookie ({x}) only travels encrypted"},
    {"key": "auth-bypass", "match": r"Authentication Bypass", "who": "it",
     "title": "{title}",
     "why": "A way past the login, found by hand.",
     "do": "",
     "fixed": "the login bypass is fixed"},
)
FAMILY_BY_KEY = {f["key"]: f for f in FAMILIES}
_COMPILED = [(f, re.compile(f["match"], re.I)) for f in FAMILIES]

# 3l, 2026-11-03 (Howie 12:07, W3: "Yes, I like it."): the daily's "The fix" line was the
# scanner's own FIRST step (first_step()), and for these kinds that is preparation ("Confirm
# SPF and DKIM…", "Inventory all services…", "Identify the web server…"), so the reader never
# saw the change itself. These are the fix in one plain sentence. A fix line ONLY: the title,
# the family key and the grouping stay exactly as they were (say-once keys on them), so this
# is deliberately not a FAMILIES entry. A kind with none here keeps the scanner's first step,
# and the daily labels it "First step", not "The fix". No digits (the voice writer's numbers
# rule). {it}: "this site" / "these sites".
PLAIN_FIXES = (
    (r"^Missing security header: Strict-Transport-Security",
     "Turn on HSTS for {it}: have the web server send the Strict-Transport-Security header on every "
     "secure (https) page, so browsers always come back over a secure connection."),
    (r"^Missing security header: Content-Security-Policy",
     "Add a Content-Security-Policy header on {it} that names the only places its scripts, styles "
     "and images may load from."),
    (r"^Content-Security-Policy does not limit scripts",
     "Tighten the Content-Security-Policy on {it} so its script rule names only the script sources "
     "actually in use, with no wildcards and no 'unsafe-inline'."),
    (r"^DNS missing DMARC record",
     "Publish a DMARC record for the domain (a TXT record named _dmarc), starting in monitor mode "
     "(p=none) and moving to quarantine once the reports show only your own mail."),
    (r"^DMARC policy set to p=none",
     "Move the domain's DMARC policy from monitor mode (p=none) to quarantine, then reject, once the "
     "reports show only your own mail is using the domain."),
    (r"^DNS missing SPF record",
     "Publish an SPF record (a TXT record on the domain) listing the services allowed to send its mail."),
    (r"^Missing security header: X-Frame-Options",
     "Have the web server on {it} send X-Frame-Options (or a Content-Security-Policy frame-ancestors "
     "rule), so other sites can't show its pages inside theirs."),
    (r"^Missing security header: X-Content-Type-Options",
     "Have the web server on {it} send the header X-Content-Type-Options: nosniff."),
    (r"^Missing security header: Referrer-Policy",
     "Have the web server on {it} send a Referrer-Policy header (strict-origin-when-cross-origin is "
     "the usual choice)."),
    (r"^Missing security header: Permissions-Policy",
     "Have the web server on {it} send a Permissions-Policy header that switches off the browser "
     "features nobody there uses (camera, microphone, location)."),
    (r"^Security headers missing or weak",
     "Add the missing security headers to {it}; the portal lists which ones each site is missing."),
)
_PLAIN_FIXES = [(re.compile(rx, re.I), do) for rx, do in PLAIN_FIXES]


def plain_fix(title: str | None, n_sites: int = 1) -> str:
    """The plain fix sentence for a finding title ('' when there is none). PURE."""
    t = unescape(title or "").strip()
    for rx, do in _PLAIN_FIXES:
        if rx.search(t):
            return _fill(do, n_sites, None, t)
    return ""

# WordPress plugin advisories, in the three spellings the scanners write:
#   "Slider Revolution [revslider] < 7.0.11"            (light, wpvulnerability lookup)
#   "Mega Main Menu [mega_main_menu] <= 2.2.2 (unfixed)"
#   "revslider 6.7.54 — < 7.0.10 (CVE-2026-6728)"        (wpvulnerability import)
#   "F-01: Abandoned Plugin — Mega Main Menu 2.2.1 (CVE-2023-1575)"  (hand assessment)
_PLUGIN_A = re.compile(r"^(?P<name>.+?) \[(?P<slug>[a-z0-9_-]+)\] (?P<op><=?)\s*(?P<ver>\d[\w.]*)(?P<unfixed>.*unfixed)?", re.I)
_PLUGIN_B = re.compile(r"^(?P<slug>[a-z0-9_-]+) (?P<seen>\d[\w.]*) — (?P<op><=?)\s*(?P<ver>\d[\w.]*)", re.I)
_PLUGIN_C = re.compile(r"Abandoned Plugin — (?P<name>.+?) (?P<seen>\d[\w.]*) \(", re.I)


def plugin_of(title: str | None) -> dict | None:
    """{'slug', 'name', 'fixed_in' (None when unfixed or unknown), 'seen' (if in the title)}"""
    t = unescape(title or "").strip()
    m = _PLUGIN_A.search(t)
    if m:
        slug = m["slug"].lower()
        unfixed = bool(m["unfixed"]) or m["op"] == "<="
        return {"slug": slug, "name": PLUGIN_NAMES.get(slug, m["name"].strip()),
                "fixed_in": None if unfixed else m["ver"], "seen": None}
    m = _PLUGIN_B.search(t)
    if m:
        slug = m["slug"].lower()
        return {"slug": slug, "name": PLUGIN_NAMES.get(slug, slug.replace("_", " ").title()),
                "fixed_in": None if m["op"] == "<=" else m["ver"], "seen": m["seen"]}
    m = _PLUGIN_C.search(t)
    if m:
        name = m["name"].strip()
        slug = next((s for s, n in PLUGIN_NAMES.items() if n.lower() == name.lower()),
                    name.lower().replace(" ", "_"))
        return {"slug": slug, "name": name, "fixed_in": None, "seen": m["seen"]}
    return None


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


_SEEN = re.compile(r"(?:at version|version \*\*|installed v|version)\s*\**\s*v?(\d+(?:\.\d+)+)", re.I)
# A copy of scripts/scanner/evidence.stated_ranges (job 3r): the alerter does not import
# scanner code. scripts/scanner/test_evidence_3r.py checks the two agree, sentence by sentence.
_N = r"\d+(?:\.\d+)*"
_ANCHOR = re.compile(r"\bversions?\b|\baffects [^.:]{0,80}:", re.I)
_CLAUSE_END = re.compile(r"\.\s+[A-Z]|\.\s*$|\s(?:via|due to|because|allows|which|This)\b")
_PAIR = re.compile(rf"(?:from\s+)?(n/?a|{_N})\s*(?:-|–|to|through)\s*({_N})", re.I)
_UPTO_INCL = re.compile(rf"\bup to,?(?: and including,?)?\s+(?:version\s+)?({_N})", re.I)
_BEFORE = re.compile(rf"\b(?:prior to|before|below|less than)\s+(?:version\s+)?({_N})", re.I)


def stated_ranges(text: str | None) -> list:
    """[(lo or None, hi, hi_inclusive)] — every affected range the advisory's words state."""
    t = text or ""
    out = []
    for a in _ANCHOR.finditer(t):
        window = t[a.end():a.end() + 200]
        e = _CLAUSE_END.search(window)
        clause = window[:e.start()] if e else window
        for m in _PAIR.finditer(clause):
            lo = None if m.group(1).lower().replace("/", "") == "na" else m.group(1)
            out.append((lo, m.group(2), True))
        for m in _UPTO_INCL.finditer(clause):
            out.append((None, m.group(1), True))
        for m in _BEFORE.finditer(clause):
            out.append((None, m.group(1), False))
    return list(dict.fromkeys(out))


def _inside(v: tuple, rng) -> bool:
    lo, hi, incl = rng
    if lo and _vt(lo) and v < _vt(lo):
        return False
    h = _vt(hi)
    return not h or v < h or (incl and v == h)
_RISK = re.compile(r"This makes it possible for (.+?)(?:\.\s|\.$)", re.S)
_ONLY = re.compile(r"(This only affects [^.]+\.)")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _actor(phrase: str) -> tuple[str, str]:
    """'unauthenticated attackers to extract …' -> ('Anyone on the internet, without logging in,', 'extract …')"""
    p = phrase.strip()
    m = re.match(r"unauthenticated attackers,? (?:to )?(.+)", p, re.I)
    if m:
        return "Anyone on the internet, without logging in,", m.group(1)
    m = re.match(r"authenticated attackers, with ([\w-]+)-level (?:access|permissions)(?: and above)?,? (?:to )?(.+)", p, re.I)
    if m:
        lvl = m.group(1).lower()
        who = ("Someone who already has administrator access" if lvl in ("administrator", "admin") else
               "Someone with an editor account" if lvl == "editor" else
               "Anyone with even a basic account on the site")
        return who, m.group(2)
    m = re.match(r"(?:authenticated )?attackers,? (?:to )?(.+)", p, re.I)
    if m:
        return "An attacker", m.group(1)
    return "", p


def advisory(title: str | None, description: str | None) -> dict:
    """What one plugin advisory finding says, judged: {'applies': True/False/None, 'seen',
    'risk', 'fixed_in', 'cves'}. applies False only when the advisory's own affected range
    excludes the version we saw; None when we cannot tell."""
    t, d = unescape(title or ""), unescape(description or "")
    p = plugin_of(t) or {}
    m = _SEEN.search(d)
    seen = p.get("seen") or (m.group(1) if m else None)
    rs = stated_ranges(d)
    applies = None
    if seen and _vt(seen) and rs:
        applies = any(_inside(_vt(seen), r) for r in rs)
    risk = ""
    r = _RISK.search(d)
    if r:
        who, what = _actor(r.group(1))
        what = re.sub(r",? which makes remote code execution possible", ", and from there take over the site", what)
        risk = (f"{who} can {what}".strip() if who else what[0].upper() + what[1:]).rstrip(".") + "."
        o = _ONLY.search(d)
        if o:
            risk += " " + o.group(1)
    return {"applies": applies, "seen": seen, "risk": risk, "fixed_in": p.get("fixed_in"),
            "cves": sorted(set(_CVE.findall(t + " " + d)))}


def _it(n: int) -> dict:
    return {"it": "this site" if n == 1 else "these sites", "them": "it" if n == 1 else "them"}


def family_of(title: str | None) -> tuple[dict | None, re.Match | None]:
    t = unescape(title or "").strip()
    for f, rx in _COMPILED:
        m = rx.search(t)
        if m:
            return f, m
    return None, None


def is_guess(title: str | None) -> bool:
    f, _m = family_of(title)
    return bool(f and f.get("guess"))


def _fill(text: str, n_sites: int, m: re.Match | None, title: str) -> str:
    vals = dict(_it(n_sites), title=title, x=(m.group(1).strip() if m and m.groups() else ""))
    if m and "years" in text:
        try:
            vals["years"] = str(round(int(m.group(1)) / 365))
        except (ValueError, IndexError):
            vals["years"] = "many"
    out = text
    for k, v in vals.items():
        out = out.replace("{" + k + "}", v)
    return out


def words(title: str | None, n_sites: int = 1) -> dict:
    """{'key', 'title', 'why', 'do', 'who', 'fixed'} for a finding title on n_sites sites. A
    WordPress plugin advisory gets the plugin's words (its risk comes from `advisory`); a
    title with no family keeps its own words: key '', why/do empty, who 'it', fixed 'fixed'."""
    raw = unescape(title or "").strip()
    p = plugin_of(raw)
    if p:
        return {"key": f"plugin:{p['slug']}", "title": f"{p['name']}, a WordPress plugin, has a published security flaw",
                "why": "", "who": "wordpress",
                "do": (f"Update {p['name']} to version {p['fixed_in']} or later." if p["fixed_in"] else
                       f"Replace {p['name']} with a maintained plugin, or remove it. No update is coming."),
                "fixed": f"{p['name']} is updated",
                "headline": f"ask your WordPress company to {'update' if p['fixed_in'] else 'remove'} {p['name']} on {{where}}"}
    f, m = family_of(raw)
    if not f:
        return {"key": "", "title": raw, "why": "", "do": plain_fix(raw, n_sites), "who": "it",
                "fixed": "fixed", "headline": ""}
    out = {k: _fill(f[k], n_sites, m, raw) for k in ("key", "title", "why", "do", "fixed")}
    out["do"] = out["do"] or plain_fix(raw, n_sites)       # W3: a family with no fix of its own
    out["who"] = f.get("who", "it")
    out["headline"] = _fill(f.get("headline", ""), n_sites, m, raw)
    return out


def is_out_of_date(finding_id: str | None, title: str | None) -> bool:
    """Job 3r: a finding on the OUT OF DATE rung — a WordPress plugin / core / theme
    advisory (by its title, any writer: the heavy writer stores no tags), a JavaScript
    library advisory (light 'libflaw-' identity), or an advisory-watch out-of-date row."""
    fid = finding_id or ""
    return bool(plugin_of(title) or ":light:wpvuln-" in fid or ":light:libflaw-" in fid
                or ":advisory_watch:out-of-date:" in fid
                or (family_of(title)[0] or {}).get("key") == "out-of-date")


# A title only a scanner could love: a tool's own name or test number, or a web address in it.
_RAW = re.compile(r"^(?:nikto|nuclei|testssl)\b|\[\d{2,}\]|https?://", re.I)


def is_raw(title: str | None) -> bool:
    """True when a title is a scanner's own output line and no plain words cover it: it never
    goes in an email as it is (2027-01-02: "nikto: [000029] /backup.sql: Cookie _hcc created
    without the httponly flag. See: https://developer.mozilla.org/en-US/docs/Web/H")."""
    t = unescape(title or "").strip()
    return bool(_RAW.search(t)) and not plugin_of(t) and family_of(t)[0] is None


def family_key(title: str | None) -> str:
    """What groups 'the same problem': a plugin by its slug, a family by its key (with what it
    names, so WordPress and PHP stay apart), or the lower-cased title for anything else."""
    p = plugin_of(title)
    if p:
        return f"plugin:{p['slug']}"
    f, m = family_of(title)
    if not f:
        return unescape(title or "").strip().lower()
    if f["key"] in ("version-unknown", "out-of-date", "cookie-scripts", "cookie-plain") and m and m.groups():
        return f"{f['key']}:{m.group(1).strip().lower()}"
    return f["key"]
