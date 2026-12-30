#!/usr/bin/env python3
"""Typosquat Domain Checker - brand-protection lookalike domain audit.

Generates lookalike variants of a domain you own (typos, homoglyphs,
keyboard slips, login/support prefixes, other TLDs) and checks which of
them are already registered, using public registration data (registry RDAP and DNS).

A registered lookalike is not proof of wrongdoing - it may be a legitimate
unrelated business, or your own defensive registration. It is a prompt to
look closer, especially for variants that suggest a login page.

Authorised use only: run this against domains you own or are authorised to
protect. Registration checks use public RDAP/DNS data only; the tool never
contacts the lookalike sites themselves.

Python 3 standard library only. No install needed.
"""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request

USER_AGENT = "typosquat-domain-checker/1.0 (brand protection; public RDAP)"
# Direct registry RDAP endpoints (the rdap.org bootstrap is handy but
# bot-walls some networks). Other TLDs fall back to a DNS NS lookup over
# Cloudflare's public DNS-over-HTTPS resolver.
RDAP_ENDPOINTS = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
}
DOH_URL = "https://cloudflare-dns.com/dns-query?name={}&type=NS"

# QWERTY neighbours, used for "fat finger" variants.
KEYBOARD = {
    "q": "wa", "w": "qeas", "e": "wrsd", "r": "etdf", "t": "ryfg",
    "y": "tugh", "u": "yijh", "i": "uojk", "o": "ipkl", "p": "ol",
    "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgcv",
    "g": "ftyhvb", "h": "gyujnb", "j": "huiknm", "k": "jiolm",
    "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}

# Single-character lookalikes (digits/symbols that render like letters).
HOMOGLYPHS = {
    "o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"],
    "s": ["5"], "a": ["4"], "g": ["9"], "t": ["7"], "b": ["8"],
}
# Multi-character lookalikes that render like one letter.
HOMOGLYPH_PAIRS = {"rn": "m", "cl": "d", "vv": "w", "m": "rn", "w": "vv"}

VOWELS = "aeiou"

# Words attackers bolt onto a brand to fake a login/support page.
RISKY_WORDS = ["login", "secure", "verify", "account", "support",
               "official", "signin", "update", "billing", "helpdesk"]

ALT_TLDS = ["net", "org", "co", "io", "info", "shop", "online",
            "site", "xyz", "top", "club", "live"]

# Categories in check order: the most dangerous lookalikes first, so a
# --limit still covers the variants most likely to be abused.
CATEGORY_ORDER = [
    "homoglyph", "risky-prefix", "risky-suffix", "tld-swap",
    "omission", "transposition", "duplication", "keyboard",
    "vowel-swap", "hyphen",
]

HIGH_RISK_CATEGORIES = {"homoglyph", "risky-prefix", "risky-suffix"}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def split_domain(domain):
    """Return (label, tld) for a registrable-looking domain."""
    parts = domain.lower().strip().rstrip(".").split(".")
    if len(parts) < 2:
        return None, None
    # Treat everything before the final label as the name being varied,
    # so "my-brand.co.jp" varies "my-brand" and keeps ".co.jp".
    # For a plain "brand.com" that is just "brand" + "com".
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "go"):
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    return ".".join(parts[:-1]), parts[-1]


def generate_variants(domain):
    """Return a list of (variant_domain, category), most risky first."""
    label, tld = split_domain(domain)
    if not label or "." in label:
        # Only vary a single label; subdomains of your own domain are
        # yours to control, not typosquats.
        base = label.split(".")[-1] if label else ""
        if not base:
            return []
        label = base
    seen = {domain.lower()}
    by_category = {name: [] for name in CATEGORY_ORDER}

    def add(name, category):
        variant = f"{name}.{tld}"
        if name and variant not in seen and DOMAIN_RE.match(variant):
            seen.add(variant)
            by_category[category].append(variant)

    # Homoglyphs: digit-for-letter and rn->m style swaps.
    for i, ch in enumerate(label):
        for repl in HOMOGLYPHS.get(ch, []):
            add(label[:i] + repl + label[i + 1:], "homoglyph")
    for pair, repl in HOMOGLYPH_PAIRS.items():
        start = 0
        while True:
            idx = label.find(pair, start)
            if idx == -1:
                break
            add(label[:idx] + repl + label[idx + len(pair):], "homoglyph")
            start = idx + 1

    # Risky prefixes / suffixes: brand-login, secure-brand, ...
    for word in RISKY_WORDS:
        add(f"{word}-{label}", "risky-prefix")
        add(f"{word}{label}", "risky-prefix")
        add(f"{label}-{word}", "risky-suffix")
        add(f"{label}{word}", "risky-suffix")

    # Same name, other TLDs.
    for alt in ALT_TLDS:
        variant = f"{label}.{alt}"
        if variant not in seen:
            seen.add(variant)
            by_category["tld-swap"].append(variant)

    # Classic typos.
    for i in range(len(label)):
        if label[i] != "-":
            add(label[:i] + label[i + 1:], "omission")
            add(label[:i] + label[i] + label[i:], "duplication")
    for i in range(len(label) - 1):
        if label[i] != label[i + 1]:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:],
                "transposition")
    for i, ch in enumerate(label):
        for neighbour in KEYBOARD.get(ch, ""):
            add(label[:i] + neighbour + label[i + 1:], "keyboard")
        if ch in VOWELS:
            for vowel in VOWELS:
                if vowel != ch:
                    add(label[:i] + vowel + label[i + 1:], "vowel-swap")

    # Hyphen games: add one, or remove the ones that are there.
    if "-" in label:
        add(label.replace("-", ""), "hyphen")
    for i in range(1, len(label)):
        if label[i - 1] != "-" and label[i] != "-":
            add(label[:i] + "-" + label[i:], "hyphen")

    variants = []
    for category in CATEGORY_ORDER:
        for variant in by_category[category]:
            variants.append((variant, category))
    return variants


def check_registered(domain, timeout=10):
    """Check whether a domain is registered, from public data only.

    .com/.net use the registry's RDAP service (authoritative). Other
    TLDs use a DNS NS lookup via public DNS-over-HTTPS: a delegated
    domain is registered, NXDOMAIN means no sign of registration -
    though a registered-but-undelegated domain can hide from DNS, so a
    DNS negative is "no sign found", not proof.

    Returns (registered, method): registered is True, False, or None
    (could not tell - network error or rate limit).
    """
    tld = domain.rsplit(".", 1)[-1]
    endpoint = RDAP_ENDPOINTS.get(tld)
    if endpoint:
        request = urllib.request.Request(
            endpoint + domain,
            headers={"User-Agent": USER_AGENT,
                     "Accept": "application/rdap+json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                resp.read(1024)
                return True, "RDAP"
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False, "RDAP"
            return None, "RDAP"
        except (urllib.error.URLError, TimeoutError, OSError):
            return None, "RDAP"
    request = urllib.request.Request(
        DOH_URL.format(domain),
        headers={"User-Agent": USER_AGENT,
                 "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, "DNS"
    status = payload.get("Status")
    if status == 3:  # NXDOMAIN
        return False, "DNS"
    if status == 0 and payload.get("Answer"):
        return True, "DNS"
    if status == 0:
        # The name exists in DNS but has no NS records of its own.
        return True, "DNS"
    return None, "DNS"


def analyse(domain, results):
    """Turn (variant, category, registered, method) rows into findings."""
    findings = []
    for variant, category, registered, method in results:
        if registered is True:
            severity = "high" if category in HIGH_RISK_CATEGORIES else "medium"
            findings.append({
                "severity": severity,
                "variant": variant,
                "category": category,
                "message": (
                    f"{variant} ({category}) is registered. Check who runs "
                    "it; if it imitates you, report it to its registrar/host "
                    "and consider registering remaining lookalikes yourself."
                ),
            })
        elif registered is None:
            findings.append({
                "severity": "info",
                "variant": variant,
                "category": category,
                "message": f"{variant} ({category}) could not be checked "
                           f"({method} unavailable or rate-limited) - not "
                           "a clean result, retry later.",
            })
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return findings


def report(domain, results, findings, generated_total, checked=True):
    registered = [r for r in results if r[2] is True]
    unknown = [r for r in results if r[2] is None]
    lines = [f"Typosquat check for {domain}", "=" * (21 + len(domain)), ""]
    lines.append(f"Lookalike variants generated: {generated_total}")
    if checked:
        lines.append(f"Variants checked:             {len(results)}")
        lines.append(f"Registered lookalikes:        {len(registered)}")
        if unknown:
            lines.append(f"Could not check:              {len(unknown)}")
    lines.append("")
    if not checked:
        lines.append("Variants (most risky first):")
        for variant, category, _, _method in results:
            lines.append(f"  {variant:<40} {category}")
        lines.append("")
        lines.append("Generate-only mode: nothing was checked. Re-run "
                     "without --generate-only to check registration.")
        return "\n".join(lines)
    if registered:
        lines.append("Registered lookalikes:")
        for variant, category, _, _method in registered:
            lines.append(f"  {variant:<40} {category}")
        lines.append("")
    if findings:
        lines.append("Findings:")
        for finding in findings:
            lines.append(f"  [{finding['severity'].upper()}] "
                         f"{finding['message']}")
    else:
        lines.append("No findings: none of the checked lookalikes is "
                     "registered. That can change any day - re-check "
                     "periodically, and consider defensively registering "
                     "the highest-risk variants.")
    lines.append("")
    lines.append("Note: registered does not mean malicious, and "
                 "unregistered does not mean safe forever. Checks use "
                 "registry RDAP (.com/.net) or public DNS (other TLDs); "
                 "they show registration, not who runs a site or why.")
    return "\n".join(lines)


# --- Built-in samples (synthetic, offline) --------------------------------

SAMPLE_REGISTERED = {
    "northwindbank-login.com", "secure-northwindbank.com",
    "northwindbank.net", "northwindbank.org",
}


def run_sample(clean=False):
    domain = "northwindbank.com"
    variants = generate_variants(domain)[:60]
    results = []
    for variant, category in variants:
        registered = False if clean else variant in SAMPLE_REGISTERED
        results.append((variant, category, registered, "sample"))
    findings = analyse(domain, results)
    return domain, results, findings, len(generate_variants(domain))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate lookalike variants of your domain and check "
                    "which are registered (public RDAP, brand protection).")
    parser.add_argument("domains", nargs="*",
                        help="domain(s) you own, e.g. yourbrand.com")
    parser.add_argument("--file", help="file with one domain per line")
    parser.add_argument("--generate-only", action="store_true",
                        help="only list variants, check nothing")
    parser.add_argument("--limit", type=int, default=60,
                        help="max variants to check per domain (default 60, "
                             "most risky first; 0 = all)")
    parser.add_argument("--delay", type=float, default=0.2,
                        help="seconds between RDAP checks (default 0.2)")
    parser.add_argument("--sample", action="store_true",
                        help="offline synthetic example with registered "
                             "lookalikes")
    parser.add_argument("--sample-clean", action="store_true",
                        help="offline synthetic example, nothing registered")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    modes = sum([bool(args.sample), bool(args.sample_clean),
                 bool(args.domains), bool(args.file)])
    if modes != 1:
        parser.error("give exactly one of: domain(s), --file, --sample, "
                     "--sample-clean")
    if args.limit < 0 or args.delay < 0:
        parser.error("--limit and --delay must not be negative")

    if args.sample or args.sample_clean:
        domain, results, findings, total = run_sample(clean=args.sample_clean)
        return emit(args, [(domain, results, findings, total)], checked=True)

    domains = list(args.domains)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as handle:
                domains = [line.strip() for line in handle
                           if line.strip() and not line.startswith("#")]
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
        if not domains:
            print(f"error: no domains in {args.file}", file=sys.stderr)
            return 2

    audits = []
    for domain in domains:
        domain = domain.lower().strip().rstrip(".")
        if not DOMAIN_RE.match(domain) or "." in split_domain(domain)[0]:
            print(f"error: {domain!r} is not a plain registrable domain "
                  "like yourbrand.com", file=sys.stderr)
            return 2
        variants = generate_variants(domain)
        total = len(variants)
        if args.limit:
            variants = variants[:args.limit]
        results = []
        for index, (variant, category) in enumerate(variants):
            if args.generate_only:
                results.append((variant, category, None, "none"))
            else:
                if index and args.delay:
                    time.sleep(args.delay)
                registered, method = check_registered(variant)
                results.append((variant, category, registered, method))
        findings = [] if args.generate_only else analyse(domain, results)
        audits.append((domain, results, findings, total))

    return emit(args, audits, checked=not args.generate_only)


def emit(args, audits, checked):
    if args.json:
        payload = []
        for domain, results, findings, total in audits:
            payload.append({
                "domain": domain,
                "variants_generated": total,
                "variants_checked": len(results) if checked else 0,
                "registered": [
                    {"variant": v, "category": c, "method": m}
                    for v, c, r, m in results if r is True
                ],
                "unchecked": [
                    {"variant": v, "category": c, "method": m}
                    for v, c, r, m in results if r is None and checked
                ],
                "findings": findings,
            })
        print(json.dumps(payload, indent=2))
    else:
        print("\n\n".join(
            report(domain, results, findings, total, checked=checked)
            for domain, results, findings, total in audits))
    any_registered = any(r is True for _, results, _, _ in audits
                         for _, _, r, _m in results)
    any_unknown = any(r is None for _, results, _, _ in audits
                      for _, _, r, _m in results)
    # Unknowns are not a clean result, so they also exit 1.
    return 1 if (checked and (any_registered or any_unknown)) else 0


if __name__ == "__main__":
    sys.exit(main())
