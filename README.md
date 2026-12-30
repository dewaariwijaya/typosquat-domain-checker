# Typosquat Domain Checker

Generate lookalike variants of a domain you own — typos, homoglyphs
(`examp1e.com`), keyboard slips, `login-`/`secure-` prefixes, other TLDs —
and check which of them are already registered, so you can spot possible
typosquatting and phishing domains before your users do.

Registration checks use public data only: the registry's RDAP service for
`.com`/`.net`, and a DNS NS lookup via Cloudflare's public
DNS-over-HTTPS resolver for other TLDs. The tool never contacts the
lookalike sites themselves.

## Usage

No install needed — Python 3 standard library only.

```bash
# Check the 60 riskiest lookalikes of your domain (default)
python3 typosquat_domain_checker.py yourbrand.com

# Just list the variants, check nothing
python3 typosquat_domain_checker.py yourbrand.com --generate-only

# Check every generated variant (slower, more requests)
python3 typosquat_domain_checker.py yourbrand.com --limit 0

# Several domains from a file, machine-readable output
python3 typosquat_domain_checker.py --file samples/sample_domains.txt --json

# Offline synthetic examples (no network)
python3 typosquat_domain_checker.py --sample
python3 typosquat_domain_checker.py --sample-clean
```

Variants are generated and checked most-risky-first: homoglyphs,
`login`/`secure`/`verify`-style prefixes and suffixes, and TLD swaps
come before plain typos (omission, transposition, duplication, keyboard
neighbours, vowel swaps, hyphen games). `--limit` caps how many are
checked per domain; `--delay` sets the pause between checks.

Exit codes: `0` = no registered lookalikes found among those checked,
`1` = registered lookalikes found (or some variants could not be
checked — an unknown is not a clean result), `2` = usage error.

## Example

`python3 typosquat_domain_checker.py --sample` (synthetic data):

```
Typosquat check for northwindbank.com
======================================

Lookalike variants generated: 175
Variants checked:             60
Registered lookalikes:        4

Registered lookalikes:
  secure-northwindbank.com                 risky-prefix
  northwindbank-login.com                  risky-suffix
  northwindbank.net                        tld-swap
  northwindbank.org                        tld-swap

Findings:
  [HIGH] secure-northwindbank.com (risky-prefix) is registered. Check who runs it; if it imitates you, report it to its registrar/host and consider registering remaining lookalikes yourself.
  [HIGH] northwindbank-login.com (risky-suffix) is registered. Check who runs it; if it imitates you, report it to its registrar/host and consider registering remaining lookalikes yourself.
  [MEDIUM] northwindbank.net (tld-swap) is registered. Check who runs it; if it imitates you, report it to its registrar/host and consider registering remaining lookalikes yourself.
  [MEDIUM] northwindbank.org (tld-swap) is registered. Check who runs it; if it imitates you, report it to its registrar/host and consider registering remaining lookalikes yourself.

Note: registered does not mean malicious, and unregistered does not mean safe forever. Checks use registry RDAP (.com/.net) or public DNS (other TLDs); they show registration, not who runs a site or why.
```

## How to read the results

- **Registered does not mean malicious.** A lookalike may be a legitimate
  unrelated business — or your own defensive registration. Homoglyph and
  `login`/`secure`-style variants are flagged high because those are the
  shapes phishing pages use; look at who runs them before acting.
- **Unregistered does not mean safe forever.** Anyone can register a
  variant tomorrow. Re-check periodically, and consider defensively
  registering the highest-risk variants yourself.
- **DNS negatives are "no sign found".** For TLDs checked via DNS, a
  registered-but-undelegated domain (no nameservers) can look
  unregistered. `.com`/`.net` checks use registry RDAP and are
  authoritative.
- If a variant imitates your brand, report it to its registrar and host,
  and to anti-phishing feeds (e.g. APWG, Google Safe Browsing).

## Authorised use only

Run this against domains you own or are authorised to protect. It is a
brand-protection and defensive-security tool: it only reads public
registration data (RDAP/DNS) and never probes, logs into, or otherwise
interacts with lookalike sites. Do not use it to find domains to
impersonate others.

## License

MIT — see [LICENSE](LICENSE).
