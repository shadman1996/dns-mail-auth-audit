"""Offline SPF, DMARC, and DKIM email authentication & spoofing-risk auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

__version__ = "1.0.0"

SPF_LOOKUP_MECHANISMS = ("include:", "a:", "mx:", "ptr:", "exists:", "redirect=")


@dataclass(frozen=True)
class AuditCheck:
    control: str  # "SPF" | "DMARC" | "DKIM"
    status: str  # "PASS" | "WARN" | "FAIL"
    points: int
    max_points: int
    finding: str
    remediation: str


@dataclass
class DomainReport:
    domain: str
    score: int
    max_score: int
    grade: str
    checks: List[AuditCheck] = field(default_factory=list)
    spf_dns_lookups: int = 0


def _grade(score: int, max_score: int) -> str:
    pct = (score / max_score) * 100.0 if max_score else 0.0
    if pct >= 95:
        return "A+"
    if pct >= 88:
        return "A"
    if pct >= 78:
        return "B"
    if pct >= 65:
        return "C"
    if pct >= 50:
        return "D"
    return "F"


def count_spf_lookups(spf: str) -> int:
    """Counts RFC 7208 DNS-querying mechanisms in a single SPF record."""
    if not spf:
        return 0
    tokens = spf.lower().split()
    count = 0
    for tok in tokens:
        clean = tok.lstrip("+-~?")
        if clean in ("a", "mx", "ptr"):
            count += 1
        elif any(clean.startswith(pref) for pref in SPF_LOOKUP_MECHANISMS):
            count += 1
    return count


def audit_spf(domain: str, spf_records: Sequence[str]) -> tuple[List[AuditCheck], int]:
    checks: List[AuditCheck] = []
    recs = [r.strip() for r in spf_records if r.strip().lower().startswith("v=spf1")]
    if not recs:
        checks.append(
            AuditCheck(
                "SPF",
                "FAIL",
                0,
                35,
                "Missing SPF record (v=spf1).",
                f'Publish TXT record on {domain}: "v=spf1 include:_spf.yourmail.example -all".',
            )
        )
        return checks, 0

    if len(recs) > 1:
        checks.append(
            AuditCheck(
                "SPF",
                "FAIL",
                10,
                35,
                f"Multiple SPF records detected ({len(recs)}); RFC 7208 yields PermError.",
                "Consolidate all senders into a single v=spf1 TXT record.",
            )
        )
        return checks, count_spf_lookups(recs[0])

    spf = recs[0]
    low = spf.lower()
    lookups = count_spf_lookups(spf)

    if re.search(r"(?:^|\s)\+all(?:\s|$)", low):
        checks.append(
            AuditCheck(
                "SPF",
                "FAIL",
                0,
                25,
                "Permissive '+all' allows any host on the internet to spoof this domain.",
                "Replace '+all' with '-all' (hardfail) after verifying authorized senders.",
            )
        )
    elif re.search(r"(?:^|\s)-all(?:\s|$)", low):
        checks.append(AuditCheck("SPF", "PASS", 25, 25, "Hardfail '-all' policy enforced.", "None."))
    elif re.search(r"(?:^|\s)~all(?:\s|$)", low):
        checks.append(
            AuditCheck(
                "SPF",
                "WARN",
                18,
                25,
                "Softfail '~all' only marks unauthorized mail rather than rejecting it.",
                "Transition to '-all' once DMARC aggregate reports confirm all legitimate senders.",
            )
        )
    elif re.search(r"(?:^|\s)\?all(?:\s|$)", low):
        checks.append(
            AuditCheck(
                "SPF",
                "WARN",
                8,
                25,
                "Neutral '?all' provides no spoofing protection.",
                "Replace '?all' with '~all' during monitoring and then '-all'.",
            )
        )
    else:
        checks.append(
            AuditCheck(
                "SPF",
                "WARN",
                10,
                25,
                "SPF record lacks an explicit 'all' qualifier.",
                "Append '-all' at the end of the SPF record.",
            )
        )

    if lookups > 10:
        checks.append(
            AuditCheck(
                "SPF",
                "FAIL",
                0,
                10,
                f"SPF exceeds RFC 7208 10-DNS-lookup limit ({lookups} lookups).",
                "Flatten nested includes or remove unused third-party senders to stay <= 10 lookups.",
            )
        )
    elif "ptr" in [t.lstrip("+-~?").split(":")[0] for t in low.split()]:
        checks.append(
            AuditCheck(
                "SPF",
                "WARN",
                6,
                10,
                "Deprecated 'ptr' mechanism present in SPF record.",
                "Remove 'ptr' and replace with explicit IP ranges or 'include:' mechanisms.",
            )
        )
    else:
        checks.append(
            AuditCheck("SPF", "PASS", 10, 10, f"SPF DNS lookup count within limit ({lookups}/10).", "None.")
        )

    return checks, lookups


def _parse_kv_tags(record: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def audit_dmarc(domain: str, dmarc_records: Sequence[str]) -> List[AuditCheck]:
    checks: List[AuditCheck] = []
    recs = [r.strip() for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")]
    if not recs:
        checks.append(
            AuditCheck(
                "DMARC",
                "FAIL",
                0,
                45,
                "Missing DMARC record at _dmarc." + domain,
                f'Publish TXT at _dmarc.{domain}: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@{domain}".',
            )
        )
        return checks

    tags = _parse_kv_tags(recs[0])
    policy = tags.get("p", "").lower()
    sp = tags.get("sp", policy).lower()
    pct = int(tags.get("pct", "100")) if tags.get("pct", "100").isdigit() else 100
    rua = tags.get("rua", "")

    if policy == "reject" and pct == 100:
        checks.append(AuditCheck("DMARC", "PASS", 30, 30, "DMARC policy enforced at p=reject (pct=100).", "None."))
    elif policy == "quarantine":
        checks.append(
            AuditCheck(
                "DMARC",
                "WARN",
                22,
                30,
                f"DMARC policy is p=quarantine (pct={pct}); spoofed mail may land in spam.",
                "Promote to p=reject; pct=100 once reports show zero legitimate failures.",
            )
        )
    elif policy == "none":
        checks.append(
            AuditCheck(
                "DMARC",
                "WARN",
                10,
                30,
                "DMARC is in monitor-only mode (p=none); spoofing is not blocked.",
                "Move to p=quarantine and then p=reject after reviewing aggregate reports.",
            )
        )
    else:
        checks.append(
            AuditCheck(
                "DMARC",
                "FAIL",
                0,
                30,
                f"Invalid or missing DMARC policy tag: p='{policy or 'missing'}'.",
                "Set p=quarantine or p=reject in the DMARC record.",
            )
        )

    if sp in ("reject", "quarantine"):
        checks.append(AuditCheck("DMARC", "PASS", 8, 8, f"Subdomain policy protects spoofing (sp={sp}).", "None."))
    else:
        checks.append(
            AuditCheck(
                "DMARC",
                "WARN",
                2,
                8,
                f"Subdomain policy is weak (sp={sp or 'unset'}).",
                "Explicitly set sp=reject to block spoofed subdomains.",
            )
        )

    if "mailto:" in rua.lower():
        checks.append(AuditCheck("DMARC", "PASS", 7, 7, "Aggregate reporting URI (rua) configured.", "None."))
    else:
        checks.append(
            AuditCheck(
                "DMARC",
                "WARN",
                0,
                7,
                "Missing aggregate reporting URI (rua).",
                f"Add rua=mailto:dmarc@{domain} to gain visibility into spoofing attempts.",
            )
        )
    return checks


def audit_dkim(domain: str, dkim_selectors: Dict[str, str]) -> List[AuditCheck]:
    if not dkim_selectors:
        return [
            AuditCheck(
                "DKIM",
                "FAIL",
                0,
                20,
                "No DKIM selector public keys provided or discovered.",
                f"Configure 2048-bit RSA or Ed25519 DKIM signing for {domain} and publish selector TXT records.",
            )
        ]

    checks: List[AuditCheck] = []
    valid_count = 0
    for sel, rec in sorted(dkim_selectors.items()):
        tags = _parse_kv_tags(rec)
        pub = tags.get("p", "")
        if not pub:
            checks.append(
                AuditCheck(
                    "DKIM",
                    "WARN",
                    0,
                    20,
                    f"Selector '{sel}' appears revoked (empty p= tag).",
                    "Remove unused revoked selectors or rotate to an active 2048-bit key.",
                )
            )
        elif len(pub) < 200 and tags.get("k", "rsa").lower() == "rsa":
            checks.append(
                AuditCheck(
                    "DKIM",
                    "WARN",
                    10,
                    20,
                    f"Selector '{sel}' appears to use a short RSA key (<2048 bits).",
                    "Rotate DKIM key to 2048-bit RSA (or Ed25519 where supported).",
                )
            )
        else:
            valid_count += 1

    if valid_count > 0:
        checks.append(
            AuditCheck(
                "DKIM",
                "PASS",
                20,
                20,
                f"Verified {valid_count} active DKIM selector record(s).",
                "Rotate DKIM keys periodically (e.g., every 6-12 months).",
            )
        )
    return checks


def audit_domain_records(
    domain: str,
    spf_records: Sequence[str] = (),
    dmarc_records: Sequence[str] = (),
    dkim_selectors: Optional[Dict[str, str]] = None,
) -> DomainReport:
    spf_checks, lookups = audit_spf(domain, spf_records)
    dmarc_checks = audit_dmarc(domain, dmarc_records)
    dkim_checks = audit_dkim(domain, dkim_selectors or {})
    all_checks = spf_checks + dmarc_checks + dkim_checks
    score = sum(c.points for c in all_checks)
    max_score = 100
    return DomainReport(
        domain=domain,
        score=min(score, max_score),
        max_score=max_score,
        grade=_grade(min(score, max_score), max_score),
        checks=all_checks,
        spf_dns_lookups=lookups,
    )


def format_markdown(reports: Sequence[DomainReport]) -> str:
    lines = ["# Email Authentication & Spoofing-Risk Audit", ""]
    for r in reports:
        lines.extend(
            [
                f"## `{r.domain}` — Grade **{r.grade}** ({r.score}/{r.max_score})",
                "",
                "| Control | Status | Score | Finding | Remediation |",
                "| :--- | :---: | ---: | :--- | :--- |",
            ]
        )
        for c in r.checks:
            lines.append(f"| {c.control} | **{c.status}** | {c.points}/{c.max_points} | {c.finding} | {c.remediation} |")
        lines.append("")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline SPF/DMARC/DKIM email authentication auditor.")
    parser.add_argument("input_json", help="Path to JSON snapshot containing domain records.")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--min-score", type=int, default=0, help="Exit 1 if any domain scores below this threshold.")
    args = parser.parse_args(argv)

    data = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    entries = data if isinstance(data, list) else [data]
    reports = [
        audit_domain_records(
            domain=str(item["domain"]),
            spf_records=item.get("spf", []),
            dmarc_records=item.get("dmarc", []),
            dkim_selectors=item.get("dkim", {}),
        )
        for item in entries
    ]

    if args.format == "json":
        print(json.dumps([asdict(r) for r in reports], indent=2))
    elif args.format == "markdown":
        print(format_markdown(reports), end="")
    else:
        for r in reports:
            print(f"{r.domain}: Grade {r.grade} ({r.score}/{r.max_score}) | SPF lookups={r.spf_dns_lookups}")
            for c in r.checks:
                print(f"  [{c.status}] {c.control}: {c.finding}")

    if any(r.score < args.min_score for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
