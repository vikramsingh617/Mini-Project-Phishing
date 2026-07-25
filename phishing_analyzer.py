#!/usr/bin/env python3
"""
phishing_analyzer.py
---------------------
A rule-based CLI tool that analyzes raw .eml files and scores them for
common phishing / social-engineering indicators.

Educational project — analyzes local sample files only. Does not send,
scrape, or interact with any live mailbox or network.

Usage:
    python phishing_analyzer.py <path_to_email.eml>
    python phishing_analyzer.py --scan-dir <folder_of_eml_files>
"""

import argparse
import email
import os
import re
import sys
from email.message import Message
from email.utils import parseaddr


# --------------------------------------------------------------------------
# Keyword lists used by the heuristics below
# --------------------------------------------------------------------------
URGENCY_WORDS = [
    "urgent", "immediately", "24 hours", "48 hours", "as soon as possible",
    "asap", "act now", "verify now", "suspended", "account will be locked",
    "action required", "final notice", "expires today", "limited time",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear member",
    "dear account holder",
]

SENSITIVE_INFO_WORDS = [
    "password", "otp", "one-time-password", "one time password",
    "card number", "cvv", "ssn", "social security", "pin number",
    "login credentials",
]

SUSPICIOUS_TLDS = [".info", ".top", ".xyz", ".click", ".co", ".online", ".loan"]

FREE_MAIL_REPLY_DOMAINS = [
    "outlook-mail.co", "mailinator-clone.info", "gmail-relay.co",
]


def get_header(msg: Message, name: str) -> str:
    value = msg.get(name, "")
    return value or ""


def extract_body_text(msg: Message) -> str:
    """Pull plain text out of a (possibly multipart) email message."""
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        parts.append(payload.decode(errors="ignore"))
                except Exception:
                    continue
        return "\n".join(parts)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            return payload.decode(errors="ignore")
        return msg.get_payload() or ""


def strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text)


def find_links(html_text: str):
    """Return list of (visible_text, href) tuples from anchor tags."""
    pattern = re.compile(
        r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL
    )
    results = []
    for href, text in pattern.findall(html_text):
        clean_text = re.sub(r"<[^>]+>", "", text).strip()
        results.append((clean_text, href.strip()))
    return results


def domain_of(addr_or_url: str) -> str:
    addr_or_url = addr_or_url.strip()
    if "@" in addr_or_url:
        return addr_or_url.split("@")[-1].lower()
    m = re.search(r"https?://([^/]+)", addr_or_url)
    if m:
        return m.group(1).lower()
    return addr_or_url.lower()


# --------------------------------------------------------------------------
# Individual detection rules — each returns (points, reason) or None
# --------------------------------------------------------------------------
def rule_sender_display_mismatch(msg):
    from_header = get_header(msg, "From")
    display_name, addr = parseaddr(from_header)
    if not display_name or not addr:
        return None
    trusted_brand_words = [
        "bank", "support", "security", "helpdesk", "it ", "admin",
        "delivery", "paypal", "amazon", "microsoft", "apple",
    ]
    lowered_name = display_name.lower()
    domain = domain_of(addr)
    if any(w in lowered_name for w in trusted_brand_words):
        # Domain looks unrelated to a "trusted" display name -> suspicious
        if not any(tld in domain for tld in [".com"]) or any(
            sus in domain for sus in SUSPICIOUS_TLDS
        ):
            return (
                15,
                f'Sender display name / domain mismatch\n'
                f'      "{display_name}" <{addr}>',
            )
    return None


def rule_urgency_language(msg, body_text):
    subject = get_header(msg, "Subject").lower()
    combined = (subject + " " + body_text).lower()
    hits = [w for w in URGENCY_WORDS if w in combined]
    if hits:
        return (10, f'Urgency language detected: {", ".join(repr(h) for h in hits[:3])}')
    return None


def rule_generic_greeting(body_text):
    lowered = body_text.lower()
    for greeting in GENERIC_GREETINGS:
        if greeting in lowered:
            return (10, f'Generic greeting detected: "{greeting.title()}"')
    return None


def rule_link_mismatch(html_body):
    links = find_links(html_body)
    mismatches = []
    for text, href in links:
        if text.startswith("http") and href.startswith("http"):
            if domain_of(text) != domain_of(href):
                mismatches.append((text, href))
    if mismatches:
        text, href = mismatches[0]
        return (
            20,
            f"Link text/href mismatch found ({len(mismatches)} link"
            f"{'s' if len(mismatches) != 1 else ''})\n"
            f"      text: \"{text}\" -> href: {href}",
        )
    return None


def rule_suspicious_domain(html_body, msg):
    urls = re.findall(r'href=["\'](https?://[^"\']+)["\']', html_body, re.IGNORECASE)
    from_domain = domain_of(get_header(msg, "From"))
    all_domains = urls + [get_header(msg, "From")]
    for d in [domain_of(u) for u in urls] + [from_domain]:
        if any(d.endswith(tld) for tld in SUSPICIOUS_TLDS):
            return (10, f"Suspicious top-level domain used: {d}")
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}", d):
            return (15, f"Raw IP address used instead of a domain name: {d}")
    return None


def rule_sensitive_info_request(body_text):
    lowered = body_text.lower()
    hits = [w for w in SENSITIVE_INFO_WORDS if w in lowered]
    if hits:
        unique = sorted(set(hits))
        return (10, f'Requests sensitive information: {", ".join(unique)}')
    return None


def rule_reply_to_mismatch(msg):
    from_addr = parseaddr(get_header(msg, "From"))[1]
    reply_to = parseaddr(get_header(msg, "Reply-To"))[1]
    if reply_to and from_addr and domain_of(reply_to) != domain_of(from_addr):
        return (
            5,
            f"Reply-To differs from From header\n"
            f"      From: {from_addr}  Reply-To: {reply_to}",
        )
    return None


def rule_free_or_lookalike_reply_domain(msg):
    reply_to = parseaddr(get_header(msg, "Reply-To"))[1]
    if reply_to:
        d = domain_of(reply_to)
        if any(bad in d for bad in FREE_MAIL_REPLY_DOMAINS):
            return (10, f"Reply-To domain is a known look-alike/free-mail pattern: {d}")
    return None


def rule_money_or_gift_card_request(body_text):
    lowered = body_text.lower()
    triggers = ["gift card", "wire transfer", "reimburse", "confidential", "keep this between us"]
    hits = [t for t in triggers if t in lowered]
    if hits:
        return (15, f'Business Email Compromise (BEC) language detected: {", ".join(hits)}')
    return None


RULES_NEEDING_MSG_ONLY = [rule_sender_display_mismatch, rule_reply_to_mismatch, rule_free_or_lookalike_reply_domain]
RULES_NEEDING_BODY = [rule_urgency_language]
RULES_NEEDING_BODY_ONLY = [rule_generic_greeting, rule_sensitive_info_request, rule_money_or_gift_card_request]
RULES_NEEDING_HTML = [rule_link_mismatch]
RULES_NEEDING_HTML_MSG = [rule_suspicious_domain]


def analyze_email(path: str):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read()
    msg = email.message_from_string(raw)

    raw_body = extract_body_text(msg)
    plain_body = strip_html(raw_body)

    findings = []

    for rule in RULES_NEEDING_MSG_ONLY:
        result = rule(msg)
        if result:
            findings.append(result)

    for rule in RULES_NEEDING_BODY:
        result = rule(msg, plain_body)
        if result:
            findings.append(result)

    for rule in RULES_NEEDING_BODY_ONLY:
        result = rule(plain_body)
        if result:
            findings.append(result)

    for rule in RULES_NEEDING_HTML:
        result = rule(raw_body)
        if result:
            findings.append(result)

    for rule in RULES_NEEDING_HTML_MSG:
        result = rule(raw_body, msg)
        if result:
            findings.append(result)

    score = sum(points for points, _ in findings)
    score = min(score, 100)

    if score >= 50:
        verdict = "HIGH RISK - Likely Phishing"
    elif score >= 25:
        verdict = "MEDIUM RISK - Suspicious, review carefully"
    elif score > 0:
        verdict = "LOW RISK - Minor red flags"
    else:
        verdict = "LOOKS LEGITIMATE - No indicators triggered"

    return findings, score, verdict


def print_report(path: str, findings, score: int, verdict: str):
    print(f"Analyzing: {os.path.basename(path)}")
    print("-" * 60)
    if not findings:
        print("No phishing indicators triggered.")
    for points, reason in findings:
        print(f"[+{points}] {reason}")
    print("-" * 60)
    print(f"RISK SCORE: {score} / 100")
    print(f"VERDICT: {verdict}")
    print()


def main():
    parser = argparse.ArgumentParser(description="Heuristic phishing email analyzer")
    parser.add_argument("email_file", nargs="?", help="Path to a single .eml file")
    parser.add_argument("--scan-dir", help="Analyze every .eml file in a folder")
    args = parser.parse_args()

    if args.scan_dir:
        files = sorted(
            os.path.join(args.scan_dir, f)
            for f in os.listdir(args.scan_dir)
            if f.endswith(".eml")
        )
        if not files:
            print(f"No .eml files found in {args.scan_dir}")
            sys.exit(1)
        summary = []
        for path in files:
            findings, score, verdict = analyze_email(path)
            print_report(path, findings, score, verdict)
            summary.append((os.path.basename(path), score, verdict))

        print("=" * 60)
        print("SUMMARY")
        print("=" * 60)
        for name, score, verdict in summary:
            print(f"{name:<45} {score:>3}/100  {verdict}")

    elif args.email_file:
        findings, score, verdict = analyze_email(args.email_file)
        print_report(args.email_file, findings, score, verdict)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
