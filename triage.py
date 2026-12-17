#!/usr/bin/env python3

import argparse
import email
import json
import os
import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "urgent",
    "immediately",
    "verify your account",
    "password",
    "suspended",
    "invoice",
    "payment",
    "click here",
    "login",
    "confirm",
]

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def load_message(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_text(msg):
    parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
    else:
        if msg.get_content_type() == "text/plain":
            try:
                parts.append(msg.get_content())
            except Exception:
                pass
    return "\n".join(parts)


def extract_urls(text):
    urls = URL_RE.findall(text or "")
    clean = []
    for u in urls:
        clean.append(u.rstrip(").,;>"))
    seen = set()
    out = []
    for u in clean:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def parse_auth_results(msg):
    headers = msg.get_all("Authentication-Results", [])
    joined = " ".join(headers).lower()
    result = {}
    for key in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{key}=([a-z0-9_-]+)", joined)
        result[key] = m.group(1) if m else "not found"
    return result


def domain_from_addr(value):
    m = re.search(r"@([A-Za-z0-9.\-]+)", value or "")
    return m.group(1).lower() if m else ""


def analyze(msg, text):
    findings = []
    score = 0

    from_raw = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    subject = msg.get("Subject", "")
    return_path = msg.get("Return-Path", "")

    from_domain = domain_from_addr(from_raw)
    reply_domain = domain_from_addr(reply_to)
    return_domain = domain_from_addr(return_path)

    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")
        score += 2

    if return_domain and from_domain and return_domain != from_domain:
        findings.append(f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})")
        score += 1

    auth = parse_auth_results(msg)
    for k, v in auth.items():
        if v in ("fail", "softfail", "temperror", "permerror"):
            findings.append(f"{k.upper()} result: {v}")
            score += 2
        elif v == "not found":
            findings.append(f"{k.upper()} result not present")

    urls = extract_urls(text)
    for u in urls:
        p = urlparse(u)
        host = p.hostname or ""
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            findings.append(f"URL uses IP address: {u}")
            score += 2
        if host.count(".") > 3:
            findings.append(f"URL has many subdomains: {u}")
            score += 1
        if p.scheme == "http":
            findings.append(f"Plain HTTP URL: {u}")
            score += 1
        if "@" in u:
            findings.append(f"URL contains @: {u}")
            score += 2

    lower_text = (subject + "\n" + text).lower()
    hits = [w for w in SUSPICIOUS_WORDS if w in lower_text]
    if hits:
        findings.append("suspicious keywords: " + ", ".join(hits[:8]))
        score += min(len(hits), 4)

    attachments = []
    for part in msg.walk():
        name = part.get_filename()
        if name:
            attachments.append(name)
            lower = name.lower()
            if lower.endswith((".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".hta", ".iso", ".img")):
                findings.append(f"risky attachment name: {name}")
                score += 3
            if lower.count(".") >= 2:
                findings.append(f"attachment has double extension: {name}")
                score += 2

    if score >= 7:
        verdict = "high"
    elif score >= 3:
        verdict = "medium"
    else:
        verdict = "low"

    return {
        "from": from_raw,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "date": msg.get("Date", ""),
        "auth": auth,
        "urls": urls,
        "attachments": attachments,
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }


def print_report(report, path):
    print(f"file: {path}")
    print(f"subject: {report['subject']}")
    print(f"from: {report['from']}")
    print(f"reply-to: {report['reply_to']}")
    print(f"date: {report['date']}")
    print(f"verdict: {report['verdict']} (score {report['score']})")
    print("auth:")
    for k, v in report["auth"].items():
        print(f"  - {k}: {v}")
    print("urls:")
    if report["urls"]:
        for u in report["urls"]:
            print(f"  - {u}")
    else:
        print("  - none")
    print("attachments:")
    if report["attachments"]:
        for a in report["attachments"]:
            print(f"  - {a}")
    else:
        print("  - none")
    print("findings:")
    if report["findings"]:
        for f in report["findings"]:
            print(f"  - {f}")
    else:
        print("  - no obvious indicators found")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("eml")
    parser.add_argument("--json", dest="json_path")
    args = parser.parse_args()

    if not os.path.exists(args.eml):
        raise SystemExit("file not found")

    msg = load_message(args.eml)
    text = get_text(msg)
    report = analyze(msg, text)
    print_report(report, args.eml)

    if args.json_path:
        with open(args.json_path, "w") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"json saved to {args.json_path}")


if __name__ == "__main__":
    main()
