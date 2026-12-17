# eml-triage

**English** | [Русский](README.md)

Small CLI tool for quick phishing triage of `.eml` files.

I made it to practice email header analysis and automate the boring first look.

## Features

- parses basic headers (From, Reply-To, Return-Path, Subject, Date)
- extracts SPF/DKIM/DMARC results from `Authentication-Results`
- extracts URLs from message body
- flags simple suspicious indicators:
  - domain mismatch (From vs Reply-To / Return-Path)
  - failed auth checks
  - IP-based URLs, plain HTTP links, `@` in URL
  - suspicious keywords
  - risky attachment names / double extensions
- prints a short report and can export JSON

## Usage

```bash
python3 triage.py samples/phishing.eml
```

JSON output:

```bash
python3 triage.py samples/phishing.eml --json report.json
```

## Sample

There is a harmless sample in `samples/phishing.eml` for demo.

## Limitations

- This is not a full mail security gateway.
- It only does basic static checks.
- Header spoofing and obfuscation can bypass simple rules.
