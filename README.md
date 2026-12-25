# Mini Project 1: Phishing Mail Analysis

An educational, defensive project that builds a **rule-based phishing
detector in Python**: it parses raw `.eml` files, runs nine heuristic
checks against the headers and body, and scores each email **0–100** with a
verdict and the exact reasons flagged — mirroring the reasoning a human
analyst would use.

> **Note:** All sample emails in this repository are **synthetic /
> fictional**, created purely for educational analysis. No real
> organisations, people, or malicious infrastructure are referenced. This
> project is for learning defensive security skills only — it does not send
> emails to anyone, and the analyzer only reads local files.

## What phishing is

Phishing is a social-engineering attack where an attacker impersonates a
trusted entity (a bank, an employer, a delivery company, IT support) to
trick a victim into revealing credentials, paying money, or installing
malware. It usually arrives by email and relies on psychological pressure
rather than technical exploits.

## Detection rules

Each triggered rule adds points to the risk score:

| # | Rule | Points |
|---|---|---|
| 1 | Sender display name / domain mismatch | 15 |
| 2 | Urgency / pressure language ("24 hours", "act now", …) | 10 |
| 3 | Generic greeting ("Dear Customer", …) | 10 |
| 4 | Link text vs. actual `href` mismatch | 20 |
| 5 | Suspicious TLD (`.xyz`, `.top`, `.info`, …) / raw-IP link | 10 / 15 |
| 6 | Requests for sensitive info (password, OTP, card number, CVV, …) | 10 |
| 7 | `Reply-To` differs from `From` | 5 |
| 8 | Look-alike / free-mail `Reply-To` domain | 10 |
| 9 | Business Email Compromise language (gift cards, wire transfer, "keep this between us") | 15 |

Verdicts: **≥ 50** High Risk – Likely Phishing · **≥ 25** Medium Risk ·
**> 0** Low Risk · **0** Looks Legitimate.

## Project structure

```
Mini-Project-Phishing/
├── README.md
├── phishing_analyzer.py    # CLI tool that scores an .eml file for phishing indicators
├── requirements.txt        # optional (see below)
├── report/
│   └── ANALYSIS_REPORT.md  # written analysis of each sample email
└── sample_emails/
    ├── legit_01_order_confirmation.eml
    ├── phish_01_account_verification.eml
    ├── phish_02_ceo_gift_card_scam.eml
    ├── phish_03_password_expiry.eml
    └── phish_04_delivery_failed.eml
```

## Tools & tech

- **Python 3, standard library only** (`email`, `re`, `argparse`) — the
  analyzer needs no third-party packages. `requirements.txt` lists
  `tabulate` for convenience if you want to extend the project; it is not
  imported by the current code.

## How to run

```bash
# Analyze a single sample
python phishing_analyzer.py sample_emails/phish_01_account_verification.eml

# Analyze every sample in the folder and print a summary table
python phishing_analyzer.py --scan-dir sample_emails
```

### Results on the included samples

From `report/ANALYSIS_REPORT.md`:

| Sample | Score | Verdict |
|---|---|---|
| `legit_01_order_confirmation.eml` | 0/100 | Looks Legitimate |
| `phish_01_account_verification.eml` | 95/100 | High Risk |
| `phish_02_ceo_gift_card_scam.eml` | 55/100 | High Risk |
| `phish_03_password_expiry.eml` | 55/100 | High Risk |
| `phish_04_delivery_failed.eml` | 65/100 | High Risk |

## Learning outcomes

- Read and parse raw email source (headers + MIME body).
- Recognise the standard social-engineering playbook used in phishing.
- Build a rules-based detector and understand its limits: heuristics catch
  obvious cases, while a modern SOC also uses URL-reputation feeds, sender
  authentication (SPF/DKIM/DMARC), and machine-learning classifiers.
- Practise responsible research using synthetic samples instead of live
  malicious mail.

## Related project

[`Mini-Project-1Phishing`](https://github.com/vikramsingh617/Mini-Project-1Phishing)
is the companion awareness-focused project: annotated fictional phishing
samples, social-engineering technique breakdowns, and an email-header
analyzer (SPF/DKIM/DMARC, `Return-Path`/`Reply-To` mismatches).

## Ethical note

Never use techniques learned here to craft or send real phishing emails.
This project is strictly for defensive awareness and detection practice.

## Author

**Vikram Singh**
- GitHub: https://github.com/vikramsingh617
- LinkedIn: http://www.linkedin.com/in/vikramsingh617
