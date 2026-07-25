# Mini Project 1: Phishing Mail Analysis

## Objective
Understand how phishing emails are structured and learn to identify common
social-engineering techniques used in phishing attacks. This project builds
awareness and helps recognize fraudulent communication in real-world
scenarios.

> **Note:** All sample emails in this repository are **synthetic / fictional**
> examples created purely for educational analysis. No real organizations,
> real people, or real malicious infrastructure are referenced. This project
> is for learning defensive security skills only — it does not send emails
> to anyone.

## What phishing is
Phishing is a social-engineering attack where an attacker impersonates a
trusted entity (a bank, an employer, a delivery company, IT support, etc.)
to trick a victim into revealing credentials, paying money, or installing
malware. Attacks usually arrive by email and rely on psychological pressure
rather than technical exploits.

## Common red flags covered in this project
| Category | Example indicator |
|---|---|
| Sender spoofing | Display name doesn't match the actual email domain |
| Urgency / fear | "Your account will be suspended in 24 hours" |
| Generic greeting | "Dear Customer" instead of your real name |
| Mismatched links | Link text says one domain, `href` points to another |
| Suspicious domains | Look-alike domains (`paypa1.com`, `secure-login-bank.co`) |
| Requests for sensitive info | Asking for passwords, OTPs, card numbers via email |
| Poor grammar / formatting | Odd spacing, broken logos, inconsistent fonts |
| Unexpected attachments | `.exe`, `.zip`, macro-enabled `.docm` files |
| Reply-to mismatch | `Reply-To` header differs from the `From` header |

## Project structure
```
phishing-mail-analysis/
├── README.md                  <- this file
├── phishing_analyzer.py       <- CLI tool that scores an email for phishing indicators
├── requirements.txt
├── report/
│   └── ANALYSIS_REPORT.md     <- written analysis of each sample email
└── sample_emails/
    ├── legit_01_order_confirmation.eml
    ├── phish_01_account_verification.eml
    ├── phish_02_ceo_gift_card_scam.eml
    ├── phish_03_password_expiry.eml
    └── phish_04_delivery_failed.eml
```

## How it works
`phishing_analyzer.py` parses a `.eml` file with Python's built-in `email`
library and runs a set of independent detection rules (regex + heuristics)
against the headers and body. Each triggered rule adds points to a risk
score, and the script prints a verdict with the exact reasons that were
flagged — the same reasoning a human analyst would use.

## Usage
```bash
pip install -r requirements.txt

# Analyze a single sample
python phishing_analyzer.py sample_emails/phish_01_account_verification.eml

# Analyze every sample in the folder and print a summary table
python phishing_analyzer.py --scan-dir sample_emails
```

### Example output
```
$ python phishing_analyzer.py sample_emails/phish_01_account_verification.eml

Analyzing: phish_01_account_verification.eml
------------------------------------------------------------
[+15] Sender display name / domain mismatch
      "SecureBank Support" <notify@secure-bank-alerts.info>
[+10] Urgency language detected: "24 hours", "immediately"
[+10] Generic greeting detected: "Dear Customer"
[+20] Link text/href mismatch found (1 link)
      text: "https://securebank.com/login" -> href: http://185.212.xx.xx/sb/login
[+10] Requests sensitive information: password, OTP
[+5]  Reply-To differs from From header
------------------------------------------------------------
RISK SCORE: 70 / 100
VERDICT: HIGH RISK - Likely Phishing
```

## Learning outcomes
- Read and parse raw email source (headers + MIME body).
- Recognize the standard social-engineering playbook used in phishing.
- Build a rules-based detector and understand its strengths/limits
  (heuristics like this catch obvious cases but a modern SOC also uses
  URL reputation feeds, sender authentication — SPF/DKIM/DMARC — and
  machine-learning classifiers for harder cases).
- Practice responsible research: analyzing *synthetic* phishing samples
  instead of live/real malicious mail.

## Ethical note
Never use techniques learned here to craft or send real phishing emails.
This project is strictly for defensive awareness and detection practice.
