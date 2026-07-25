# Analysis Report — Mini Project 1: Phishing Mail

## 1. Introduction
This report documents the manual and automated analysis of five sample
emails (four synthetic phishing samples + one legitimate sample for
comparison) using the rule-based detector in `phishing_analyzer.py`.

## 2. Methodology
Each `.eml` file was parsed to extract headers (`From`, `Reply-To`,
`Subject`, `Date`) and body content. Nine independent heuristics were
applied, each contributing points to a 0–100 risk score:

1. Sender display name vs. domain mismatch
2. Urgency / pressure language
3. Generic greeting ("Dear Customer")
4. Link text vs. actual `href` mismatch
5. Suspicious top-level domains / raw IP links
6. Requests for sensitive information (password, OTP, card data)
7. `Reply-To` differing from `From`
8. Look-alike / free-mail `Reply-To` domains
9. Business Email Compromise (BEC) language (gift cards, "keep this
   confidential", urgent wire transfers)

## 3. Results

| Sample | Score | Verdict |
|---|---|---|
| legit_01_order_confirmation.eml | 0/100 | Looks Legitimate |
| phish_01_account_verification.eml | 95/100 | High Risk |
| phish_02_ceo_gift_card_scam.eml | 55/100 | High Risk |
| phish_03_password_expiry.eml | 55/100 | High Risk |
| phish_04_delivery_failed.eml | 65/100 | High Risk |

## 4. Sample-by-sample breakdown

### phish_01_account_verification.eml — "SecureBank" (95/100)
The classic credential-harvesting template: a spoofed brand name on a
domain that has nothing to do with the real bank, an artificial 24-hour
deadline, a link whose visible text (`securebank.com`) does not match
its real destination (a raw IP address), and a direct request for a
password and OTP. Every major phishing indicator fires on this sample —
it is the textbook case.

### phish_02_ceo_gift_card_scam.eml — BEC / gift card scam (55/100)
This is a **Business Email Compromise** variant rather than a mass
phishing blast. There's no malicious link at all — the payload is pure
social engineering: impersonating an executive, creating urgency
("I'm in a meeting, can't talk"), isolating the target ("keep this
between us"), and asking for something that's hard to trace (gift card
codes) instead of a bank transfer. This sample shows why link-scanning
alone is not enough — the detector needed a dedicated BEC-language rule
to catch it.

### phish_03_password_expiry.eml — fake IT helpdesk (55/100)
Targets an employee rather than a retail customer. Uses a `.xyz` domain
(a strong indicator, since legitimate corporate IT rarely uses low-cost
TLDs) and social-proof language ("automated message, do not reply") to
discourage the victim from questioning it.

### phish_04_delivery_failed.eml — fake courier (65/100)
A "redelivery fee" scam. The interesting detail is the **link
mismatch**: the visible text shows the real courier's `.com` domain,
but the actual link goes to an unrelated `.top` payment-harvesting
domain — a very common pattern in SMS/email delivery scams.

### legit_01_order_confirmation.eml — control sample (0/100)
No urgency language, personalized greeting ("Hi Rahul"), and the link
text matches its destination domain exactly. Used to confirm the
detector doesn't produce false positives on ordinary transactional
email.

## 5. Limitations of a rules-based approach
- Heuristics can be evaded by an attacker who removes obvious keywords
  or matches the link text to the href while still pointing to a
  malicious domain.
- No real-time reputation check (this project doesn't call any external
  API/network service — it is fully offline for safety and
  reproducibility).
- Doesn't verify SPF/DKIM/DMARC authentication results, which a real
  mail gateway would check first.
- A production system would combine this kind of rule engine with
  sender-authentication checks, URL-reputation lookups, and a trained
  ML classifier for cases that don't match a known pattern.

## 6. Conclusion
Across the four synthetic phishing samples, the detector correctly
identified the two dominant phishing archetypes: **mass credential
phishing** (fake brand, fake urgency, malicious link) and **targeted
BEC social engineering** (impersonation + isolation + unusual payment
request). The legitimate sample produced a clean 0/100 score, showing
the ruleset is discriminating rather than flagging everything as
suspicious.
