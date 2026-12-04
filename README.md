<div align="center">

<img src="banner.jpg" alt="PhishGuard AI Banner" width="900">

# PhishGuard AI

**Bengali + English Phishing Detection Tool**

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="220">

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-3.0.5-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Telegram  : https://t.me/Hunter_1B4H14
Website   : https://darkibrahim193-tech.github.io/
```

</div>

**PhishGuard AI** checks suspicious SMS, WhatsApp, Messenger and email
messages — plus the links inside them — in **English, Bengali script and
Banglish** (Bengali written in Latin letters). It is built for the
phishing patterns people in Bangladesh actually receive: fake bKash /
Nagad / Rocket messages, OTP and PIN theft, account-block threats,
lottery and prize scams, advance-fee fraud, and look-alike login links.

Everything runs **100% offline** on your own device. No message, link or
personal data is ever sent anywhere, and links are analysed without
being opened.

> **Honest note on "AI":** PhishGuard AI uses an explainable
> smart-scoring engine, not a cloud AI service. Every point in the score
> comes from a named signal, and the report lists each signal in plain
> English, so you can see exactly why a message was flagged. No API key,
> no internet, no account needed.

> **This is a helper, not a guarantee.** A low score does not prove a
> message is safe, and a high score does not prove it is fraud. Never
> share an OTP, PIN or password with anyone — no real bank or
> mobile-banking service ever asks for them.

## What it detects

| Signal | Examples |
| --- | --- |
| OTP / PIN / password requests | English, Bengali script and Banglish wording |
| Account-block threats + false urgency | "blocked within 24 hours", short deadlines |
| Prize / lottery / free-money lures | Including advance-fee fraud combinations |
| Send-money / pay-fee-first requests | Registration fee, delivery charge, advance payment |
| Brand impersonation | bKash, Nagad, Rocket, banks, Facebook, Google, PayPal and more |
| Click / login / verify pressure | Including KYC-update bait |
| Sensitive-info requests | NID, date of birth, card number, mother's name |
| Dangerous links | Look-alike and misspelled brand domains, raw IP links, shorteners, risky domain endings, punycode, `@` tricks, phishing keywords |
| Contact tricks | Personal mobile numbers given instead of official channels |

Each signal adds points to a 0–100 risk score:

- **0–19** → `NO STRONG PHISHING SIGNS`
- **20–44** → `LOW RISK - STAY CAREFUL`
- **45–69** → `SUSPICIOUS`
- **70–100** → `LIKELY PHISHING`

The menu and report are English-only, so nothing renders broken in a
phone terminal. Bengali is understood on the input side and is never
printed back.

## Requirements

- Python 3.8 or newer. No third-party packages.
- Works on Kali Linux, Kali NetHunter, Arch Linux and Termux.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/phishguard-ai.git
```

```bash
cd phishguard-ai
```

```bash
python3 phishguard_ai.py
```

## Usage

Interactive menu (ISF-style, numbered 01–04):

```bash
python3 phishguard_ai.py
```

Check a message directly:

```bash
python3 phishguard_ai.py --text "Your account will be blocked. Share your OTP now"
```

Check a link (analysed offline, never opened):

```bash
python3 phishguard_ai.py --url "http://bkash-verify-login.xyz"
```

Check a message from a file, with JSON output:

```bash
python3 phishguard_ai.py --file message.txt --json
```

See it catch English, Bengali and Banglish phishing:

```bash
python3 phishguard_ai.py --demo
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author

**DARK IBRAHIM** — Cyber Security Expert & Bug Hunter

- GitHub: https://github.com/darkibrahim193-tech
- Telegram: https://t.me/Hunter_1B4H14
- Website: https://darkibrahim193-tech.github.io/

## Disclaimer

PhishGuard AI is strictly for educational purposes and defensive,
authorized security awareness only. It helps users recognise phishing;
it does not create phishing content. DARK IBRAHIM is not responsible for
any misuse of this tool.

## License

MIT — see [LICENSE](LICENSE).
