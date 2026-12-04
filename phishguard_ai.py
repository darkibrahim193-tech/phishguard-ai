#!/usr/bin/env python3
"""
PhishGuard AI - Bengali + English Phishing Detection Tool

Detects phishing signs in SMS, WhatsApp, Messenger, email text and URLs
written in English, Bengali script, or Banglish (Bengali written in Latin
letters). Everything runs offline on the user's own device: no message,
link or personal data is ever sent anywhere.

How it works: an explainable smart-scoring engine. Every point in the
score comes from a named signal, and the report lists each signal in
plain English, so the user can see exactly why a message was flagged.
It is not a cloud AI service and needs no API key or internet.

Display rule: the menu and report are English-only, so nothing renders
broken in a phone terminal. Bengali is understood on the input side
(detection patterns) and is never printed back.

IMPORTANT: This is a defensive helper, not a guarantee. A low score does
not prove a message is safe, and a high score does not prove it is
fraud. Never share an OTP, PIN or password with anyone - no real bank or
mobile-banking service ever asks for them.

Copyright (c) 2026 DARK IBRAHIM. Released under the MIT License.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import sys
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

__author__ = "DARK IBRAHIM"
__version__ = "3.0.5"
__license__ = "MIT"

EXIT_OK, EXIT_ERROR, EXIT_INTERRUPTED = 0, 1, 130

# ==========================================================
#  THEME (DARK IBRAHIM look, narrow-phone friendly)
# ==========================================================
GREEN, CYAN, PINK = 46, 51, 201
RED, ORANGE, YELLOW, WHITE, GRAY = 196, 208, 226, 255, 244

USE_COLOR = False


def init_color(force_off: bool = False) -> None:
    global USE_COLOR
    USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ and not force_off
    if USE_COLOR and os.name == "nt":
        os.system("")


def paint(text: str, color: int | None = None, bold: bool = False) -> str:
    if not USE_COLOR:
        return text
    codes = "\033[1m" if bold else ""
    if color is not None:
        codes += f"\033[38;5;{color}m"
    return f"{codes}{text}\033[0m"


def term_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns


def _box_top(title: str, w: int) -> str:
    label = f" {title} "
    left = max(2, (w - len(label)) // 2)
    right = max(0, w - left - len(label))
    return paint("┌" + "─" * left, RED) + paint(label, RED, bold=True) + paint("─" * right + "┐", RED)


def _box_row(text: str, w: int, colour: int = WHITE) -> str:
    plain = text[: w - 2]
    return paint("│", RED) + paint(plain.ljust(w - 2), colour) + paint("│", RED)


def _box_bottom(w: int) -> str:
    return paint("└" + "─" * w + "┘", RED)


def banner() -> str:
    """ISF-style banner: black, red boxes, cyan labels, yellow numbers."""
    w = max(40, min(term_width() - 2, 56))
    rows = [
        paint("PHISHGUARD AI".center(w + 2), RED, bold=True),
        paint("Bengali + English Phishing Detection".center(w + 2), WHITE, bold=True),
        _box_top("DARK IBRAHIM", w),
        paint("│", RED) + paint(" Version  : ", CYAN) + paint(f"v{__version__}".ljust(12), WHITE)
        + paint("Author   : ", CYAN) + paint("DARK IBRAHIM".ljust(w - 35), WHITE) + paint("│", RED),
        paint("│", RED) + paint(" GitHub   : ", CYAN)
        + paint("github.com/darkibrahim193-tech".ljust(w - 12), WHITE) + paint("│", RED),
        paint("│", RED) + paint(" Telegram : ", CYAN)
        + paint("https://t.me/Hunter_1B4H14".ljust(w - 12), WHITE) + paint("│", RED),
        paint("│", RED) + paint(" Title    : ", CYAN)
        + paint("Cyber Security Expert & Bug Hunter".ljust(w - 12), WHITE) + paint("│", RED),
        _box_bottom(w),
    ]
    return "\n".join(rows)


# ==========================================================
#  TEXT NORMALISATION + LANGUAGE DETECTION
# ==========================================================
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍﻿"), None)
BENGALI_RE = re.compile(r"[ঀ-৿]")
URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>()\[\]\"']+"
    r"|\b[a-z0-9][a-z0-9-]*\.(?:com|net|org|bd|xyz|top|click|site|online|info|io|me|link|live|shop|vip|buzz|work|fun|icu|monster|rest|quest|sbs|cfd|bond|cyou)\b[^\s<>()\[\]\"']*",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"(?:\+?880|0)1[3-9]\d{8}\b")

BANGLISH_MARKERS = {
    "apnar", "apni", "account", "bondho", "korun", "kore", "din", "diben",
    "pathan", "taka", "paben", "jitchen", "jitechen", "ekhoni", "ekhon",
    "click", "linke", "dhukun", "jachai", "gopon", "nombor", "number",
    "sotorko", "sabdan", "priyo", "grahok", "offer", "bonus", "free",
    "lagbe", "hobe", "na", "hole", "ajkei", "shesh", "sujog", "purushkar",
    "lottery", "bikash", "nogod", "nagad", "rocket", "bank", "sim",
}


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFC", text or "")
    text = text.translate(ZERO_WIDTH)
    return text.lower()


def detect_language(text: str) -> str:
    """Return 'Bengali', 'Banglish', 'English', 'Mixed' or 'Unknown'."""
    bn = len(BENGALI_RE.findall(text))
    words = re.findall(r"[a-z]+", normalise(URL_RE.sub(" ", text)))
    banglish = sum(1 for w in words if w in BANGLISH_MARKERS)
    latin = len(words)
    if bn >= 5 and latin >= 5:
        return "Mixed (Bengali + English)"
    if bn >= 3:
        return "Bengali"
    if banglish >= 2:
        return "Banglish"
    if latin >= 2:
        return "English"
    return "Unknown"


# ==========================================================
#  MESSAGE SIGNALS  (English + Bengali script + Banglish)
#  Bengali patterns below are INPUT patterns only.
#  They are matched, never printed.
# ==========================================================
@dataclass
class Finding:
    category: str
    points: int
    reason: str


# category -> (max points for the category, [(pattern, points, reason)])
SIGNALS: dict[str, tuple[int, list[tuple[str, int, str]]]] = {
    "credential_request": (40, [
        (r"\b(otp|one[- ]?time (?:password|code|pin)|verification code|security code)\b", 22,
         "Asks for an OTP / verification code"),
        (r"ওটিপি|ও\.টি\.পি|ভেরিফিকেশন কোড|যাচাই(করণ)? কোড", 22,
         "Asks for an OTP / verification code (Bengali)"),
        (r"\b(pin|password|passcode|cvv|secret (?:number|code))\b", 20,
         "Asks for a PIN / password / secret code"),
        (r"পিন( নম্বর| নাম্বার)?|পাসওয়ার্ড|গোপন (নম্বর|নাম্বার|কোড|সংখ্যা)", 20,
         "Asks for a PIN / password / secret code (Bengali)"),
        (r"\b(share|send|give|tell|provide|enter)\b[^.\n]{0,40}\b(otp|pin|password|code)\b", 18,
         "Tells you to share/send a secret code"),
        (r"(otp|pin|ওটিপি|পিন)[^.\n]{0,30}(din|pathan|bolun|দিন|পাঠান|বলুন|জানান)", 18,
         "Tells you to share/send a secret code"),
    ]),
    "urgency_threat": (26, [
        (r"\b(account|id|sim|card|wallet)\b[^.\n]{0,40}\b(blocked|suspended|closed|locked|deactivated|disabled|frozen)\b", 20,
         "Threatens that your account will be blocked/closed"),
        (r"(অ্যাকাউন্ট|একাউন্ট|সিম|কার্ড)[^.\n]{0,40}(বন্ধ|ব্লক|স্থগিত|লক|বাতিল)", 20,
         "Threatens that your account will be blocked/closed (Bengali)"),
        (r"\baccount (bondho|block|lock) (hobe|hoye|hye)\b|\baccount bondho\b", 20,
         "Threatens that your account will be blocked/closed (Banglish)"),
        (r"\b(urgent|immediately|right now|within \d+ (?:hours?|minutes?)|last (?:warning|chance)|final notice|act now|expire[sd]? (?:today|soon))\b", 12,
         "Creates false urgency / a short deadline"),
        (r"এখনই|আজই|জরুরি|শেষ (সুযোগ|সতর্কতা)|তা না হলে|নইলে|দ্রুত (করুন|যোগাযোগ)", 12,
         "Creates false urgency / a short deadline (Bengali)"),
        (r"\b(ekhoni|ajkei|shesh sujog|na hole|taratari)\b", 12,
         "Creates false urgency / a short deadline (Banglish)"),
    ]),
    "prize_lure": (26, [
        (r"\b(you (?:have )?won|winner|lottery|jackpot|prize|reward|gift card|cashback offer|free (?:money|recharge|internet|mb|gb))\b", 18,
         "Prize / lottery / free-money lure"),
        (r"জিতেছেন|জয়ী|পুরস্কার|লটারি|উপহার|ফ্রি (টাকা|রিচার্জ|ইন্টারনেট|এমবি)|ক্যাশব্যাক", 18,
         "Prize / lottery / free-money lure (Bengali)"),
        (r"\b(jitchen|jitechen|purushkar|lottery|free taka|free recharge)\b", 18,
         "Prize / lottery / free-money lure (Banglish)"),
        (r"\b(double (?:your )?money|guaranteed (?:profit|income)|daily income|earn \d+|investment (?:offer|opportunity))\b", 18,
         "Too-good-to-be-true money / investment promise"),
        (r"টাকা দ্বিগুণ|দ্বিগুণ টাকা|নিশ্চিত (লাভ|আয়)|প্রতিদিন আয়|বিনিয়োগে লাভ", 18,
         "Too-good-to-be-true money / investment promise (Bengali)"),
    ]),
    "payment_request": (26, [
        (r"\b(send (?:money|tk|taka)|pay (?:the )?(?:fee|charge|advance)|registration fee|processing fee|delivery charge|advance payment)\b", 18,
         "Asks you to send money / pay a fee first"),
        (r"টাকা পাঠান|টাকা পাঠাতে|ফি (দিন|পাঠান|জমা)|অগ্রিম টাকা|ডেলিভারি চার্জ|রেজিস্ট্রেশন ফি|প্রসেসিং ফি", 18,
         "Asks you to send money / pay a fee first (Bengali)"),
        (r"\b(taka pathan|fee din|advance taka|delivery charge din)\b", 18,
         "Asks you to send money / pay a fee first (Banglish)"),
        (r"\b(loan (?:approved|offer)|instant loan|job (?:offer|confirmed)|part[- ]?time job)\b", 12,
         "Loan / job offer used as bait"),
        (r"লোন (পাবেন|অনুমোদিত)|সহজে লোন|চাকরি (পাবেন|নিশ্চিত)|পার্ট টাইম চাকরি", 12,
         "Loan / job offer used as bait (Bengali)"),
    ]),
    "action_pressure": (20, [
        (r"\b(click (?:here|now|the link)|login (?:now|here)|verify (?:now|your)|update your (?:account|kyc|information)|confirm your (?:account|identity|details))\b", 14,
         "Pressures you to click / log in / verify now"),
        (r"ক্লিক করুন|লিংকে (ঢুকুন|ক্লিক|প্রবেশ)|যাচাই করুন|লগইন করুন|আপডেট করুন|তথ্য (দিন|আপডেট)", 14,
         "Pressures you to click / log in / verify now (Bengali)"),
        (r"\b(click korun|linke dhukun|jachai korun|login korun|update korun)\b", 14,
         "Pressures you to click / log in / verify now (Banglish)"),
        (r"\bkyc\b|কে\.ওয়াই\.সি|পরিচয় যাচাই", 10,
         "KYC / identity-update bait"),
    ]),
    "personal_info": (20, [
        (r"\b(nid|national id|date of birth|mother'?s name|card number|bank account number)\b", 14,
         "Asks for sensitive personal information"),
        (r"জাতীয় পরিচয়পত্র|এনআইডি|জন্ম তারিখ|মায়ের নাম|কার্ড নম্বর|ব্যাংক অ্যাকাউন্ট নম্বর", 14,
         "Asks for sensitive personal information (Bengali)"),
    ]),
    "generic_greeting": (8, [
        (r"\b(dear (?:customer|user|member)|valued customer)\b", 6,
         "Generic greeting instead of your real name"),
        (r"প্রিয় গ্রাহক|সম্মানিত গ্রাহক|প্রিয় ব্যবহারকারী", 6,
         "Generic greeting instead of your real name (Bengali)"),
        (r"\b(priyo grahok|sommanito grahok)\b", 6,
         "Generic greeting instead of your real name (Banglish)"),
    ]),
}

BRANDS = [
    "bkash", "nagad", "rocket", "upay", "dutch bangla", "dbbl",
    "islami bank", "brac bank", "city bank", "eastern bank", "pubali",
    "facebook", "whatsapp", "instagram", "google", "gmail", "paypal",
    "amazon", "netflix", "apple", "microsoft", "grameenphone", "gp",
    "banglalink", "robi", "airtel", "teletalk", "daraz", "pathao",
]
BRANDS_BN = [
    "বিকাশ", "নগদ", "রকেট", "উপায়", "ডাচ বাংলা", "ইসলামী ব্যাংক",
    "ব্র্যাক ব্যাংক", "ফেসবুক", "হোয়াটসঅ্যাপ", "গুগল", "পেপাল",
    "গ্রামীণফোন", "বাংলালিংক", "রবি", "দারাজ",
]

OFFICIAL_DOMAINS = {
    "bkash.com", "nagad.com.bd", "dutchbanglabank.com", "islamibankbd.com",
    "bracbank.com", "citybankplc.com", "ebl.com.bd", "pubalibangla.com",
    "facebook.com", "fb.com", "whatsapp.com", "instagram.com",
    "google.com", "gmail.com", "paypal.com", "amazon.com", "netflix.com",
    "apple.com", "microsoft.com", "grameenphone.com", "banglalink.net",
    "robi.com.bd", "daraz.com.bd", "pathao.com", "gov.bd",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "s.id", "v.gd",
}
RISKY_TLDS = {
    "xyz", "top", "click", "site", "online", "vip", "buzz", "work", "fun",
    "icu", "monster", "rest", "quest", "sbs", "cfd", "bond", "cyou",
    "live", "shop", "link", "info", "me",
}
URL_KEYWORDS = [
    "login", "verify", "secure", "confirm", "update", "account", "wallet",
    "bonus", "offer", "free", "prize", "gift", "reward", "kyc", "otp",
    "password", "signin", "suspend", "unlock", "recover", "support",
]
BRAND_DOMAINS = [
    "bkash", "nagad", "rocket", "paypal", "facebook", "whatsapp",
    "google", "gmail", "instagram", "amazon", "netflix", "apple",
    "microsoft", "daraz", "grameenphone", "banglalink", "robi",
]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def is_official(host: str) -> bool:
    host = host.lower().removeprefix("www.")
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def analyse_url(raw: str) -> tuple[int, list[Finding]]:
    """Offline URL heuristics. The URL is never opened or fetched."""
    findings: list[Finding] = []
    url = raw.strip().strip(".,;:!?\"'")
    candidate = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return 15, [Finding("url", 15, "Link is malformed and cannot be parsed safely")]
    host = (parts.hostname or "").lower()
    if not host:
        return 15, [Finding("url", 15, "Link has no readable domain name")]

    official = is_official(host)
    reg = registrable(host)
    labels = [p for p in host.split(".") if p]
    main_label = reg.split(".")[0]
    full = (host + parts.path + "?" + parts.query).lower()

    def add(points: int, reason: str) -> None:
        findings.append(Finding("url", points, reason))

    try:
        ipaddress.ip_address(host)
        add(25, "Link uses a raw IP address instead of a domain name")
    except ValueError:
        pass
    if parts.scheme == "http" and not official:
        add(10, "Link is plain http (no encryption)")
    if "@" in candidate.split("://", 1)[-1].split("/", 1)[0]:
        add(25, "Link contains '@' - the real destination is hidden after it")
    if host in SHORTENERS or reg in SHORTENERS:
        add(18, "Shortened link hides the real destination")
    tld = labels[-1] if labels else ""
    if tld in RISKY_TLDS and not official:
        add(12, f"Link uses a risky domain ending (.{tld}) often abused for throwaway sites")
    if "xn--" in host:
        add(20, "Punycode domain - look-alike letters from another alphabet")
    if len(labels) >= 4 and not official:
        add(12, "Many subdomains - used to bury the real domain")
    if main_label.count("-") >= 2:
        add(10, "Domain has many hyphens, typical of generated look-alike domains")
    if sum(c.isdigit() for c in main_label) >= 3:
        add(8, "Domain contains many digits")
    if len(url) > 90:
        add(8, "Very long link, used to hide the real destination")
    if parts.port and parts.port not in (80, 443):
        add(10, "Link uses an unusual port number")
    if "%" in parts.path:
        add(6, "Link path contains encoded characters")

    for brand in BRAND_DOMAINS:
        if brand in full and not official and brand not in main_label:
            add(22, f"Brand name '{brand}' appears in the link but the domain is not the real {brand} domain")
            break
    for brand in BRAND_DOMAINS:
        parts_of_label = [main_label.replace("-", "")] + main_label.split("-")
        if main_label != brand and brand not in main_label and len(brand) >= 5 and any(levenshtein(part, brand) <= 1 for part in parts_of_label):
            add(24, f"Domain looks like a misspelled copy of '{brand}'")
            break
        if brand in main_label and main_label != brand and not official:
            add(18, f"Domain imitates '{brand}' with extra words attached")
            break

    hits = [k for k in URL_KEYWORDS if k in full]
    if hits and not official:
        add(min(6 + 4 * len(hits), 18),
            "Link contains phishing-style words: " + ", ".join(hits[:5]))

    score = min(sum(f.points for f in findings), 60)
    return score, findings


@dataclass
class Report:
    score: int
    verdict: str
    language: str
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "tool": "PhishGuard AI",
            "version": __version__,
            "author": __author__,
            "score": self.score,
            "verdict": self.verdict,
            "language": self.language,
            "urls_found": self.urls,
            "findings": [
                {"category": f.category, "points": f.points, "reason": f.reason}
                for f in self.findings
            ],
            "advice": self.advice,
        }


def verdict_for(score: int) -> str:
    if score >= 70:
        return "LIKELY PHISHING"
    if score >= 45:
        return "SUSPICIOUS"
    if score >= 20:
        return "LOW RISK - STAY CAREFUL"
    return "NO STRONG PHISHING SIGNS"


def analyse(text: str = "", url: str = "") -> Report:
    combined = (text or "").strip()
    if url:
        combined = (combined + " " + url).strip()
    low = normalise(combined)
    findings: list[Finding] = []
    score = 0

    # Message signals, capped per category.
    for category, (cap, patterns) in SIGNALS.items():
        cat_points = 0
        for pattern, points, reason in patterns:
            if re.search(pattern, low):
                if not any(f.reason == reason for f in findings):
                    findings.append(Finding(category, points, reason))
                cat_points += points
        score += min(cat_points, cap)

    # Brand impersonation: counts when a brand is named together with
    # any other pressure signal, or with a link that is not official.
    urls = []
    seen = set()
    for match in URL_RE.findall(combined):
        cleaned = match.strip().strip(".,;:!?\"'")
        if cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            urls.append(cleaned)
    url_scores = []
    url_findings: list[Finding] = []
    official_link_only = bool(urls)
    for u in urls:
        s, f = analyse_url(u)
        url_scores.append(s)
        url_findings.extend(f)
        host = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower()
        if not is_official(host):
            official_link_only = False
    if url_scores:
        score += max(url_scores)
        # De-duplicate identical URL reasons, keep the strongest set.
        uniq: dict[str, Finding] = {}
        for f in url_findings:
            if f.reason not in uniq or f.points > uniq[f.reason].points:
                uniq[f.reason] = f
        findings.extend(uniq.values())

    brand_named = any(b in low for b in BRANDS) or any(b in combined for b in BRANDS_BN)
    other_pressure = any(
        f.category in {"credential_request", "urgency_threat", "prize_lure",
                       "payment_request", "action_pressure"}
        for f in findings
    )
    if brand_named and other_pressure:
        findings.append(Finding(
            "impersonation", 14,
            "Names a known brand/service together with pressure tactics - "
            "classic impersonation pattern"))
        score += 14
    elif brand_named and urls and not official_link_only:
        findings.append(Finding(
            "impersonation", 14,
            "Names a known brand but the link is not that brand's official domain"))
        score += 14

    cats = {f.category for f in findings}
    if "prize_lure" in cats and "payment_request" in cats:
        findings.append(Finding(
            "advance_fee_fraud", 14,
            "Prize promise combined with a fee/money request - advance-fee fraud pattern"))
        score += 14
    if "credential_request" in cats and "urgency_threat" in cats:
        findings.append(Finding(
            "panic_tactic", 10,
            "Secret-code request combined with a block threat - panic tactic"))
        score += 10

    if PHONE_RE.search(combined) and other_pressure:
        findings.append(Finding(
            "contact_trick", 8,
            "Gives a personal mobile number to contact - real services use official channels"))
        score += 8

    letters = [c for c in combined if c.isalpha() and c.isascii()]
    if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        findings.append(Finding("style", 6, "Mostly CAPITAL letters - shouting style used to panic you"))
        score += 6
    if combined.count("!") >= 3:
        findings.append(Finding("style", 4, "Many exclamation marks - pressure style"))
        score += 4

    score = max(0, min(score, 100))
    verdict = verdict_for(score)

    advice = [
        "Never share OTP, PIN or password - no real bank or mobile-banking service asks for them.",
        "Do not open the link. Open the official app yourself, or type the official website address.",
        "If money is involved, call the official helpline number from the app/website - not a number in the message.",
    ]
    if score >= 45:
        advice.insert(0, "Do not reply, do not click, do not send money. Block and report the sender.")
    elif score >= 20:
        advice.insert(0, "Pause and verify through the official app/website before doing anything.")
    else:
        advice.insert(0, "No strong signs found, but stay careful - this tool cannot guarantee safety.")

    findings.sort(key=lambda f: -f.points)
    return Report(score=score, verdict=verdict,
                  language=detect_language(combined),
                  findings=findings, urls=urls, advice=advice)


# ==========================================================
#  REPORT PRINTING (English only)
# ==========================================================
def print_report(report: Report) -> None:
    w = min(term_width(), 58)
    colour = RED if report.score >= 70 else ORANGE if report.score >= 45 \
        else YELLOW if report.score >= 20 else GREEN
    print(paint("-" * w, CYAN))
    print(paint(f"  RISK SCORE : {report.score}/100", colour, bold=True))
    print(paint(f"  VERDICT    : {report.verdict}", colour, bold=True))
    print(f"  Language   : {report.language}")
    if report.urls:
        print(f"  Links found: {len(report.urls)} (checked offline, never opened)")
    print(paint("-" * w, CYAN))
    if report.findings:
        print(paint("  Why it was flagged:", WHITE, bold=True))
        for f in report.findings:
            print(f"   [{f.points:>2}] {f.reason}")
    else:
        print("  No phishing signals matched.")
    print(paint("-" * w, CYAN))
    print(paint("  What to do:", WHITE, bold=True))
    for tip in report.advice:
        print(f"   - {tip}")
    print(paint("-" * w, CYAN))


DEMO_SAMPLES = [
    ("English phishing SMS",
     "Dear customer, your bKash account will be blocked within 24 hours. "
     "Verify now and share your OTP: http://bkash-verify-login.xyz/otp"),
    ("Bengali phishing SMS",
     "প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই যাচাই করুন "
     "এবং আপনার ওটিপি ও পিন নম্বর দিন: http://bkash-login-verify.top"),
    ("Banglish phishing SMS",
     "Priyo grahok, apnar Nagad account bondho hobe. Ekhoni click korun "
     "ar OTP din: http://nagad-bonus-offer.click"),
    ("Normal message",
     "Assalamu alaikum, class starts at 4 pm tomorrow. Please bring your notebook."),
]


def run_demo() -> None:
    for title, sample in DEMO_SAMPLES:
        print()
        print(paint(f"  Demo: {title}", CYAN, bold=True))
        print_report(analyse(text=sample))


def read_multiline(prompt: str) -> str:
    print(prompt)
    print("(Paste the message, then press Enter on an empty line to finish)")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "" and lines:
            break
        lines.append(line)
    return "\n".join(lines).strip()


def menu() -> int:
    print(banner())
    w = max(40, min(term_width() - 2, 56))
    items = [
        ("01", "Check Message (Bengali / English / Banglish)"),
        ("02", "Check Link (URL)"),
        ("03", "Demo - See It Catch Phishing"),
        ("04", "About PhishGuard AI"),
        ("00", "Exit"),
    ]
    while True:
        print()
        print(paint("- PHISHGUARD AI MAIN MENU -".center(w + 2), RED, bold=True))
        print(_box_top("Phishing Detection", w))
        for num, label in items:
            row = "  " + num + "  " + label
            print(paint("│", RED) + paint("  " + num, YELLOW, bold=True)
                  + paint(("  " + label).ljust(w - 4), WHITE) + paint("│", RED))
        print(_box_bottom(w))
        try:
            choice = input(paint("[DARK IBRAHIM@PhishGuard]-[~] Select: ", GREEN)).strip().lstrip("0") or "0"
        except (EOFError, KeyboardInterrupt):
            print()
            return EXIT_OK
        if choice == "1":
            text = read_multiline("\n  Paste the suspicious message:")
            if text:
                print()
                print_report(analyse(text=text))
        elif choice == "2":
            try:
                url = input("\n  Paste the link: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return EXIT_OK
            if url:
                print()
                print_report(analyse(url=url))
        elif choice == "3":
            run_demo()
        elif choice == "4":
            print()
            print("  PhishGuard AI checks SMS, WhatsApp, Messenger and email")
            print("  text plus links, in Bengali, English and Banglish.")
            print("  It runs 100% offline - nothing you paste leaves your device.")
            print("  Developer: DARK IBRAHIM - Cyber Security Expert & Bug Hunter")
            print("  GitHub: https://github.com/darkibrahim193-tech")
            print("  Telegram: https://t.me/Hunter_1B4H14")
        elif choice == "0":
            print(paint("\n  Stay safe. Never share your OTP or PIN.", GREEN))
            return EXIT_OK
        else:
            print(paint("  Please choose 00-04.", ORANGE))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishguard_ai.py",
        description="PhishGuard AI - Bengali + English phishing detection (offline).",
        epilog="examples:\n"
               "  phishguard_ai.py --text \"Your account will be blocked, share OTP\"\n"
               "  phishguard_ai.py --url http://bkash-verify-login.xyz\n"
               "  phishguard_ai.py --file message.txt --json\n"
               "  phishguard_ai.py --demo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--text", help="message text to check")
    parser.add_argument("--url", help="link (URL) to check - never opened, offline only")
    parser.add_argument("--file", help="text file containing the message")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--demo", action="store_true", help="run built-in demo samples")
    parser.add_argument("--no-color", action="store_true", help="disable colours")
    parser.add_argument("--version", action="version",
                        version=f"PhishGuard AI {__version__} by {__author__}")
    args = parser.parse_args(argv)
    init_color(force_off=args.no_color)

    try:
        if args.demo:
            print(banner())
            run_demo()
            return EXIT_OK
        text = args.text or ""
        if args.file:
            try:
                with open(args.file, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError as exc:
                print(f"Error: cannot read file: {exc}", file=sys.stderr)
                return EXIT_ERROR
        if text or args.url:
            report = analyse(text=text, url=args.url or "")
            if args.json:
                print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
            else:
                print(banner())
                print()
                print_report(report)
            return EXIT_OK
        if not sys.stdin.isatty():
            piped = sys.stdin.read().strip()
            if piped:
                report = analyse(text=piped)
                if args.json:
                    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
                else:
                    print(banner())
                    print()
                    print_report(report)
                return EXIT_OK
        return menu()
    except KeyboardInterrupt:
        print()
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    raise SystemExit(main())
