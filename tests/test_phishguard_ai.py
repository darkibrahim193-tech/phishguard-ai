#!/usr/bin/env python3
"""Tests for PhishGuard AI. Run: python3 -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import phishguard_ai as pg


class TestLanguage(unittest.TestCase):
    def test_english(self):
        self.assertEqual(pg.detect_language("Your account will be blocked"), "English")

    def test_bengali(self):
        self.assertEqual(pg.detect_language("আপনার অ্যাকাউন্ট বন্ধ হয়ে যাবে"), "Bengali")

    def test_banglish(self):
        self.assertEqual(
            pg.detect_language("Apnar account bondho hobe, ekhoni click korun"),
            "Banglish")

    def test_bengali_with_url_is_bengali(self):
        lang = pg.detect_language(
            "আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে http://bkash-login-verify.top")
        self.assertEqual(lang, "Bengali")


class TestEnglishPhishing(unittest.TestCase):
    def test_otp_block_threat_is_likely_phishing(self):
        r = pg.analyse(text="Dear customer, your bKash account will be blocked "
                            "within 24 hours. Verify now and share your OTP: "
                            "http://bkash-verify-login.xyz/otp")
        self.assertGreaterEqual(r.score, 70)
        self.assertEqual(r.verdict, "LIKELY PHISHING")

    def test_prize_lure(self):
        r = pg.analyse(text="Congratulations! You have won the lottery prize. "
                            "Pay the registration fee to claim your reward.")
        self.assertGreaterEqual(r.score, 45)

    def test_normal_message_is_low(self):
        r = pg.analyse(text="Assalamu alaikum, class starts at 4 pm tomorrow. "
                            "Please bring your notebook.")
        self.assertLess(r.score, 20)

    def test_official_link_alone_is_low(self):
        r = pg.analyse(text="Check the official site https://www.bkash.com for details")
        self.assertLess(r.score, 20)


class TestBengaliPhishing(unittest.TestCase):
    def test_bengali_otp_pin(self):
        r = pg.analyse(text="প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট বন্ধ হয়ে যাবে। "
                            "এখনই যাচাই করুন এবং আপনার ওটিপি ও পিন নম্বর দিন: "
                            "http://bkash-login-verify.top")
        self.assertGreaterEqual(r.score, 70)
        self.assertEqual(r.language, "Bengali")

    def test_bengali_prize(self):
        r = pg.analyse(text="অভিনন্দন! আপনি লটারিতে পুরস্কার জিতেছেন। "
                            "পুরস্কার পেতে অগ্রিম টাকা পাঠান।")
        self.assertGreaterEqual(r.score, 45)

    def test_bengali_normal(self):
        r = pg.analyse(text="আগামীকাল বিকেল চারটায় ক্লাস শুরু হবে। খাতা নিয়ে এসো।")
        self.assertLess(r.score, 20)


class TestBanglishPhishing(unittest.TestCase):
    def test_banglish_nagad(self):
        r = pg.analyse(text="Priyo grahok, apnar Nagad account bondho hobe. "
                            "Ekhoni click korun ar OTP din: "
                            "http://nagad-bonus-offer.click")
        self.assertGreaterEqual(r.score, 70)
        self.assertEqual(r.language, "Banglish")


class TestUrl(unittest.TestCase):
    def test_lookalike_brand_domain(self):
        score, findings = pg.analyse_url("http://bkash-verify-login.xyz")
        self.assertGreaterEqual(score, 30)
        self.assertTrue(findings)

    def test_ip_url(self):
        score, _ = pg.analyse_url("http://192.168.1.1/login")
        self.assertGreaterEqual(score, 25)

    def test_shortener(self):
        score, _ = pg.analyse_url("https://bit.ly/3abcXYZ")
        self.assertGreaterEqual(score, 18)

    def test_at_sign_trick(self):
        score, _ = pg.analyse_url("https://bkash.com@evil-site.xyz/login")
        self.assertGreaterEqual(score, 25)

    def test_official_url_low(self):
        score, _ = pg.analyse_url("https://www.bkash.com")
        self.assertLess(score, 10)

    def test_misspelled_brand(self):
        score, _ = pg.analyse_url("https://facebok-login.com")
        self.assertGreaterEqual(score, 20)


class TestReport(unittest.TestCase):
    def test_report_is_english_only(self):
        # Bengali input must never be printed back in the report reasons.
        r = pg.analyse(text="আপনার ওটিপি দিন, অ্যাকাউন্ট বন্ধ হয়ে যাবে")
        for f in r.findings:
            self.assertFalse(pg.BENGALI_RE.search(f.reason), f.reason)

    def test_json_dict(self):
        d = pg.analyse(text="share your OTP now").to_dict()
        self.assertEqual(d["tool"], "PhishGuard AI")
        self.assertEqual(d["author"], "DARK IBRAHIM")
        self.assertIn("findings", d)

    def test_score_capped_at_100(self):
        r = pg.analyse(text="URGENT!!! Dear customer your bKash account blocked, "
                            "share OTP PIN password, you won lottery prize, "
                            "send money fee, click here verify now "
                            "http://bkash-verify-login.xyz/otp")
        self.assertLessEqual(r.score, 100)


if __name__ == "__main__":
    unittest.main()
