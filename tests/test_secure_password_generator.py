"""Unit tests for the Secure Password Generator toolkit (run with pytest or unittest)."""
import contextlib
import io
import json
import math
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import secure_password_generator as spg  # noqa: E402
from eff_large_wordlist import EFF_WORDS  # noqa: E402


class WordlistTests(unittest.TestCase):
    def test_eff_wordlist_has_7776_unique_words(self):
        self.assertEqual(len(EFF_WORDS), 7776)
        self.assertEqual(len(set(EFF_WORDS)), 7776)

    def test_generator_uses_eff_wordlist(self):
        self.assertEqual(len(spg.WORDS), 7776)
        self.assertAlmostEqual(spg.BITS_PER_WORD, math.log2(7776), places=6)


class PasswordTests(unittest.TestCase):
    def test_default_length(self):
        pw = spg.generate_secure_password()
        self.assertEqual(len(pw), 16)

    def test_guaranteed_classes(self):
        for _ in range(40):
            pw = spg.generate_secure_password(12, True, True, True)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))

    def test_no_ambiguous(self):
        for _ in range(40):
            pw = spg.generate_secure_password(20, exclude_ambiguous=True)
            self.assertFalse(set(pw) & set("Il1O0o|"))

    def test_too_short_raises(self):
        with self.assertRaises(ValueError):
            spg.generate_secure_password(2, True, True, True)

    def test_passphrase_uses_words_and_number(self):
        phrase = spg.generate_passphrase(6)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 7)
        self.assertTrue(all(p.capitalize() in {w.capitalize() for w in spg.WORDS} for p in parts[:6]))
        self.assertTrue(re.fullmatch(r"\d{1,2}", parts[6]))

    def test_passphrase_bits(self):
        bits = spg.passphrase_entropy_bits(6)
        self.assertAlmostEqual(bits, math.log2(7776) * 6 + math.log2(100), places=6)
        self.assertGreater(bits, 80)

    def test_entropy_and_rating(self):
        self.assertAlmostEqual(spg.entropy_bits(16, 94), 16 * math.log2(94), places=6)
        self.assertEqual(spg.rate_password("hunter2")["label"], "Weak")
        self.assertEqual(spg.strength_label(130)[0], "Fortress")


def run_cli(*args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = spg.main(list(args))
    return code, buf.getvalue()


class CliTests(unittest.TestCase):
    def test_quiet_output(self):
        code, out = run_cli("-q", "-l", "24", "-c", "3")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 3)
        self.assertTrue(all(len(x) == 24 for x in out.strip().splitlines()))

    def test_json_output(self):
        code, out = run_cli("--json", "-l", "20")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["mode"], "password")
        self.assertEqual(len(data["passwords"][0]), 20)
        self.assertEqual(data["count"], 1)

    def test_profile_ad(self):
        code, out = run_cli("--json", "--profile", "ad")
        data = json.loads(out)
        self.assertEqual(data["profile"], "ad")
        self.assertEqual(len(data["passwords"][0]), 14)

    def test_profile_pin(self):
        code, out = run_cli("--json", "--profile", "pin")
        data = json.loads(out)
        self.assertEqual(len(data["passwords"][0]), 12)
        self.assertTrue(re.fullmatch(r"[a-z0-9]{12}", data["passwords"][0]))

    def test_profile_nist_and_explicit_length_wins(self):
        code, out = run_cli("--json", "--profile", "nist")
        self.assertEqual(len(json.loads(out)["passwords"][0]), 16)
        code, out = run_cli("--json", "--profile", "nist", "-l", "24")
        self.assertEqual(len(json.loads(out)["passwords"][0]), 24)

    def test_passphrase_json_bits(self):
        code, out = run_cli("--json", "--passphrase", "6")
        data = json.loads(out)
        self.assertEqual(data["mode"], "passphrase")
        self.assertGreater(data["bits"], 80)

    def test_check_mode(self):
        code, out = run_cli("--json", "--check", "correct horse battery staple")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["mode"], "check")


class PackagingTests(unittest.TestCase):
    def test_pyproject_defines_spg_entrypoint(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pyproject = os.path.join(root, "pyproject.toml")
        self.assertTrue(os.path.isfile(pyproject))
        content = open(pyproject, encoding="utf-8").read()
        self.assertIn('spg = "secure_password_generator:main"', content)
        if sys.version_info >= (3, 11):
            import tomllib
            parsed = tomllib.loads(content)
            self.assertEqual(parsed["project"]["scripts"]["spg"], "secure_password_generator:main")
            self.assertEqual(parsed["project"]["dependencies"], [])


if __name__ == "__main__":
    unittest.main()

