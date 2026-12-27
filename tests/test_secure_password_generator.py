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


class TokenAndAuditTests(unittest.TestCase):
    def test_token_formats(self):
        key, bits = spg.generate_token("apikey", 32, "sk_prod_")
        self.assertTrue(key.startswith("sk_prod_"))
        self.assertEqual(len(key), len("sk_prod_") + 32)
        self.assertGreater(bits, 180)

        u, ubits = spg.generate_token("uuid4")
        self.assertRegex(u, r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual(ubits, 122.0)

        rec, rbits = spg.generate_token("recovery")
        self.assertRegex(rec, r"^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$")
        self.assertEqual(rbits, 80.0)

        pron, pbits = spg.generate_token("pronounceable")
        self.assertRegex(pron, r"^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}-\d{2}$")
        self.assertGreater(pbits, 50)

        hx, hbits = spg.generate_token("hex", 64)
        self.assertRegex(hx, r"^[0-9a-f]{64}$")
        self.assertEqual(hbits, 256.0)

    def test_weak_pattern_detection_and_crack_matrix(self):
        res = spg.rate_password("P@ssw0rd2025!!!")
        self.assertTrue(any("pattern" in p for p in res["patterns"]))
        self.assertTrue(any("year" in p for p in res["patterns"]))
        self.assertTrue(any("repeated" in p for p in res["patterns"]))
        self.assertLess(res["bits"], res["raw_bits"])
        self.assertIn("eight_gpu_rig", res["crack_matrix"])
        self.assertIn("nation_state", res["crack_matrix"])

    def test_cli_format_and_vault_csv_exports(self):
        code, out = run_cli("--format", "apikey", "--prefix", "tok_", "-c", "2", "--export", "bitwarden")
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("folder,favorite,type,name"))
        self.assertIn("tok_", lines[1])

        code2, out2 = run_cli("--format", "recovery", "-c", "2", "--export", "1password")
        self.assertEqual(code2, 0)
        self.assertTrue(out2.startswith("Title,Website,Username,Password,Notes"))

        code3, out3 = run_cli("-c", "2", "--export", "keepass")
        self.assertEqual(code3, 0)
        self.assertTrue(out3.startswith("Account,Login Name,Password,Web Site,Comments"))


if __name__ == "__main__":
    unittest.main()

