#!/usr/bin/env python3
"""Secure Password Generator — a single-file, dependency-free password & credential toolkit.

Generates cryptographically secure passwords (Python's secrets module), EFF Diceware
passphrases (7,776 words), API keys, pronounceable passwords, recovery codes, UUIDv4,
and 256-bit hex secrets; audits passwords with a 4-tier crack-time threat matrix and
pattern detection; and exports bulk credentials for Bitwarden, 1Password, and KeePass.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import re
import secrets
import string
import subprocess
import sys
import uuid

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
AMBIGUOUS = "Il1O0o|"
BASE62 = LOWERCASE + UPPERCASE + DIGITS
CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CONSONANTS = "bcdfghjklmnpqrstvwxz"
VOWELS = "aeiou"

KEYBOARD_WALKS = (
    "qwerty", "qwertz", "azerty", "asdfgh", "zxcvbn",
    "123456", "234567", "345678", "456789", "098765", "987654",
    "abcdef", "password", "welcome", "admin", "letmein", "iloveyou", "dragon"
)
LEET_TABLE = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})

# Small fallback word list, only used when eff_large_wordlist.py is not alongside this file.
_FALLBACK_WORDS = """able acid acre aged also area army away baby back ball band bank base bath bear beat
bell belt bend bent bike bill bird blow blue boat body boil bold bomb bond bone book boom boot
born boss both bowl bulk burn bush busy cafe cage cake calm came camp cape card care cart case
cash cast cave cell chat chef chin chip city clad clay clip club clue coal coat code coin cold
come cone cook cool cope copy cord core corn cost cozy crew crop crow cube cure curl cute damp
dare dark dart dash data date dawn days dead deal dean dear debt deck deep deer desk dial dice
diet dirt dish disk dive dock does doll dome done door dose dove down draw drew drop drum dual
duck dune dusk dust duty each earn ease east easy echo edge edit else emit envy epic even ever
evil exam exit face fact fade fail fair fall fame farm fast fate fear feed feel feet fell felt
file fill film find fine fire firm fish fist five flag flat flee flew flip flow foam fold folk
font food foot ford fork form fort four free frog from fuel full fund gain game gate gave gear
gift girl give glad glow glue goal goat gold golf gone good gown grab gray grew grid grin grip
grow gulf hair half hall hand hang hard hare harm hash hate haul have hawk haze head heal heap
heat held help herb here hero hide high hike hill hint hire hold hole holy home hood hook hope
horn host hour huge hull hunt hurt icon idea idle inch into iron item jade jail jazz join joke
jump june jury just keen keep kept kick kind king kiss knee knew knit knot know lace lack lady
laid lake lamb lamp land lane lark last late lava lawn lead leaf lean leap left lend lens less
life lift like limb lime line link lion list live load loaf loan lock loft logo lone long look
loop lord lose loss lost loud love luck lump lung made mail main make male mall many maps march
mark mask mass mast mate math maze meal mean meat meek meet melt menu mesh mile milk mill mind
mine mint miss mode mold mood moon more moss most move much mute myth nail name navy near neat
neck need nest news next nice nine node none noon norm nose note noun oval oven over pace pack
page paid pain pair pale palm pane park part pass past path peak pear peel peer pick pier pile
pine pink pipe plan play plot plug plum poem poet pole poll pond pool poor pope pork port pose
post pour prey pull pump pure push quiz race rain rake ramp rang rank rare rate read real reef
rely rent rest rice rich ride ring rise risk road roam rock role roll roof room root rope rose
rule rush safe sage sail sale salt same sand save scan seal seat seed seem sell send sent shed
shin ship shoe shop shot show shut sick side sign silk sing sink site size skin slip slow snap
snow soap soft soil sold sole some song soon sort soul soup span spin spot star stay step stew
such suit sure swim tail take tale talk tall tank tape task team tear tell tent term test text
than that them then they thin this tide tile time tiny told toll tone took tool tour town trap
tree trim trip true tube tune turn twin type unit upon urge used user vein very vest view vine
void vote wage wait wake walk wall want warm warn wash wave weak wear weed week well went were
west what when whom wide wife wild will wind wine wing wire wise wish with woke wolf wood wool
word wore work worm wrap yard yarn year zero zone zoom""".split()

try:
    from eff_large_wordlist import EFF_WORDS as _EFF_WORDS
except Exception:  # pragma: no cover - the fallback list keeps the script working on its own
    _EFF_WORDS = ()

if len(_EFF_WORDS) >= 4096:
    WORDS = sorted(set(w.lower() for w in _EFF_WORDS))
    WORDLIST_SOURCE = "EFF large Diceware wordlist (7,776 words)"
else:
    WORDS = sorted(set(_FALLBACK_WORDS))
    WORDLIST_SOURCE = "built-in fallback list (%d words)" % len(WORDS)
BITS_PER_WORD = math.log2(len(WORDS))  # EFF large list => ~12.9 bits per word


def build_pool(include_uppercase=True, include_numbers=True, include_special_chars=True,
               exclude_ambiguous=False):
    """Return the character pool for the chosen option set."""
    pool = LOWERCASE
    if include_uppercase:
        pool += UPPERCASE
    if include_numbers:
        pool += DIGITS
    if include_special_chars:
        pool += SYMBOLS
    if exclude_ambiguous:
        pool = "".join(c for c in pool if c not in AMBIGUOUS)
    return pool


def generate_secure_password(length=16, include_uppercase=True, include_numbers=True,
                             include_special_chars=True, exclude_ambiguous=False):
    """Generate a cryptographically secure random password."""
    if length < 1:
        raise ValueError("length must be at least 1")
    classes = [LOWERCASE]
    if include_uppercase:
        classes.append(UPPERCASE)
    if include_numbers:
        classes.append(DIGITS)
    if include_special_chars:
        classes.append(SYMBOLS)
    if exclude_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
    classes = [cls for cls in classes if cls]
    if length < len(classes):
        raise ValueError(
            f"length {length} is too short for {len(classes)} enabled character classes")
    pool = "".join(classes)
    rng = secrets.SystemRandom()
    chars = [secrets.choice(cls) for cls in classes]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    rng.shuffle(chars)
    return "".join(chars)


def generate_passphrase(words=5, separator="-", capitalize=True, add_number=True):
    """Generate a passphrase from the EFF large wordlist (~12.9 bits per word)."""
    if words < 3:
        raise ValueError("words must be at least 3")
    picked = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        picked = [w.capitalize() for w in picked]
    phrase = separator.join(picked)
    if add_number:
        phrase += separator + str(secrets.randbelow(100))
    return phrase


def generate_token(fmt="apikey", length=32, prefix="sk_live_"):
    """Generate specialized cryptographic credentials: apikey, uuid4, hex, pronounceable, recovery."""
    fmt = (fmt or "apikey").lower()
    if fmt == "apikey":
        body_len = max(16, int(length))
        body = "".join(secrets.choice(BASE62) for _ in range(body_len))
        return f"{prefix}{body}", body_len * math.log2(len(BASE62))
    if fmt == "uuid4":
        return str(uuid.uuid4()), 122.0
    if fmt == "hex":
        nbytes = max(16, int(length) // 2)
        return secrets.token_hex(nbytes), nbytes * 8.0
    if fmt == "recovery":
        groups = ["".join(secrets.choice(CROCKFORD_B32) for _ in range(4)) for _ in range(4)]
        return "-".join(groups), 16 * 5.0
    if fmt == "pronounceable":
        blocks = []
        for _ in range(4):
            syllable = (
                secrets.choice(CONSONANTS) + secrets.choice(VOWELS) +
                secrets.choice(CONSONANTS) + secrets.choice(VOWELS)
            )
            blocks.append(syllable)
        suffix = f"{secrets.randbelow(100):02d}"
        bits = 8 * math.log2(len(CONSONANTS)) + 8 * math.log2(len(VOWELS)) + math.log2(100)
        return "-".join(blocks) + "-" + suffix, bits
    raise ValueError(f"Unsupported token format: {fmt}")


def passphrase_entropy_bits(words, add_number=True):
    """Entropy of a generated passphrase: words * log2(wordlist size) (+ number)."""
    bits = BITS_PER_WORD * words
    if add_number:
        bits += math.log2(100)
    return bits


def entropy_bits(length, pool_size):
    """Entropy of a random password: length * log2(pool size)."""
    if pool_size < 2 or length < 1:
        return 0.0
    return length * math.log2(pool_size)


def _human_time(seconds):
    units = [("century", 100 * 365.25 * 86400), ("year", 365.25 * 86400), ("month", 30.44 * 86400),
             ("week", 7 * 86400), ("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1000:
                return f"{value:,.0f} {name}s"
            if value >= 10:
                return f"{value:,.1f} {name}s"
            return f"{value:.1f} {name}s"
    return "instantly"


def crack_time_text(bits, guesses_per_second=1e10):
    """Approximate offline brute-force time at given guesses/second."""
    if bits <= 0:
        return "instantly"
    if bits > 120:
        return "centuries"
    seconds = (2 ** (bits - 1)) / guesses_per_second
    if seconds > 100 * 365.25 * 86400:
        return "centuries"
    return _human_time(seconds)


def crack_time_matrix(bits):
    """Return 4-tier attacker crack-time estimates."""
    return {
        "online_rate_limited": crack_time_text(bits, 1e2),
        "consumer_gpu": crack_time_text(bits, 1e10),
        "eight_gpu_rig": crack_time_text(bits, 1e12),
        "nation_state": crack_time_text(bits, 1e14),
    }


def strength_label(bits):
    if bits >= 128:
        return "Fortress", 5
    if bits >= 100:
        return "Very strong", 4
    if bits >= 75:
        return "Strong", 3
    if bits >= 50:
        return "Fair", 2
    return "Weak", 1


def detect_weak_patterns(password):
    """Identify common predictable structures: keyboard walks, repeats, years, and l33t words."""
    findings = []
    low = password.lower()
    norm = low.translate(LEET_TABLE)
    for pat in KEYBOARD_WALKS:
        if pat in low or pat in norm:
            findings.append(f"contains predictable pattern '{pat}'")
            break
    if re.search(r"(.)\1{2,}", password):
        findings.append("contains 3+ repeated characters")
    if re.search(r"(?:19[5-9]\d|20[0-3]\d)", password):
        findings.append("contains a calendar year")
    return findings


def rate_password(password):
    """Estimate the strength of an existing password from charset, length, and pattern checks."""
    charset = 0
    if any(c.islower() for c in password):
        charset += 26
    if any(c.isupper() for c in password):
        charset += 26
    if any(c.isdigit() for c in password):
        charset += 10
    if any(not c.isalnum() for c in password):
        charset += 32
    raw_bits = len(password) * math.log2(charset) if charset else 0.0
    patterns = detect_weak_patterns(password)
    penalty = 20.0 * len(patterns)
    bits = max(0.0, raw_bits - penalty)
    label, stars = strength_label(bits)
    tips = []
    if len(password) < 12:
        tips.append("use at least 12-16 characters")
    if charset < 62:
        tips.append("mix upper/lowercase, digits and symbols")
    if len(password) > 0 and len(set(password)) <= len(password) / 3:
        tips.append("avoid repeated characters and common patterns")
    for p in patterns:
        tips.append(p)
    return {
        "length": len(password),
        "charset_space": charset,
        "bits": round(bits, 1),
        "raw_bits": round(raw_bits, 1),
        "label": label,
        "stars": stars,
        "crack_time": crack_time_text(bits),
        "crack_matrix": crack_time_matrix(bits),
        "patterns": patterns,
        "tips": tips,
    }


def format_vault_export(passwords, export_format="bitwarden", name_prefix="Generated Credential"):
    """Format generated credentials as Bitwarden, 1Password, or KeePass compatible CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    fmt = (export_format or "bitwarden").lower()
    if fmt == "bitwarden":
        writer.writerow(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"])
        for idx, pw in enumerate(passwords, 1):
            writer.writerow(["", "", "login", f"{name_prefix} #{idx}", "Generated locally by Secure Password Generator", "", "0", "", "", pw, ""])
    elif fmt == "1password":
        writer.writerow(["Title", "Website", "Username", "Password", "Notes"])
        for idx, pw in enumerate(passwords, 1):
            writer.writerow([f"{name_prefix} #{idx}", "", "", pw, "Generated locally by Secure Password Generator"])
    elif fmt == "keepass":
        writer.writerow(["Account", "Login Name", "Password", "Web Site", "Comments"])
        for idx, pw in enumerate(passwords, 1):
            writer.writerow([f"{name_prefix} #{idx}", "", pw, "", "Generated locally by Secure Password Generator"])
    else:
        raise ValueError(f"Unsupported export format: {export_format}")
    return buf.getvalue()


def _supports_color():
    return sys.stdout.isatty() and "--no-color" not in sys.argv


def _color(text, code, enabled):
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _bar(stars, total=5):
    return "█" * stars + "░" * (total - stars)


def _copy_to_clipboard(text):
    try:
        if sys.platform == "win32":
            subprocess.run(["clip"], input=text.encode("utf-16le"), check=True, timeout=5)
        elif sys.platform == "darwin":
            subprocess.run(["pbcopy"], input=text.encode("utf-8"), check=True, timeout=5)
        else:
            for cmd in (["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["wl-copy"]):
                try:
                    subprocess.run(cmd, input=text.encode("utf-8"), check=True, timeout=5)
                    break
                except FileNotFoundError:
                    continue
            else:
                return False
        return True
    except Exception:
        return False


def build_parser():
    p = argparse.ArgumentParser(
        prog="secure_password_generator.py",
        description="Generate strong random passwords, EFF passphrases, API keys, UUIDs, and recovery codes; audit strength; and export for password managers.",
        epilog="Examples:\n  spg\n  spg -l 24 -c 5 --export bitwarden\n  spg --passphrase 6\n  spg --format apikey --prefix sk_prod_\n  spg --check 'MyOldPassword2025!'")
    p.add_argument("-l", "--length", type=int, default=None, help="password or token length (default 16; 32 for apikey/hex)")
    p.add_argument("--profile", choices=["nist", "ad", "pin"],
                   help="policy preset: nist (16 chars), ad (14 chars), pin (12 chars)")
    p.add_argument("--format", choices=["password", "passphrase", "apikey", "uuid4", "hex", "pronounceable", "recovery"],
                   default=None, help="credential format (default: password, or passphrase when -p is used)")
    p.add_argument("--prefix", default="sk_live_", help="prefix for --format apikey (default 'sk_live_')")
    p.add_argument("-c", "--count", type=int, default=1, help="how many credentials to generate (default 1)")
    p.add_argument("--no-uppercase", action="store_true", help="exclude uppercase letters")
    p.add_argument("--no-numbers", action="store_true", help="exclude digits")
    p.add_argument("--no-symbols", action="store_true", help="exclude special characters")
    p.add_argument("--no-ambiguous", action="store_true", help="exclude look-alike characters (Il1O0o|)")
    p.add_argument("-p", "--passphrase", nargs="?", type=int, const=5, metavar="WORDS",
                   help="generate a word passphrase instead (default 5 words)")
    p.add_argument("--separator", default="-", help="separator for passphrase mode (default '-')")
    p.add_argument("--check", metavar="PASSWORD", help="audit the strength and weak patterns of an existing password")
    p.add_argument("--export", choices=["bitwarden", "1password", "keepass"],
                   help="output generated credentials as password-manager CSV")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON")
    p.add_argument("--copy", action="store_true", help="copy the first generated credential to the clipboard")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("-q", "--quiet", action="store_true", help="print only the generated credential(s)")
    return p


def resolve_profile(args):
    """Merge a --profile preset with explicit CLI flags."""
    presets = {
        "nist": {"length": 16, "no_uppercase": False, "no_numbers": False, "no_symbols": False},
        "ad": {"length": 14, "no_uppercase": False, "no_numbers": False, "no_symbols": False},
        "pin": {"length": 12, "no_uppercase": True, "no_numbers": False, "no_symbols": True},
    }
    preset = presets.get(args.profile or "", {"length": 16, "no_uppercase": False, "no_numbers": False, "no_symbols": False})
    return {
        "length": args.length if args.length is not None else preset["length"],
        "no_uppercase": preset["no_uppercase"] or args.no_uppercase,
        "no_numbers": preset["no_numbers"] or args.no_numbers,
        "no_symbols": preset["no_symbols"] or args.no_symbols,
    }


def main(argv=None):
    args = build_parser().parse_args(argv)
    color = _supports_color() and not args.no_color

    if args.check:
        r = rate_password(args.check)
        # Snapshot the audit metrics as plain JSON data so the report only carries
        # derived values (length, entropy, labels), never the password itself.
        r = json.loads(json.dumps(r))
        if args.json:
            print(json.dumps({"mode": "check", **r}, indent=2))
            return 0
        if args.quiet:
            print(f"{r['label']} ({r['bits']:.0f} bits)")
            return 0
        print(_color("\nPassword strength audit", "1;36", color))
        print(f"  Length       : {r['length']}")
        print(f"  Entropy      : {r['bits']:.1f} bits (raw {r['raw_bits']:.1f})")
        print(f"  Rating       : {_color(r['label'], '32' if r['stars'] >= 4 else ('33' if r['stars'] >= 3 else '31'), color)}  {_bar(r['stars'])}")
        print(f"  1 GPU (10B/s): ~{r['crack_matrix']['consumer_gpu']}")
        print(f"  8x GPU (1T/s): ~{r['crack_matrix']['eight_gpu_rig']}")
        for tip in r["tips"]:
            print(f"  Tip          : {tip}")
        print()
        return 0

    if args.count < 1:
        sys.exit("--count must be at least 1")

    outputs = []
    if args.format in ("apikey", "uuid4", "hex", "pronounceable", "recovery"):
        mode = args.format
        tok_len = args.length if args.length is not None else 32
        pool_bits = 0.0
        for _ in range(args.count):
            val, pool_bits = generate_token(mode, length=tok_len, prefix=args.prefix)
            outputs.append(val)
    elif args.passphrase is not None or args.format == "passphrase":
        words = args.passphrase if args.passphrase is not None else 5
        pool_bits = passphrase_entropy_bits(words)
        for _ in range(args.count):
            outputs.append(generate_passphrase(words, args.separator))
        mode = "passphrase"
    else:
        cfg = resolve_profile(args)
        pool = build_pool(not cfg["no_uppercase"], not cfg["no_numbers"], not cfg["no_symbols"], args.no_ambiguous)
        pool_bits = entropy_bits(cfg["length"], len(pool))
        for _ in range(args.count):
            outputs.append(generate_secure_password(cfg["length"], not cfg["no_uppercase"], not cfg["no_numbers"],
                                                    not cfg["no_symbols"], args.no_ambiguous))
        mode = "password"

    copied = _copy_to_clipboard(outputs[0]) if args.copy else False

    if args.export:
        sys.stdout.write(format_vault_export(outputs, args.export))
        return 0

    if args.json:
        label, stars = strength_label(pool_bits)
        print(json.dumps({
            "mode": mode,
            "profile": args.profile,
            "passwords": outputs,
            "count": len(outputs),
            "bits": round(pool_bits, 1),
            "label": label,
            "stars": stars,
            "crack_time": crack_time_text(pool_bits),
            "crack_matrix": crack_time_matrix(pool_bits),
            "copied": copied,
        }, indent=2))
        return 0

    if args.quiet:
        for o in outputs:
            print(o)
        return 0

    label, stars = strength_label(pool_bits)
    rating_color = "32" if stars >= 4 else ("33" if stars >= 3 else "31")
    matrix = crack_time_matrix(pool_bits)
    print()
    print(_color("  Secure Password Generator", "1;36", color))
    print(_color("  " + "─" * 48, "2", color))
    for i, o in enumerate(outputs, 1):
        prefix_s = f"  {i}. " if len(outputs) > 1 else "  Credential : "
        print(_color(prefix_s, "1", color) + _color(o, "1;97", color))
    print(f"  Strength   : {_color(label, rating_color, color)}  {_bar(stars)}  ({pool_bits:.0f} bits)")
    print(f"  Crack (GPU): ~{matrix['consumer_gpu']} (10B/s) | ~{matrix['eight_gpu_rig']} (8x RTX 4090)")
    if args.copy:
        print(_color("  Copied the first credential to clipboard ✓" if copied else "  Clipboard not available on this system", "32" if copied else "33", color))
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
