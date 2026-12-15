#!/usr/bin/env python3
"""Secure Password Generator — a single-file, dependency-free password toolkit.

Generates cryptographically secure passwords (Python's secrets module),
supports passphrase mode backed by the EFF large Diceware wordlist (7,776
words), rates password strength, and can copy results to the clipboard.
Importable too:

    from secure_password_generator import generate_secure_password
    print(generate_secure_password(24))
"""
from __future__ import annotations

import argparse
import json
import math
import secrets
import string
import subprocess
import sys

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
AMBIGUOUS = "Il1O0o|"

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
    """Generate a cryptographically secure random password.

    Backwards-compatible with the original script (same first four arguments).
    Guarantees at least one character from every enabled character class.
    """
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
    """Approximate offline brute-force time at 10 billion guesses/second."""
    if bits <= 0:
        return "instantly"
    seconds = (2 ** (bits - 1)) / guesses_per_second
    if seconds > 100 * 365.25 * 86400:
        return "centuries"
    if seconds > 1000 * 365.25 * 86400:
        return "millions of years"
    return _human_time(seconds)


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


def rate_password(password):
    """Estimate the strength of an existing password from its length and character sets."""
    charset = 0
    if any(c.islower() for c in password):
        charset += 26
    if any(c.isupper() for c in password):
        charset += 26
    if any(c.isdigit() for c in password):
        charset += 10
    if any(not c.isalnum() for c in password):
        charset += 32
    bits = len(password) * math.log2(charset) if charset else 0.0
    label, stars = strength_label(bits)
    tips = []
    if len(password) < 12:
        tips.append("use at least 12-16 characters")
    if charset < 62:
        tips.append("mix upper/lowercase, digits and symbols")
    if len(set(password)) <= len(password) / 3:
        tips.append("avoid repeated characters and common patterns")
    return {"length": len(password), "charset_space": charset, "bits": round(bits, 1), "label": label,
            "stars": stars, "crack_time": crack_time_text(bits), "tips": tips}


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
        description="Generate strong random passwords or passphrases, rate their strength and copy them to the clipboard.",
        epilog="Examples:\n  python secure_password_generator.py\n  python secure_password_generator.py -l 24 -c 5 --copy\n  python secure_password_generator.py --passphrase 6\n  python secure_password_generator.py --profile ad\n  python secure_password_generator.py --check 'MyOldPassword1!'")
    p.add_argument("-l", "--length", type=int, default=None, help="password length (default 16; 14 for --profile ad, 12 for --profile pin)")
    p.add_argument("--profile", choices=["nist", "ad", "pin"],
                   help="policy preset: nist (16 chars, all classes), ad (14 chars, all classes), pin (12 chars, lowercase + digits)")
    p.add_argument("-c", "--count", type=int, default=1, help="how many passwords to generate (default 1)")
    p.add_argument("--no-uppercase", action="store_true", help="exclude uppercase letters")
    p.add_argument("--no-numbers", action="store_true", help="exclude digits")
    p.add_argument("--no-symbols", action="store_true", help="exclude special characters")
    p.add_argument("--no-ambiguous", action="store_true", help="exclude look-alike characters (Il1O0o|)")
    p.add_argument("-p", "--passphrase", nargs="?", type=int, const=5, metavar="WORDS",
                   help="generate a word passphrase instead (default 5 words)")
    p.add_argument("--separator", default="-", help="separator for passphrase mode (default '-')")
    p.add_argument("--check", metavar="PASSWORD", help="rate the strength of an existing password and exit")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON")
    p.add_argument("--copy", action="store_true", help="copy the first generated password to the clipboard")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("-q", "--quiet", action="store_true", help="print only the password(s)")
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
        if args.json:
            print(json.dumps({"mode": "check", **r}, indent=2)); return 0
        if args.quiet:
            print(f"{r['label']} ({r['bits']:.0f} bits)"); return 0
        print(_color("\nPassword strength check", "1;36", color))
        print(f"  Length     : {r['length']}")
        print(f"  Entropy    : {r['bits']:.1f} bits")
        print(f"  Rating     : {_color(r['label'], '32' if r['stars'] >= 4 else ('33' if r['stars'] >= 3 else '31'), color)}  {_bar(r['stars'])}")
        print(f"  Crack time : ~{r['crack_time']} (offline, 10B guesses/s)")
        for tip in r["tips"]:
            print(f"  Tip        : {tip}")
        print()
        return 0

    if args.count < 1:
        sys.exit("--count must be at least 1")

    outputs = []
    if args.passphrase is not None:
        pool_bits = passphrase_entropy_bits(args.passphrase)
        for _ in range(args.count):
            outputs.append(generate_passphrase(args.passphrase, args.separator))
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

    if args.json:
        label, stars = strength_label(pool_bits)
        print(json.dumps({"mode": mode, "profile": args.profile, "passwords": outputs, "count": len(outputs),
                          "bits": round(pool_bits, 1), "label": label, "stars": stars,
                          "crack_time": crack_time_text(pool_bits), "copied": copied}, indent=2))
        return 0

    if args.quiet:
        for o in outputs:
            print(o)
        return 0

    label, stars = strength_label(pool_bits)
    rating_color = "32" if stars >= 4 else ("33" if stars >= 3 else "31")
    print()
    print(_color("  Secure Password Generator", "1;36", color))
    print(_color("  " + "─" * 46, "2", color))
    for i, o in enumerate(outputs, 1):
        prefix = f"  {i}. " if len(outputs) > 1 else "  Password   : "
        print(_color(prefix, "1", color) + _color(o, "1;97", color))
    print(f"  Strength   : {_color(label, rating_color, color)}  {_bar(stars)}  ({pool_bits:.0f} bits)")
    print(f"  Crack time : ~{crack_time_text(pool_bits)}  (offline attack at 10 billion guesses/second)")
    if args.copy:
        print(_color("  Copied the first password to the clipboard ✓" if copied else "  Clipboard not available on this system", "32" if copied else "33", color))
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
