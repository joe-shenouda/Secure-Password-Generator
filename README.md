# Secure Password Generator

Project page: [www.shenouda.nl/secure-password-generator](https://www.shenouda.nl/secure-password-generator/).

[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-Secure-Password-Generator.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/Secure-Password-Generator)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/Secure-Password-Generator/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/Secure-Password-Generator/actions/workflows/tests.yml)
[![Live demo](https://img.shields.io/badge/Live%20demo-online-2ea44f?style=flat-square)](https://www.shenouda.nl/secure-password-generator/lab/)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

**Web app (PWA):** https://www.shenouda.nl/secure-password-generator/lab/ - generates passwords and EFF passphrases locally with WebCrypto, works offline, and offers an opt-in Have I Been Pwned k-anonymity check (only a 5-character SHA-1 prefix leaves the browser). Source in web/.

**Windows desktop app:** download `Secure-Password-Generator.exe` (portable) or `Secure-Password-Generator-Setup-2.2.exe` (installer) from the [latest release](https://github.com/joe-shenouda/Secure-Password-Generator/releases/latest) - a full offline desktop app packaged with Tauri from the same `web/` Credential & Audit Lab, so it has Password, Passphrase and Keys & Tokens modes, NIST/AD/PIN profiles, the 4-tier crack-time matrix, opt-in HIBP k-anonymity breach check, deep password auditor, and bulk Bitwarden/1Password/KeePass/JSON exports with no browser or Python install needed. Verify SHA-256 against `SHA256SUMS.txt`. Builds are unsigned while code-signing certificate secrets are not configured, so Windows SmartScreen may show an "Unknown publisher" warning. It works fully offline; the HIBP check is opt-in and sends only a 5-character SHA-1 hash prefix.

![Secure Password & Credential Lab web app: Keys & Tokens tab with a generated API key and the 4-tier crack-time matrix](web-app.png)

A lightweight, single-file, dependency-free Python toolkit that generates strong random passwords with Python's built-in `secrets` module, rates password strength and can copy results to your clipboard.

Created by Joe Shenouda ([www.shenouda.nl](https://www.shenouda.nl))

![Secure Password Generator CLI: password strength audit with pattern tips, an API key and a recovery code](screenshot.png)

![Terminal demo: auditing P@ssw0rd2024, an API key, a recovery code and a 20-character password](terminal-demo.gif)

## Features

- **Strong by construction:** uses `secrets.choice` / `secrets.SystemRandom` (Python) and `crypto.getRandomValues` (WebCrypto PWA).
- **Multiple Credential Formats:** standard random passwords, **EFF large Diceware passphrases** (7,776 words), **API Keys** (`--format apikey --prefix sk_prod_`), **Pronounceable CVCV passwords**, **Crockford Base32 Recovery Codes** (`XXXX-XXXX-XXXX-XXXX`), **UUIDv4**, and **256-bit Hex Secrets** for `.env` / JWTs.
- **4-Tier Crack-Time Threat Matrix:** compares estimated offline crack times across Online Rate-Limited (100/s), 1× GPU (10B/s), 8× RTX 4090 Rig (1T/s), and Cluster (100T/s).
- **Deep Password & Pattern Auditor (`--check` & Web PWA):** detects keyboard walks, l33t-speak dictionary words (`P@ssw0rd`), repeated character runs, and calendar years with entropy penalties — plus opt-in **HIBP k-anonymity breach checking** (only a 5-char SHA-1 prefix leaves the browser).
- **Bulk Vault Manager Exports:** generate batches and export directly to **Bitwarden CSV**, **1Password CSV**, **KeePass CSV**, or **JSON** (`--export bitwarden|1password|keepass` or 1-click in the Web PWA).
- **Policy profiles & desktop app:** `--profile nist|ad|pin`, `--no-ambiguous`, `--copy`, `--json`, `spg` console entrypoint (`pip install .`), and the full Windows desktop app built with Tauri from the same `web/` Credential & Audit Lab (portable exe and installer release assets). The lightweight Tkinter `password_gui.py` remains available from source.
- **Zero dependencies:** Python standard library only; 100% offline WebCrypto PWA.

## Requirements

- **Windows desktop app:** none (standalone executable; Windows 10/11 with WebView2).
- **Python CLI / GUI from source:** Python 3.9 or newer (standard library only).

## Windows desktop app (no Python required)

1. Download `Secure-Password-Generator.exe` (portable) or `Secure-Password-Generator-Setup-2.2.exe` (installer), plus `SHA256SUMS.txt`, from the [latest release](https://github.com/joe-shenouda/Secure-Password-Generator/releases/latest).
2. Verify the SHA-256 of the downloaded exe(s): `(Get-FileHash .\Secure-Password-Generator.exe -Algorithm SHA256).Hash.ToLower()` (and the setup exe if used) must match `SHA256SUMS.txt`.
3. Run the portable exe or the installer to open the offline Credential & Audit Lab desktop app: Password, Passphrase and Keys & Tokens modes, NIST/AD/PIN profiles, the 4-tier crack-time matrix, opt-in HIBP k-anonymity check, deep password auditor, and bulk Bitwarden/1Password/KeePass/JSON exports.

## Install (optional)

```bash
pip install .
spg --length 24
```

You can also run the single-file script directly without installing:

## Usage

```bash
# Default: one 16-character password with a strength rating
python secure_password_generator.py

# A 24-character password, five of them
python secure_password_generator.py -l 24 -c 5

# Copy the generated password to the clipboard
python secure_password_generator.py -l 20 --copy

# Policy presets
python secure_password_generator.py --profile nist
python secure_password_generator.py --profile ad
python secure_password_generator.py --profile pin

# Memorable passphrase (6 words from the EFF list + number, ~84 bits)
python secure_password_generator.py --passphrase 6

# Rate an existing password
python secure_password_generator.py --check 'MyOldPassword1!'

# Machine-readable output / script-friendly
python secure_password_generator.py -l 32 --json
python secure_password_generator.py -l 32 -q
```

Example output:

```text
  Secure Password Generator
  ──────────────────────────────────────────────
  Password   : 3sAHv_x;-kbxHzaT
  Strength   : Very strong  ████░  (103 bits)
  Crack time : ~centuries  (offline attack at 10 billion guesses/second)
```

## Options

| Option | What it does |
|---|---|
| `-l, --length N` | Password length (default `16`; `14` for `--profile ad`, `12` for `--profile pin`) |
| `--profile {nist,ad,pin}` | Policy preset: `nist` = 16 chars all classes, `ad` = 14 chars all classes, `pin` = 12 lowercase + digits |
| `-c, --count N` | Generate N passwords (default `1`) |
| `--no-uppercase` / `--no-numbers` / `--no-symbols` | Leave a character class out |
| `--no-ambiguous` | Leave out look-alike characters (`Il1O0o|`) |
| `-p, --passphrase [WORDS]` | Word passphrase instead of a random string (default 5 words) |
| `--separator S` | Word separator for passphrase mode (default `-`) |
| `--check PASSWORD` | Rate an existing password and exit |
| `--json` | Print JSON (`mode`, `profile`, `passwords`, `bits`, `label`, `crack_time`, `copied`) |
| `--copy` | Copy the first generated password to the clipboard |
| `--no-color` | Disable ANSI colours |
| `-q, --quiet` | Print only the password(s) |

## Lightweight Tkinter GUI (source)  

The release desktop app is the full Credential & Audit Lab built from `web/` with Tauri. For a minimal GUI straight from source (no browser needed), run the Tkinter script:

```bash
python password_gui.py
```

Set the length and count, tick the character classes (or switch to a word passphrase), press **Generate** and use **Copy first** to put the first password on the clipboard. The window shows the same strength rating and crack-time estimate as the CLI.

## Tests

```bash
python -m pip install pytest
python -m pytest -q      # or: python -m unittest discover -s tests
```

The suite covers the EFF wordlist, guaranteed character classes, ambiguous-character exclusion, passphrase entropy, the CLI JSON output and the policy profiles. CI runs it on Python 3.10, 3.12 and 3.13.

## Use it in your own Python code

```python
from secure_password_generator import generate_secure_password, generate_passphrase, rate_password

print(generate_secure_password(24))                 # 24-character password
print(generate_secure_password(20, include_special_chars=False))
print(generate_passphrase(6))                        # e.g. Trip-Pain-List-Duck-Blow-Club-80
print(rate_password('hunter2'))                      # {'label': 'Weak', 'bits': 36.2, ...}
```

## Notes on strength

- Random passwords: entropy = length x log2(pool size). With all classes, a 16-character password is about 104 bits.
- Passphrases: each word from the EFF large wordlist adds about 12.9 bits; 6 words + number is roughly 84 bits. If `eff_large_wordlist.py` is missing, the script falls back to a smaller 655-word list (~9.4 bits per word).
- The crack-time estimate assumes an offline attacker with 10 billion guesses per second against a fast hash, and is for guidance only.

## Roadmap

- **Web parity with the CLI:** bring the NIST, AD and PIN profiles plus `--no-ambiguous` to the PWA.
- **Policy audit exports:** optional local CSV/JSON logs of generated password metadata for audits (nothing stored remotely).
- **Accessibility and translations:** finish keyboard-only flows and add Dutch/German UI strings to the web app.
- **PWA hardening:** tighten the Content Security Policy and add offline smoke tests to CI.

## License

MIT. See the [LICENSE](LICENSE) file.

## Support

If you would like to support this project, you can [make a donation through PayPal](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR).

Don't forget to give this repo a star!
