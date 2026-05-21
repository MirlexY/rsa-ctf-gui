# rsa-ctf-gui

A GUI tool for RSA attacks, built for CTF competitions. Paste your `n`, `e`, `c` and let it try the attacks for you.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Parrot%20OS-informational)

🇹🇷 [Türkçe README](README_TR.md)

---

## What it does

Runs 16 different RSA attacks from a single window. You pick which ones to try, or just hit "Start All" and check the Results tab.

The attacks:

- `e=1` trivial check
- Small `e` / nth root
- Wiener (small `d`)
- Fermat (close primes)
- Trial division up to 100k
- FactorDB lookup
- Pollard p-1 and Pollard Rho
- Multi-prime RSA (`n = p × q × r × …`)
- Factorisation from a known `d`
- Boneh-Durfee (needs SageMath)
- Common modulus (same `n`, two `(e, c)` pairs)
- Hastad broadcast (same plaintext, `e` recipients)
- GCD between multiple moduli
- Franklin-Reiter related message (`m₂ = a·m₁ + b`)
- RsaCtfTool passthrough (50+ extra attacks)

Input can be decimal, hex (`0x…`), raw hex, or base64 — the tool detects it automatically.

There's also a parameter analyser that looks at your `n` and `e` and tells you which attacks are worth trying before you run anything.

---

## Requirements

- Python 3.8+
- PyQt5, pycryptodome, gmpy2, sympy (see `requirements.txt`)
- [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) — optional but strongly recommended
- SageMath — only needed for Boneh-Durfee

---

## Installation

```bash
git clone https://github.com/MirlexY/rsa-ctf-gui.git
cd rsa-ctf-gui
chmod +x install.sh
./install.sh
```

The installer handles dependencies, the desktop shortcut, and optionally RsaCtfTool. Tested on Kali Linux and Parrot OS.

If you prefer doing it manually:

```bash
pip3 install --user -r requirements.txt
python3 rsa_ctf_gui.py
```

---

## Usage

```bash
python3 rsa_ctf_gui.py
```

Or double-click the `.desktop` shortcut.

**Basic flow:**
1. **Input tab** — paste `n`, `e`, `c`. Any format works.
2. **Attacks tab** — optionally click Analyze first, then Start Attacks.
3. **Results tab** — decoded plaintext shows up here if anything worked.

**Multi-cipher attacks** need extra values in the table at the bottom of the Input tab:

| Attack | What to add |
|--------|------------|
| Hastad | `e` rows, each with a different `(n, c)` pair |
| Common Modulus | 2 rows with the same `n`, different `e` and `c` |
| Common Factor | Just fill the `n` column for each modulus |
| Franklin-Reiter | Fill `c₂`, `a`, `b` in the FR section |

Language can be switched between TR and EN with the button in the top-right corner.

---

## Project layout

```
rsa_ctf_gui.py          main application
requirements.txt        dependencies
install.sh              installer for Kali / Parrot
RSA-CTF-Solver.desktop  desktop shortcut
screenshots/            screenshots
README.md               this file
README_TR.md            Turkish version
LICENSE                 MIT
CONTRIBUTING.md         how to add a new attack
.github/                issue templates
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Adding a new attack is straightforward — the guide explains exactly what to implement and where to register it.

---

## Disclaimer

For CTF competitions, authorized penetration testing, and educational use only. Don't use this against systems you don't own.

---

MIT © [MirlexY](https://github.com/MirlexY)
