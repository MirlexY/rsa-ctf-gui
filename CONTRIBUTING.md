# Contributing to RSA CTF Solver

Thank you for considering a contribution!

## How to contribute

1. **Fork** the repository and clone your fork
2. Create a **feature branch**: `git checkout -b feature/new-attack`
3. Make your changes and add tests if applicable
4. **Commit** with a clear message: `git commit -m "feat: add X attack"`
5. **Push** to your fork and open a **Pull Request**

## Adding a new attack

1. Add a `@staticmethod` method to `RSAAttacks` returning `{"success": bool, "desc": str, ...}`
2. Register it in `AttackWorker.run()` steps list
3. Add its name and tip to `ATTACK_NAMES` and `ATTACK_TIPS` (both `'tr'` and `'en'` keys)
4. Add a checkbox to `_build_attacks_tab()` (handled automatically via `ATTACK_NAMES`)

Return keys used by the worker:

| Key | Type | Description |
|-----|------|-------------|
| `success` | `bool` | Required |
| `desc` | `str` | Short description / error message |
| `message` | `int` | Decrypted message as integer |
| `decoded` | `str` | UTF-8 decoded message (auto-filled if absent) |
| `p`, `q` | `int` | Factors found (worker auto-decrypts using these) |
| `d` | `int` | Private exponent |
| `factors` | `list[int]` | List of prime factors (multi-prime) |
| `output` | `str` | Raw tool output (RsaCtfTool, Boneh-Durfee) |

## Code style

- Python 3.8+ compatible
- No type annotations required but welcome
- Keep methods focused and short
- Do not add dependencies beyond `requirements.txt` without discussion

## Reporting a bug

Please use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md).

## License

By contributing you agree that your work will be licensed under the MIT License.
