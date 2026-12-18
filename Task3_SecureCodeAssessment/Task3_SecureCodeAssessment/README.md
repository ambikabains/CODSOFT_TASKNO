# Task 3 - Secure Code Assessment

**Target:** NoteApp, a small Flask web app (login, notes search, file upload/download, admin page)
written intentionally vulnerable for this assessment.

## Folder contents
| Path | What it is |
|---|---|
| `vulnerable_app/app.py` | Original code with the flaws (every flaw is commented `# VULN`) |
| `fixed_app/app.py` | Secured version (every fix is commented `# FIX`) |
| `scan_results/` | Bandit reports (HTML + text) for both versions, plus the verification output |
| `verify_fixes.py` | Safe local proof-of-concept tests: exploit works on vulnerable app, blocked on fixed app |

## Method
1. **Static analysis:** Bandit (`bandit -r vulnerable_app`) -> 12 findings (6 High, 4 Medium, 2 Low).
2. **Manual review:** found issues Bandit cannot see (XSS, IDOR, broken access control, path traversal, CSRF, unrestricted upload).
3. **Fix and re-test:** fixed app re-scanned (only 3 Low notes about using `subprocess`, which is safe with an argument list and validated input), and `verify_fixes.py` confirms all 9 checks are blocked.

## How to run
```
pip install flask bandit
bandit -r vulnerable_app -f html -o scan_results/bandit_vulnerable.html
python verify_fixes.py
```
Run the apps only on localhost, and never deploy `vulnerable_app`.

## Findings summary
| # | Vulnerability | Location | CWE / OWASP 2021 | Severity | Fix |
|---|---|---|---|---|---|
| 1 | SQL injection (login, search, register) | `login`, `search`, `register` | CWE-89 / A03 | High | Parameterized queries |
| 2 | OS command injection | `ping` | CWE-78 / A03 | High | No `shell=True`, validate input, admin only |
| 3 | Reflected / stored XSS | `search`, `index`, `upload` | CWE-79 / A03 | High | Jinja2 auto-escaping |
| 4 | Broken access control (forged `role` cookie) | `admin`, `login` | CWE-602, CWE-285 / A01 | High | Role kept in signed server session + decorators |
| 5 | IDOR on notes | `note` | CWE-639 / A01 | High | Ownership check in query |
| 6 | Path traversal on download | `download` | CWE-22 / A01 | High | `send_from_directory` |
| 7 | Unrestricted file upload + unsafe filename | `upload` | CWE-434, CWE-22 / A04 | High | Extension allow-list, `secure_filename`, random prefix, size limit |
| 8 | Weak password hashing (unsalted MD5) | `init_db`, `register`, `login` | CWE-328 / A02 | High | `generate_password_hash` (salted) |
| 9 | Hardcoded secret key and credentials | top of file, `init_db` | CWE-798 / A07 | Medium | Environment variables |
| 10 | No CSRF protection | all POST routes | CWE-352 / A01 | Medium | Per-session CSRF token |
| 11 | Debug mode on, bound to 0.0.0.0 | `__main__` | CWE-489, CWE-668 / A05 | High | `debug=False`, 127.0.0.1 |
| 12 | Insecure cookie flags, weak session handling | `login`, `logout` | CWE-1004, CWE-384 / A07 | Medium | HttpOnly, SameSite, `session.clear()` |

## Secure coding practices applied
Parameterized queries, output encoding, input validation, salted password hashing, least privilege and
server-side authorization, secrets from the environment, CSRF tokens, safe file handling, generic error
messages, debug off, secure cookie flags.
