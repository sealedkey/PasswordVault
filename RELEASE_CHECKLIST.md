# Release Checklist — PasswordVault

Complete every item before tagging a release. No exceptions.

---

## 1. Code hygiene

- [ ] All unit tests pass: `python -m pytest tests/ -v`
- [ ] No `TODO` / `FIXME` / `HACK` comments left in production code
- [ ] No debug `print()` calls left outside of `DEV_MODE` guards
- [ ] All new commands are listed in `cmd_guide()` and in `README.md`
- [ ] `cli/password.py` docstring header matches the current command list

---

## 2. Secrets scan

- [ ] `vault.enc` is NOT present in the repository
- [ ] `backups/` is NOT present in the repository
- [ ] `config.json` is NOT present in the repository
- [ ] No `.env` or `.env.*` files present
- [ ] No `.pem`, `.key`, `.p12`, or `.pfx` files present
- [ ] No `.pv_session_*.json` or `.pv_bf_*.json` files present
- [ ] Run `git ls-files | grep -E 'vault\.enc|config\.json|\.env|\.pem|\.key'` → empty output
- [ ] Pre-commit hook is working: `git config core.hooksPath .githooks`
- [ ] `.gitignore` covers all sensitive file patterns (verify against `.gitignore`)

---

## 3. Example files

- [ ] `vault.example` contains only `REDACTED_EXAMPLE` placeholders
- [ ] `example/entry.sample` contains only `REDACTED_EXAMPLE` placeholders
- [ ] `example/wallet.sample` contains only `REDACTED_EXAMPLE` placeholders
- [ ] `example/config.sample` contains `"DEV_MODE": false` (not true)

---

## 4. Documentation

- [ ] `README.md` is up to date (installation, all commands, security model)
- [ ] Security model table in README reflects actual crypto constants
- [ ] `PBKDF2_ITERATIONS` in `cli/crypto.py` matches README (currently: 600 000)
- [ ] `MAX_ATTEMPTS` in `cli/bruteforce.py` matches README (currently: 5)
- [ ] Default session timeout in `cli/session.py` matches README (currently: 30 min)

---

## 5. Dependencies

- [ ] `requirements.txt` lists exact minimum versions (`>=`) not pinned versions
- [ ] Run `pip-audit -r requirements.txt` — no known vulnerabilities
- [ ] No unnecessary dependencies added since last release

---

## 6. Cross-platform check

- [ ] `install.ps1` tested on Windows PowerShell (straight ASCII quotes, no smart quotes)
- [ ] `password.bat` resolves to correct Python path on Windows
- [ ] `cli/password.py` runs on Linux / macOS with `python cli/password.py <cmd>`
- [ ] `_clear_ps_history()` only runs on `sys.platform == "win32"` — confirmed

---

## 7. Encryption integrity

- [ ] `cli/crypto.py` has NOT been modified (no changes to PBKDF2 iterations, key size, nonce size)
- [ ] Existing `vault.enc` from a previous version can still be decrypted with the same master password
- [ ] A vault created in this release can be decrypted — run `init`, `add`, `get` manually

---

## 8. GitHub Actions CI

- [ ] `.github/workflows/scan.yml` is present and correctly indented YAML
- [ ] CI passes on a clean push (no cached state)
- [ ] `secrets-scan` job: confirm it would block `vault.enc` if accidentally staged
- [ ] `test` job: confirm it runs `python -m pytest tests/ -v`
- [ ] `audit` job: confirm `pip-audit` runs against `requirements.txt`

---

## 9. Release commit

- [ ] All staged files reviewed with `git diff --cached`
- [ ] No unintended files in the staging area
- [ ] Commit message follows project convention: `Release vX.Y.Z — <summary>`
- [ ] Tag the release: `git tag -a vX.Y.Z -m "vX.Y.Z"`
- [ ] GitHub repo is set to **Private** (password manager — never public)

---

## 10. Post-release

- [ ] Verify the tag appears on GitHub
- [ ] `README.md` on the repo page renders correctly
- [ ] If the GitHub profile README references this project, link is correct

---

*If any item above cannot be checked, do not proceed with the release.*
