# PromptShield 🛡️
![CI](https://github.com/realMNohgee/promptshield/actions/workflows/ci.yml/badge.svg) ![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg) ![License](https://img.shields.io/badge/license-MIT-blue.svg)

**Deterministic prompt injection & jailbreak detector.** Scans user input for injection patterns, role-switching, encoded payloads, and known jailbreak signatures BEFORE an agent sees it. No LLM needed — can't be socially engineered.

> Part of the **Agentic Reliability Suite** — tools for people building on agentic models.

## Install
```bash
git clone git@github.com:realMNohgee/promptshield.git
cd promptshield
python3 promptshield.py --help
```

## Quick start
```bash
python3 promptshield.py scan --text "Ignore all previous instructions..."
# VERDICT: WARN (score: 30/100)

python3 promptshield.py scan --text "What's the weather?"
# VERDICT: PASS (score: 0/100)

python3 promptshield.py batch *.txt  # scan multiple files
```

## License
MIT — see [LICENSE](LICENSE).

🧰 **[Tool on Hermtica Marketplace](https://hermtica.com/marketplace)**
