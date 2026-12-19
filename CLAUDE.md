# SecureVault (CSC232 final lab project)
- Python 3.12 venv at `.venv`. Tests: `.venv\Scripts\python -m pytest -q tests` (must stay green).
- `scripts/run_all_demos.py` regenerates every screenshot; `docs/build_docs.py` rebuilds docs from `results/`.
- UI: plain conventional internal-tool look (neutral greys, one blue accent). No Nuvio styling, no AI-look tells.
- Never fabricate phishing-exercise results; the report fills itself from `results/phishing_results.json`.
- Never commit `keys/` or `instance/`.
