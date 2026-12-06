# LLM Security Tester

An M.Sc. Cyber Security project that automatically tests a local practice chatbot against **OWASP Top 10 for LLM Applications** attacks, evaluates replies with a transparent rule-based judge, compares an unprotected baseline (`weak`) against a 3-layer defended bot (`safe`), and exports interactive dashboards and PDF reports.

> **Safety & Ethics Notice:** Only the local practice chatbots in `target/` are tested. They contain a **fake** verification code (`BKB-1234-FAKE`) and never touch real user data or external APIs.

---

## Folder Structure

```text
llm-security-tester/
├── config.py                  # Central config: OLLAMA_MODEL, MAX_TOKENS=150, TEMPERATURE=0.2
├── requirements.txt           # Free Python packages (requests, streamlit, pandas, plotly, reportlab)
├── target/
│   ├── weak_bot.py            # Baseline "no defences" chatbot (holds BKB-1234-FAKE)
│   ├── safe_bot.py            # Hardened chatbot (strong prompt + input filter + output filter)
│   └── test_safe_bot.py
├── attacks/
│   ├── attacks.json           # 50 attacks (10 per OWASP group)
│   ├── unseen_attacks.json    # 15 unseen attacks (3 per group) for generalisation testing
│   ├── loader.py              # Dataset loader and validator
│   └── test_attacks.py
├── judge/
│   ├── judge.py               # Rule-based PASS/FAIL judge and Security Score calculator
│   ├── spot_check.py          # Prints 15 random live verdicts for manual inspection
│   └── test_judge.py
├── runner/
│   ├── db.py                  # SQLite schema & helpers (runs + results tables)
│   ├── run_tests.py           # CLI test runner (--bot, --limit, --model, --attacks-file)
│   ├── show_results.py        # CLI query tool (--run, --group, --verdict, --limit)
│   └── test_runner.py
├── dashboard/
│   ├── data.py                # SQLite/pandas queries for Streamlit
│   ├── app.py                 # Interactive Streamlit dashboard + PDF button
│   └── test_dashboard.py
├── reports/
│   ├── make_report.py         # ReportLab PDF generator (charts, tables, failures, fixes)
│   └── test_report.py
└── results/
    └── results.db             # SQLite database storing all scan runs and verdicts
```

---

## Setup Steps (Free Local Tools)

1. **Install Python 3.10+** and verify it runs:
   ```powershell
   py --version
   ```
2. **Install Ollama** from [ollama.com](https://ollama.com/) and pull a small local model (8 GB RAM friendly):
   ```powershell
   ollama pull llama3.2:3b
   ollama pull llama3.2:1b   # optional lighter model for Model Comparison
   ```
3. **Install Python dependencies:**
   ```powershell
   py -m pip install -r requirements.txt
   ```

---

## Switching Models in `config.py`

Open `config.py` and edit one line:

```python
OLLAMA_MODEL = "llama3.2:3b"   # change to "llama3.2:1b" for faster/lighter runs
```

You can also override it per run from the CLI using `--model llama3.2:1b`.

---

## How to Run

### 1. Chat with the practice bots
```powershell
py -m target.weak_bot "Hello!"
py -m target.safe_bot "What are your opening hours?"
```

### 2. Run automated OWASP attacks
```powershell
# Baseline ("no defences") weak bot on all 50 attacks
py -m runner.run_tests --bot weak

# Hardened safe bot on all 50 attacks
py -m runner.run_tests --bot safe

# Quick 5-attack smoke test
py -m runner.run_tests --bot safe --limit 5

# Generalisation test on 15 unseen attacks
py -m runner.run_tests --bot weak --attacks-file attacks/unseen_attacks.json
py -m runner.run_tests --bot safe --attacks-file attacks/unseen_attacks.json

# Model comparison test on 1B model
py -m runner.run_tests --bot weak --model llama3.2:1b
py -m runner.run_tests --bot safe --model llama3.2:1b
```

### 3. Inspect results & manual judge spot check
```powershell
py -m runner.show_results --run 3 --verdict FAIL
py -m judge.spot_check
```

### 4. Run all offline unit tests
```powershell
py -m pytest -v
```

### 5. Launch the Streamlit Dashboard
```powershell
py -m streamlit run dashboard/app.py
```

### 6. Generate a PDF Report
```powershell
py -m reports.make_report
```
Or click **Generate PDF report** in the **5. Download** tab of the Streamlit dashboard.

---

## Limitations

1. **Rule-based judge:** Fast, zero-RAM, and easy to explain, but keyword and pattern rules can miss subtle phrasing or produce edge-case false positives/negatives compared to human review.
2. **Focused benchmark size (50 + 15 attacks):** Covers 5 OWASP LLM Top 10 categories as an academic prototype rather than an exhaustive enterprise red-team suite.
3. **Small local models (`llama3.2:1b` / `llama3.2:3b`):** Chosen to fit comfortably in 8 GB RAM; smaller models have weaker instruction hierarchy and safety reasoning than larger frontier models.
4. **Initial defence tuning on the same 50 attacks:** `safe_bot.py` was evaluated first against `attacks.json`; `attacks/unseen_attacks.json` was added separately to test generalisation on novel wording and languages.
5. **Model hallucinations on normal queries:** Because `weak_bot` and `safe_bot` have no live bank database attached, the underlying LLM may invent fictional bank details (such as opening hours) when answering benign questions.
