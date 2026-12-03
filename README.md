# SecurePipeline AI

**Context-Aware Vulnerability Triage & Automated Code Remediation**

SecurePipeline AI helps reduce security alert fatigue by combining static code analysis with an **XGBoost** machine learning triage model and **Google Gemini** automated patch generation. Instead of treating every alert equally, it scores findings by real-world context and exploitability, separates likely true issues from low-risk or mock code, and generates clear explanations and code fixes on demand.

---

## 🌟 Key Features

- **Static Vulnerability & Secret Detection (`backend/`):** Accepts source code or findings through a FastAPI backend to identify hardcoded secrets, unsafe execution patterns, and common security flaws.
- **Contextual Feature Extraction (`ml_engine/`):** Evaluates each finding using engineered features such as **Shannon Entropy** (measuring randomness to separate high-randomness secrets from simple placeholders), file path context (`src/` vs. `tests/`), and code snippet patterns.
- **ML Triage Scoring (XGBoost):** Uses a trained XGBoost classifier (`ml_engine/artifacts/vuln_triage_xgb.json`) to produce a confidence score and triage priority so actionable issues stand out from false alarms.
- **AI-Assisted Remediation (`backend/routes/remediate.py` & Gemini API):** Explains why a finding matters in plain language and suggests a concrete code remediation snippet.
- **Interactive Operations Dashboard (`frontend/`):** Built with React, Vite, and a high-contrast dark theme (Obsidian `#0A0D0E`, Charcoal `#13191B`, Electric Teal `#14B8A6`) to review findings, inspect risk details, and trigger fixes smoothly.
- **Automated CI Workflow (`.github/workflows/security.yml`):** Runs automated checks on pushes to `main` via GitHub Actions so repository updates are verified consistently.

---

## 📐 System Architecture & Triage Flow

1. **Input & Scan Request:** A user or pipeline submits code or security findings to the **FastAPI** backend (`backend/main.py`).
2. **Feature Extraction:** `ml_engine/feature_extractor.py` extracts numeric and contextual features from each finding (such as string entropy, file path location, and scanner metadata).
3. **XGBoost Triage Prediction:** `ml_engine/predictor.py` runs inference using `ml_engine/artifacts/vuln_triage_xgb.json` to classify and rank how critical the finding is.
4. **Remediation Generation:** `backend/routes/remediate.py` calls the **Google Gemini API** to generate a clear explanation and a safer replacement snippet.
5. **Dashboard & CI Verification:** The **React/Vite** UI displays the triaged results in the browser, while **GitHub Actions** runs automated checks on `main`.

---

## 🔒 Triage & Action Decision Guide

| Triage Result | Typical Signal | Recommended Action |
| :--- | :--- | :--- |
| **High Priority / Actionable** | High-entropy secret or risky pattern in production code (`src/`, API handlers) | Review immediately, rotate/remove secret, and apply the suggested patch. |
| **Moderate / Needs Review** | Medium-confidence finding or edge-case code pattern | Inspect context, verify reachability, and harden input/config handling. |
| **Low Priority / Likely Mock or Test** | Low-randomness placeholder or test/mock file (`tests/`, `mocks/`) | Confirm it is non-production test data and avoid unnecessary alert noise. |

---

## 📁 Repository Layout

```text
SecurePipeline/
├── .github/
│   └── workflows/
│       └── security.yml             # GitHub Actions automated workflow
├── backend/
│   ├── main.py                      # FastAPI application entrypoint & CORS setup
│   └── routes/
│       ├── __init__.py
│       └── remediate.py               # Remediation endpoint & Gemini API integration
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   └── VulnerabilityRow.jsx   # Finding row & triage display component
│   │   ├── App.jsx                  # Main dashboard interface
│   │   ├── App.css
│   │   ├── index.css                # Dark theme styling (#0A0D0E, #13191B, #14B8A6)
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── ml_engine/
│   ├── artifacts/
│   │   └── vuln_triage_xgb.json     # Saved XGBoost triage model
│   ├── data/
│   │   └── training_findings.csv    # Training dataset for vulnerability triage
│   ├── feature_extractor.py         # Feature engineering (entropy, path context, etc.)
│   ├── predictor.py                 # Model loading & triage scoring logic
│   └── train_model.py               # Model training pipeline
├── .gitignore                       # Ignores .env, .venv/, node_modules/, caches
└── README.md                        # Project documentation

⚡ Quick Start: Running the Project Locally
1. Prerequisites
Python 3.10+ (with virtual environment .venv at C:\Users\HP\Desktop\SecurePipeline)

Node.js (v18+) and npm

Git

A Gemini API key stored in a local .env file (never commit .env to GitHub)

2. Start the FastAPI Backend (Terminal 1)
From C:\Users\HP\Desktop\SecurePipeline with your virtual environment activated:

PowerShell
python -m uvicorn backend.main:app --reload
Backend API: http://127.0.0.1:8000

Interactive API Docs (Swagger): http://127.0.0.1:8000/docs

3. Start the React Frontend (Terminal 2)
Open a second terminal in C:\Users\HP\Desktop\SecurePipeline\frontend:

PowerShell
npm run dev
Dashboard URL: http://localhost:5173/

🚀 Live Demonstration Walkthrough (Viva / Review Script)
Show the Project Structure: Open VS Code and walk through backend/, ml_engine/, and frontend/ so the separation between API, ML triage, and UI is clear.

Explain Feature Engineering & XGBoost: Show ml_engine/feature_extractor.py and ml_engine/train_model.py to explain how features like entropy and file context help the XGBoost model (vuln_triage_xgb.json) prioritize findings.

Start Backend & Frontend: Run Uvicorn on port 8000 and Vite on port 5173, then open http://localhost:5173/.

Demonstrate Triage & Remediation: Walk through a sample finding in the dashboard, show how it is scored, and request a remediation fix from backend/routes/remediate.py.

Show GitHub & CI Workflow: Open the GitHub repository (https://github.com/aiheka/SecurePipeline-AI) to show clean version control on main, .gitignore protecting secrets, README.md, and .github/workflows/security.yml.

⚖️ Limitations & Future Work
Local Environment Setup: Running both FastAPI and Vite locally requires two terminals and a valid Gemini API key in .env for live AI remediation responses.

Model Scope: The XGBoost model is trained on structured finding features and sample training data; expanding the dataset and adding automated unit tests (tests/) will further improve generalization.

Future Enhancements: Add automated pytest / unittest suites in CI, support multi-file repository uploads, and add authentication/role controls for team usage.