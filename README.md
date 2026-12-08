# AegisAsset AI — Secure IT-AI Asset & Vulnerability Management System

A self-contained, full-stack IT Asset & Vulnerability Management (CMDB + Risk Triage) platform powered by a **guarded Natural-Language AI Security Copilot**, explainable composite risk scoring, RBAC enforcement, and a **tamper-evident SHA-256 hash-chained audit trail**.

## Architecture

- **Backend (`backend/`)**: Python FastAPI + SQLAlchemy (SQLite WAL by default, PostgreSQL-compatible via `DATABASE_URL`)
  - **Authentication & RBAC (`app/security.py`, `app/routers/auth.py`)**: Per-user salted `scrypt` password hashing, `HS256` JWT tokens, constant-time verification, sliding-window rate limiting on login & copilot endpoints, and least-privilege roles (`admin`, `analyst`, `viewer`).
  - **Explainable AI Risk Engine (`app/risk_engine.py`)**: Scores findings (0–100) using CVSS, EPSS probability, CISA KEV status, public exploit availability, asset criticality, tier (`production`/`staging`/`development`), and network exposure (`internet_facing`/`internal`/`isolated`). Generates tailored patch commands, compensating controls, and verification steps.
  - **Guarded AI Security Copilot (`app/copilot.py`)**:
    - Prompt-injection & secret-exfiltration detection (`COPILOT_GUARDRAIL_BLOCKED` audited).
    - Parameterized ORM retrieval (zero raw SQL).
    - Works **100% offline out of the box** via the deterministic Local NLP Security Engine, and optionally upgrades synthesis with any OpenAI-compatible endpoint (`LLM_API_KEY` in `backend/.env`).
  - **Tamper-Evident Audit Log (`app/security.py`, `app/routers/audit.py`)**: Every login, asset creation/quarantine/scan, finding triage, and AI query is linked via SHA-256 chain hashing (`prev_hash` → `entry_hash`) with live verification (`GET /api/audit/verify`).
- **Frontend (`frontend/`)**: React + TypeScript + Vite SecOps dashboard (`Posture Overview`, `AI Security Copilot`, `Asset Inventory`, `Vulnerability Triage`, `Security & Audit`).

## Quick Start

### 1. Backend
```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend
```powershell
cd frontend
npm run dev
```
App URL: `http://localhost:5173`

### Demo RBAC Accounts
| Role | Username | Password | Permissions |
| --- | --- | --- | --- |
| Admin (CISO) | `admin` | `Admin@123!` | Full access, user creation, asset deletion, audit verification |
| Security Analyst | `analyst` | `Analyst@123!` | Asset onboarding, scans, quarantine, triage playbooks, audit view, AI Copilot |
| Compliance Viewer | `viewer` | `Viewer@123!` | Read-only posture, inventory, findings, and scoped AI Copilot |

## Running Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
