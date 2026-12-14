# Retail Nexus — Omnichannel Retail Supply-Chain & CX Orchestrator (Project 06b)

Customer chat for order tracking (WISMO), returns/refunds and stock, protected by a 6-layer guardrail
pipeline. Claude is primary, local Ollama (`llama3.1:8b`) is the fallback (`app/llm_router.py`).

## Run locally
```powershell
python -m venv .venv; .venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m pytest -q                 # unit tests + red-team gate
.venv\Scripts\streamlit run ui/streamlit_app.py    # customer chat + Supervisor queue
```
Optional: `CX_USE_LLM=1` lets Claude/Ollama rephrase replies (facts are verified; decisions never come from the LLM).
API: `uvicorn app.main:app` — tokens via `AUTH_SIGNING_KEY=... python -m app.auth U-101` (supervisor: add `supervisor`).

## Rules enforced
- **OBO:** the user id comes from the verified token / session only; every order query filters on it. Another customer's order looks identical to a missing one.
- **Refund cap:** price from the DB (never from the message). <= $50 auto; > $50 → Supervisor HITL queue (`policies/refund_cap.rego` mirrors `app/policy.py`). 30-day window.
- **Injection / discount jailbreaks:** blocked at L2 (`tests/test_eval_gate.py` is the go-live gate).

## Layout
`app/` backend · `app/agents/` Intent / Inventory / CXResolution · `app/guardrails/` middleware · `ui/` Streamlit ·
`data/` synthetic orders + policy (no real PII) · `policies/` OPA · `tests/` · `docker-compose.prod.yml` + `deploy/`.

## Production deploy
1. `ollama pull llama3.1:8b` 2. copy `.env.prod.example` → `.env.prod`, fill real values (never commit)
3. TLS certs into `deploy/certs/tls.crt|tls.key` 4. `pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v`
5. `docker compose -f docker-compose.prod.yml up -d --build` 6. `curl -k https://localhost/healthz`
