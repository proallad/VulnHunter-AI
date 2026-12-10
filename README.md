# VulnHunter AI

**An Agentic AI-Powered Vulnerability Discovery and Evidence-Based Validation Platform for Bug Bounty Research**

Ostad AI Engineering Capstone | Proallad Chandra Day

**Release scope:** academic research prototype / restricted live demonstration, not a production vulnerability scanner.

[Live demo](https://vulnhunter-ai.onrender.com/) · [AI evidence analyzer](https://vulnhunter-ai.onrender.com/ai-agent.html) · [Evaluation notebook](evaluation/VulnHunter_AI_Recorded_Run_Evaluation.ipynb) · [AI usage disclosure](ai_usage.md) · [Docker guide](docker/README.md)

## Problem and intended impact

Security researchers spend time collecting evidence, consulting security references, filtering unsupported findings and preparing reports. VulnHunter AI explores a hybrid approach that combines deterministic observations, retrieval-augmented generation (RAG), structured LLM assessments and explicit human review. The goal is to reduce repetitive analysis without treating an AI response as proof of an exploitable vulnerability.

## Implemented scope

- Authenticated web interface for sanitized HTTPS response-header evidence.
- Deterministic classification of Content-Security-Policy, Strict-Transport-Security and X-Content-Type-Options as present, missing, empty or insufficiently evidenced, as applicable.
- LangGraph workflow, local knowledge retrieval, OpenRouter LLM integration, structured output and evidence-reference checks.
- Owned-homepage evidence collection: fixed approved URL in the browser on the cloud demo, and a separate loopback-only research preview for local collection.
- Human review and JSON draft export. Review decisions are temporary until exported; no automatic submission.
- Docker Compose development stack, automated GitHub Actions checks and a restricted Render deployment.
- Recorded synthetic evaluation, baseline comparison and local health-endpoint benchmark.

The repository also contains inherited scanner, dashboard, administration and educational modules. Their presence does not establish complete vulnerability coverage or production readiness. Active scanning, admin and public registration are disabled in the restricted cloud demo. XSS, SQLi, IDOR, SSRF and business-logic exploit discovery are not validated capabilities of the evaluated AI workflow.

## Architecture

```mermaid
flowchart TD
    A[Authenticated researcher] --> B[Sanitized header input or fixed owned homepage]
    B --> C[Evidence validation and deterministic observations]
    C --> D{Actionable observations?}
    D -- No --> E[Skip inference]
    D -- Yes --> F[Retrieve relevant knowledge]
    F --> G[OpenRouter LLM]
    G --> H[Structured output and evidence consistency checks]
    H --> I[Human review]
    E --> I
    I --> J[Local JSON research draft]
```

**Stack:** HTML, CSS, JavaScript; Python 3.12, FastAPI, Pydantic, SQLAlchemy, SQLite; LangGraph, TF-IDF/cosine retrieval, OpenRouter; Docker Compose, Nginx, GitHub Actions, Render and Google Colab.

**Model approach:** the application integrates pretrained LLMs via OpenRouter rather than training or fine-tuning its own foundation model. Free-model routing permits low-cost experimentation, but availability, response time and model identity can vary. Deterministic rules are appropriate for header presence/emptiness; the LLM adds contextual explanations, reference-grounded guidance and report structure. Structural and evidence consistency checks do not independently establish semantic correctness or exploitability.

## Quick start (Docker Compose)

Use Docker Engine with Compose v2. From the repository root, create a local `.env` using `.env.docker.example` **only if a root `.env` does not already exist**. Set a unique random `JWT_SECRET` (at least 32 characters) and optionally `VULNHUNTER_LLM_API_KEY` for live inference. Keep secrets outside Git and never share actual credentials in documentation. Stop any local static server already using port 5501.

```bash
docker compose up --build
```

Open http://127.0.0.1:5501. The frontend proxies API requests to the backend; SQLite data is stored in a Docker volume separate from the original development database. Stop with `docker compose down` (do not add `-v` if retaining data). See [Docker instructions](docker/README.md) for details. Linux CI has verified the Compose workflow; local Windows Docker startup has not been verified.

### Local Windows development

From the repository root, with Python 3.12 installed and backend settings configured privately:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

In a separate terminal, from the repository root:

```powershell
.\.venv\Scripts\python.exe -m http.server 5501 --bind 127.0.0.1 --directory frontend
```

The backend health endpoint is http://127.0.0.1:8001/health and the frontend is http://127.0.0.1:5501/. Configure a unique JWT secret, local database settings and optional OpenRouter key according to the backend configuration. Never replace an existing development database or `.env` merely to follow these instructions. For dependency pins, refer to `backend/requirements.docker.txt`.

Optional local owned-target research preview (backend must be running):

```powershell
.\.venv\Scripts\python.exe deployment\local_research_preview.py --self-test
.\.venv\Scripts\python.exe deployment\local_research_preview.py
```

Open http://127.0.0.1:8002/ and authenticate using your local account. The preview is limited to the project's approved HTTPS homepage.

## Restricted live demonstration

Open the live demo and log in with a privately provided academic reviewer account. Do not publish reviewer credentials in the repository or video. Open AI Agent, load demo evidence and run analysis. Review the output, choose an appropriate human decision and export the JSON draft. The Owned Website Research section is limited to the approved homepage; browser evidence is client-supplied and not independently authenticated by the analysis backend. Free hosting can introduce cold-start delays and ephemeral database storage.

A recorded cloud demo response successfully returned structured analysis and evidence consistency validation using `liquid/lfm-3-1.7b:free`. This is a functional demonstration, not a guarantee of future availability. The integrated owned-homepage UI was observed locally and its cloud execution was reported by the developer; a separate cloud execution artifact has not been independently reviewed in this documentation.

## AI evaluation

The synthetic dataset contains 30 cases: 27 combinations of three header states (present, missing, empty) and three incomplete-evidence cases. The positive label is a header requiring assessment, not an exploitable vulnerability.

| Method | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Presence-only baseline | 66.67% | 100% | 50.00% | 66.67% |
| Rule-based detector | 100% | 100% | 100% | 100% |
| Agent end-to-end | 80.25% | 100% | 70.37% | 82.61% |

Metrics cover 81 header decisions in 27 complete cases. Unreturned assessments count as missing predictions. Agent confusion counts: TP 38, TN 27, FP 0, FN 16. Overall workflow pass rate: 23/30 (76.67%); smoke run: 4/4. Of 26 actionable cases, 19 generated successful LLM responses. Failures: 3 LLM errors and 4 read timeouts. Successful inference averaged 27.77 seconds; 58,533 tokens and $0.00 cost were reported for successful responses. Seven routed models returned successful responses; this was not a controlled same-model comparison. The rule-based baseline is stronger for the synthetic classification task. A standalone LLM-only ablation and independent semantic evaluation remain future work.

Reproduce the analysis by opening [the recorded-run notebook](evaluation/VulnHunter_AI_Recorded_Run_Evaluation.ipynb) in Colab, uploading the dataset and named full/smoke result files from `evaluation/`, and running all cells. This analyzes recorded outputs without issuing new model requests. Raw result files and the evaluation runner are retained in that folder. A new inference run can differ from the recorded benchmark.

## System and performance verification

Tested development environment: Windows 11 Pro 64-bit, Intel Core i3-10110U (2 physical cores / 4 logical processors), 7.83 GB reported system RAM, Python 3.12.7. These are observed specifications, not measured minimum requirements.

| Concurrent workers | Requests | Passed | Mean latency | P95 latency | Throughput |
|---:|---:|---:|---:|---:|---:|
| 1 | 30 | 30 | 4.25 ms | 9.26 ms | 228.82 req/s |
| 5 | 30 | 30 | 12.70 ms | 17.23 ms | 375.61 req/s |
| 10 | 30 | 30 | 21.71 ms | 30.45 ms | 406.26 req/s |

90/90 requests passed. This short loopback `/health` benchmark includes HTTP connection setup; it does not measure inference, database-heavy work, sustained load or production capacity. See [recorded load results](evaluation/load_test_results_20261209_233837.json). Re-run only against the local backend using `python evaluation/run_load_test.py` from the project root.

62 backend unit tests passed in the recorded local test run. Docker CI and Restricted Demo CI passed on the evaluation commit `b861b78`. The status of later commits must be checked separately in [GitHub Actions](https://github.com/proallad/VulnHunter-AI/actions). CI does not establish live LLM reliability or complete security coverage.

```powershell
cd backend
..\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Repository layout

```text
backend/app/agent/       AI orchestration, retrieval, LLM and validators
backend/app/api/         FastAPI routes
backend/app/scanner/     Existing scanner modules (not evaluated as the AI agent)
backend/tests/           Backend tests
frontend/                Web interface and assets
deployment/              Restricted cloud app and local research preview
docker/                  Compose documentation and smoke test
.github/workflows/       Automated CI
evaluation/              Dataset, recorded results, notebook and benchmarks
```

## Security, limitations and future work

Use only owned or explicitly authorized systems within the approved scope. Never provide secrets, session cookies or private tokens as evidence. A missing security header is not by itself proof of an exploitable vulnerability. Human review is mandatory; the exported draft is not automatically submitted to a bounty platform. Existing public scanner restrictions must remain in place. Production work requires authorization and tenant-isolation review, SSRF/egress hardening, durable storage, abuse controls, dependency/licensing review and broader independently validated evaluation. Report submission, billing and commercial-grade scanning are not part of the verified capstone release.

## Author and attribution

Proallad Chandra Day — Ostad AI Engineering Capstone. See [reuse and attribution](REUSE_AND_ATTRIBUTION.md) and [AI usage disclosure](ai_usage.md). No commercial license grant is asserted here; distribution or sale requires a separate ownership and third-party licensing review.
