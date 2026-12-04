
# VulnHunter AI

### An Agentic AI-Powered Vulnerability Discovery and Evidence-Based Validation Platform for Bug Bounty Research

**Project Status:** In Development

**AI & ML Engineering Capstone Project — Ostad**

## Overview

VulnHunter AI is an AI-powered security research platform designed
to assist authorized researchers in analyzing, classifying, validating,
and documenting vulnerability evidence.

The project combines agentic AI, large language models, knowledge
retrieval, structured evidence analysis, and human verification.

## Problem Statement

Traditional automated security assessment tools may produce
unsupported findings and false positives, increasing the manual
verification workload for security researchers.

VulnHunter AI aims to improve this workflow through evidence-based
AI analysis and structured validation.

## Project Objectives

- Develop an agentic AI orchestration workflow.
- Integrate large language models and knowledge retrieval.
- Analyze and classify structured security evidence.
- Reduce unsupported vulnerability claims.
- Support human-in-the-loop verification.
- Evaluate AI performance against baseline methods.
- Deliver a reproducible web-based AI application.

## Planned AI Architecture

User Interface
→ FastAPI Backend
→ LangGraph Orchestration
→ Evidence Analysis
→ RAG Knowledge Retrieval
→ AI Classification
→ Deterministic Validation
→ Human Review
→ Structured Reporting

## Planned Technology Stack

| Component | Technology |
|---|---|
| Programming | Python |
| Agent Orchestration | LangGraph |
| AI Framework | LangChain |
| LLM Integration | OpenRouter / Ollama |
| Knowledge Retrieval | RAG and Vector Database |
| Backend | FastAPI |
| Frontend | React, Tailwind CSS |
| Database | PostgreSQL |
| Deployment | Docker |
| Version Control | Git and GitHub |

The initial development foundation uses existing HTML, CSS,
JavaScript, FastAPI, and SQLite components. The final technology
stack will reflect the verified implementation.

## Evaluation Methodology

The system will be evaluated using controlled security environments
and labeled security evidence.

Planned evaluation metrics:

- Precision
- Recall
- F1-score
- False-positive rate
- Response latency
- Baseline versus AI-assisted performance

Actual evaluation results will be documented after testing.

## Responsible Use

This project is intended for authorized security research,
controlled testing environments, and educational purposes.

AI-generated findings require supporting evidence and
appropriate human verification.

## Development Roadmap

- [x] Local workspace initialization
- [x] Git and GitHub repository setup
- [ ] Backend configuration
- [ ] Agent orchestration
- [ ] LLM integration
- [ ] RAG knowledge base
- [ ] Evidence validation
- [ ] Frontend integration
- [ ] Model evaluation
- [ ] Docker and CI/CD
- [ ] Live deployment
- [ ] Final documentation

## Project Foundation and Transparency

Selected components from an earlier ThreatGuard AI project
are being evaluated for reuse.

New AI engineering components will be developed for this capstone.

See REUSE_AND_ATTRIBUTION.md and ai_usage.md for details.

## Developer

**Proallad Chandra Day**

Computer Science and Engineering Graduate

AI & ML Engineering Bootcamp — Ostad

[GitHub](https://github.com/proallad)
