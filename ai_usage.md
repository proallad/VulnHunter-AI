
# AI Usage Disclosure

## AI Tools Used

- ChatGPT

## Purpose of AI Assistance

- Project planning and requirements analysis
- AI architecture design
- Development environment configuration
- Git and GitHub setup guidance
- Documentation assistance
- Source code review and debugging guidance

## Developer Responsibilities

All AI-assisted code and recommendations must be reviewed,
understood, tested, and verified by the developer.

AI-generated suggestions are not automatically considered
correct, secure, or production-ready.

## Development Log

### December 4, 2026

- Created an independent VulnHunter AI workspace.
- Restored the existing project foundation.
- Configured Git and GitHub.
- Created the project gitignore file.
- Initialized a private GitHub repository.
- Completed the initial repository commit.
- Defined the project scope and planned AI architecture.
- Prepared project documentation with AI assistance.

## Verification and Transparency

This document will be updated throughout development
to record AI-assisted implementation, manual modifications,
testing procedures, limitations, and actual evaluation results.

AI-generated vulnerability findings will require supporting
evidence and appropriate human verification.
## LangGraph Workflow Implementation — 06 December 2026

### AI Tool Used
- ChatGPT

### Purpose of AI Assistance
- LangGraph state and workflow architecture.
- HTTP evidence input validation.
- Deterministic security header analysis.
- Human-review status implementation.
- Unit test generation.
- Dependency configuration and debugging.

### Developer Activities
- Integrated the AI-assisted implementation.
- Configured the Python virtual environment.
- Installed LangGraph version 1.2.25.
- Executed the complete unit test suite locally.
- Verified the actual terminal test results.
- Updated the project requirements.

### Implemented Components
- LangGraph StateGraph workflow.
- Evidence validation node.
- Deterministic baseline analysis node.
- Human-review status node.

### Actual Test Results
- Existing URL validation tests: 10 passed.
- New LangGraph workflow tests: 6 passed.
- Total executed tests: 16.
- Passed: 16.
- Failed: 0.
- Unit test pass rate: 100%.
- Execution time: 0.254 seconds.

### Current Limitations
- LLM integration is pending.
- RAG knowledge retrieval is pending.
- Interactive human approval is pending.
- Header observations are not confirmed vulnerabilities.
- Unit test pass rate does not represent AI model accuracy.

## Knowledge Retrieval Implementation — 06 December 2026

### AI Tool Used
- ChatGPT

### Purpose of AI Assistance
- Security knowledge base design.
- TF-IDF vectorization implementation.
- Cosine similarity calculation.
- Top-K document retrieval.
- Retrieval unit test generation.

### Implemented Components
- Local JSON-based security knowledge base.
- Text tokenization.
- TF-IDF vector representation.
- Cosine similarity ranking.
- Source-referenced knowledge retrieval.

### Developer Activities
- Created the knowledge base and retrieval files.
- Integrated the AI-assisted Python implementation.
- Executed local unit tests.
- Verified actual knowledge retrieval output.

### Actual Retrieval Result
- Query: Missing CSP header
- Retrieved document: KB-001
- Title: Content Security Policy
- Source: MDN Web Docs
- Cosine similarity score: 0.284555

### Test Results
- Existing URL validation tests: 10 passed.
- LangGraph workflow tests: 6 passed.
- Knowledge retrieval tests: 6 passed.
- Total tests: 22 passed.

### Current Limitations
- Knowledge base contains three reference documents.
- Retrieval uses sparse TF-IDF vectors.
- Semantic embedding retrieval is not implemented.
- LLM generation is not integrated yet.
- Retrieval score does not represent model accuracy.

## OpenRouter LLM Integration — 06 December 2026

### AI Tool Used
- ChatGPT
- OpenRouter LLM API

### Implemented Components
- OpenRouter API client.
- Environment-based API key loading.
- Secure API key input.
- HTTP error handling.
- Timeout handling.
- Response validation.
- Token usage tracking.
- Human-in-the-loop review status.

### Debugging and Improvements
- Increased maximum token budget from 700 to 2048.
- Increased request timeout from 45 to 60 seconds.
- Improved incomplete response detection.
- Improved provider error handling.

### Actual Testing Results
- Previous unit test run: 27 tests passed.
- Updated implementation test result: OK.
- Live OpenRouter inference: Successful.
- Reasoning tokens: 730.
- Reported upstream inference cost: $0.
- Review status: PENDING_HUMAN_REVIEW.

### Developer Activities
- Integrated AI-assisted Python code.
- Configured local development credentials.
- Executed unit tests.
- Tested live OpenRouter inference.
- Resolved API response handling issues.

### Current Limitations
- Full LangGraph and RAG integration is pending.
- Structured LLM output is pending.
- Model accuracy evaluation is pending.
- Free model availability may vary.
- LLM-generated findings require human verification.

## Integrated Agentic RAG Workflow — 06 December 2026

### AI Tools and Technologies
- ChatGPT
- LangGraph
- OpenRouter LLM API
- TF-IDF Vectorization
- Cosine Similarity
- Retrieval-Augmented Generation (RAG)

### Newly Implemented Components
- Integrated LangGraph RAG workflow.
- Evidence-based conditional routing.
- Security knowledge retrieval.
- Context-grounded LLM analysis.
- Retrieval failure handling.
- LLM failure handling.
- Human review status.
- Sensitive header exclusion from LLM prompts.

### Actual Testing Results
- Conditional routing test: Successful.
- Incomplete evidence handling: Successful.
- Unnecessary LLM calls: Skipped.
- Live integrated RAG inference: Response received.
- Reasoning tokens: 541.
- Reported upstream completion cost: $0.
- Review status: PENDING_HUMAN_REVIEW.

### Developer Activities
- Integrated existing AI components.
- Implemented AI-assisted workflow code.
- Executed local integration tests.
- Tested live OpenRouter inference.
- Reviewed agent decision-making output.
- Removed temporary API credentials.

### Current Limitations
- Current evidence analysis covers three HTTP
  security headers.
- Structured AI output validation is pending.
- Human approval interface is pending.
- Model performance evaluation is pending.
- Live inference testing used controlled sample evidence.
- LLM output does not independently confirm
  exploitable vulnerabilities.

## Structured AI Output Implementation — 06 December 2026

### AI Tools and Technologies
- ChatGPT
- OpenRouter LLM API
- LangGraph
- Pydantic
- Retrieval-Augmented Generation (RAG)

### Newly Implemented Components
- Structured security assessment schema.
- Strict JSON output validation.
- Knowledge reference ID validation.
- Evidence observation validation.
- Duplicate assessment detection.
- Assessment coverage validation.
- Invalid response rejection.
- Application-controlled human review status.

### Actual Testing Results
- Incomplete evidence handling: Successful.
- Unnecessary LLM requests: Skipped.
- Live structured LLM generation: Successful.
- Structure validation status: VALID.
- Structure validation error: None.
- Evidence limitations included in AI output.
- Live inference used controlled sample evidence.

### Developer Activities
- Integrated AI-assisted Python implementation.
- Executed local workflow tests.
- Tested live structured model inference.
- Reviewed structured assessment output.
- Executed temporary API credential cleanup.

### Current Limitations
- Current assessment scope covers three HTTP
  security headers.
- Schema validation does not establish factual
  correctness or exploitability.
- Advanced evidence validation is pending.
- Human approval interface is pending.
- AI performance evaluation is pending.
- Commercial production readiness is not established.

## Evidence Validation Engine — 06 December 2026

### AI Tools and Technologies
- ChatGPT
- Python
- LangGraph
- OpenRouter LLM API
- Pydantic
- Retrieval-Augmented Generation (RAG)

### Newly Implemented Components
- Independent HTTP header evidence validation.
- Evidence consistency checking.
- Knowledge reference relevance checking.
- Unknown reference detection.
- Duplicate assessment detection.
- Assessment coverage validation.
- Application-controlled review status.
- Exploitability classification safeguards.

### Actual Testing Results
- Incomplete evidence handling: Successful.
- Live integrated workflow: Response received.
- Exploitability: NOT_ESTABLISHED.
- Review status: PENDING_HUMAN_REVIEW.
- Semantic correctness verified: False.
- Temporary API environment variable removed.
- Live testing used controlled sample evidence.

### Developer Activities
- Integrated AI-assisted Python implementation.
- Implemented evidence validation tests.
- Executed local workflow testing.
- Reviewed evidence validation output.
- Removed temporary API credentials.

### Current Limitations
- Validation currently covers three HTTPS
  security headers.
- Reference relevance uses basic title matching.
- Semantic correctness is not independently verified.
- Human verification interface is pending.
- Model performance evaluation is pending.
- Evidence consistency does not establish
  exploitable vulnerabilities.
- Commercial production readiness is pending.
## Authenticated Agent API Integration and LLM Reliability Fix — 07 December 2026

### AI Assistance
- ChatGPT assisted with REST API integration, debugging,
  authentication testing, and LLM response troubleshooting.

### Implementation
- Authenticated FastAPI agent analysis endpoint.
- JWT-based access control.
- Security evidence input validation.
- Integration of LangGraph, TF-IDF retrieval, and LLM inference.
- Structured AI output and evidence consistency validation.
- Increased the LLM output token budget from 2048 to 4096.

### Manual Verification
- Account registration and login tested.
- Unauthorized API access returned HTTP 401.
- Invalid input returned HTTP 422.
- Authenticated analysis returned HTTP 200.
- Structured output returned VALID.
- Evidence validation returned CONSISTENT_FOR_REVIEW.

### Current Limitations
- Model reliability requires repeated evaluation.
- Higher token budgets may increase latency and cost.
- Semantic correctness is not independently verified.
- Missing security headers do not prove exploitability.
- Human verification remains necessary.
- Commercial production readiness has not been established.
## AI Agent Web Interface and Human Review — 07 December 2026

### AI Assistance
- ChatGPT assisted with frontend development,
  JavaScript integration, debugging, prompt engineering,
  and human review functionality.

### Implementation
- Dedicated AI Agent web interface.
- Authenticated frontend-to-backend API integration.
- Navigation menu integration.
- Structured AI response visualization.
- Human-in-the-loop review interface.
- Researcher decision and review notes.
- JSON report export.
- Improved structured output prompt instructions.
- Strict evidence validation retained.

### Manual Testing
- Live AI analysis completed successfully.
- Invalid structured responses were rejected.
- Invalid assessments could not be accepted.
- Valid assessments supported researcher review.
- Human review and JSON report export succeeded.

### Observed Model Usage
- Model: particle-ai/particle-1:free
- Input tokens: 1268
- Output tokens: 449
- Total tokens: 1717
- Reported inference cost: 0

### Current Limitations
- Assessment is limited to supported HTTP headers.
- Human review is stored temporarily in the browser.
- Persistent database review history is pending.
- Model reliability requires systematic evaluation.
- Evidence consistency does not prove exploitability.
- Commercial production readiness is not established.
## Final capstone AI usage and verification record

This addendum supplements the existing AI usage log. It should be reviewed by the author for accuracy and should not replace earlier disclosures.

### AI-assisted development

ChatGPT was used during iterative development to help design the evidence workflow, propose and revise code, structured schemas, retrieval/validation logic, tests, deployment configuration, frontend integration, evaluation scripts, notebooks and documentation. The project developer executed commands, reviewed outputs, tested the local and deployed interfaces, managed credentials and committed changes. AI suggestions were treated as drafts, not independent proof that the application was correct or secure.

The codebase includes a reused project foundation. Earlier reuse and contributions are documented in `REUSE_AND_ATTRIBUTION.md`; this disclosure does not claim that the entire repository was written from scratch or that all contributions were solely human-authored. Add any other AI tools actually used and retain their existing attribution.

### AI inside the application

The application uses pretrained OpenRouter-routed LLMs with a LangGraph-based workflow and retrieval from a local security knowledge base. Deterministic header classification supplies observations, and the model generates structured explanations and remediation suggestions for actionable evidence. JSON schema and evidence consistency checks constrain the returned output. No foundation model was trained or fine-tuned for this evaluation. Model routing can vary. Human review and local draft export remain separate from exploit verification or submission.

### Verification and corrective actions

- Recorded local backend test run: 62 tests passed, including regression tests for MIME evidence reference matching.
- Recorded 30-case evaluation: 23 workflow passes, seven failures (three LLM errors and four read timeouts). The end-to-end header-level accuracy was 80.25%, precision 100%, recall 70.37%, and F1 82.61%. The deterministic rule-based baseline reached 100% on this synthetic task.
- Colab was used to reproduce the recorded-run metrics and visualize failures without sending new inference requests.
- A restricted cloud demo successfully generated structured analysis using supplied demo evidence; the researcher selected `NEEDS_MORE_EVIDENCE` and exported a draft.
- A separate local owned-target preview was tested. Browser-collected cloud evidence is client-supplied; it is not independent server-side proof.
- Docker and restricted demo CI passed on the recorded evaluation commit. The local `/health` benchmark passed 90/90 requests across 1, 5 and 10 workers. These do not prove production security or end-to-end inference scalability.

### Responsible AI and known limitations

The positive class in the evaluation is a missing/empty header requiring assessment, not a confirmed vulnerability. A rule-based baseline, rather than AI alone, can classify this synthetic task accurately. Generated explanations may overstate impact; semantic correctness has not been independently established. Failed cases are retained rather than omitted. No controlled LLM-only ablation or comprehensive vulnerability benchmark has been performed. Credentials must remain outside Git and evidence inputs. Public active scanning and automatic bounty submission are outside the verified release scope. Human review is required before any real report is considered.

The author should confirm this disclosure and any course-specific AI usage requirements before submission.

