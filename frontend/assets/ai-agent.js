
// ======================================================
// VulnHunter AI - Agent Web Interface
// Agentic AI, RAG and Evidence Validation
// ======================================================

"use strict";

const agentForm = document.getElementById("agentForm");
const analyzeBtn = document.getElementById("analyzeBtn");
const sampleBtn = document.getElementById("sampleBtn");
const message = document.getElementById("message");
const results = document.getElementById("results");


// ======================================================
// Load Controlled Demo Evidence
// ======================================================

sampleBtn.addEventListener("click", function () {

    document.getElementById("scheme").value = "https";

    document.getElementById("csp").value = "";

    document.getElementById("hsts").value =
        "max-age=31536000";

    document.getElementById("xcto").value =
        "nosniff";

    document.getElementById("complete").checked =
        true;

    message.textContent =
        "Demo evidence loaded successfully.";

    message.style.color = "#00dfad";

    results.hidden = true;
});


// ======================================================
// Collect Security Evidence
// ======================================================

function collectEvidence() {

    const headers = {};

    const fields = {
        csp: "Content-Security-Policy",
        hsts: "Strict-Transport-Security",
        xcto: "X-Content-Type-Options"
    };

    for (const [id, name] of Object.entries(fields)) {

        const value =
            document.getElementById(id).value.trim();

        if (value) {
            headers[name] = value;
        }
    }

    return {
        scheme:
            document.getElementById("scheme").value,

        headers: headers,

        complete:
            document.getElementById("complete").checked
    };
}


// ======================================================
// Professional Status Formatting
// ======================================================

function formatStatus(value) {

    return String(value || "UNKNOWN")
        .replace(/_/g, " ");
}


// ======================================================
// Status Color Management
// ======================================================

function displayStatus(id, value) {

    const element = document.getElementById(id);

    const status = String(value || "UNKNOWN");

    element.textContent = formatStatus(status);

    element.style.overflowWrap = "break-word";
    element.style.wordBreak = "normal";
    element.style.lineHeight = "1.5";
    element.style.fontSize = "14px";

    const successfulStatuses = [
        "SUCCESS",
        "VALID",
        "CONSISTENT_FOR_REVIEW"
    ];

    const warningStatuses = [
        "PENDING_HUMAN_REVIEW",
        "NEEDS_REVIEW",
        "SKIPPED",
        "NOT_EVALUATED",
        "NOT_GENERATED"
    ];

    const failedStatuses = [
        "LLM_ERROR",
        "INVALID",
        "FAILED",
        "ERROR"
    ];

    if (successfulStatuses.includes(status)) {

        element.style.color = "#00dfad";

    } else if (warningStatuses.includes(status)) {

        element.style.color = "#fbbf24";

    } else if (failedStatuses.includes(status)) {

        element.style.color = "#f87171";

    } else {

        element.style.color = "#9bb1c5";
    }
}


// ======================================================
// Render AI Analysis Results
// ======================================================

function renderResult(data) {

    displayStatus(
        "llmStatus",
        data.llm_status
    );

    displayStatus(
        "structureStatus",
        data.structure_status
    );

    displayStatus(
        "validationStatus",
        data.evidence_validation?.validation_status ||
        "NOT_EVALUATED"
    );

    displayStatus(
        "reviewStatus",
        data.review_status
    );

    document.getElementById("summary").textContent =
        data.structured_analysis?.summary ||
        data.decision_reason ||
        "No structured analysis generated.";

    document.getElementById("rawResult").textContent =
        JSON.stringify(data, null, 2);

    renderHumanReview(data);
    results.hidden = false;
}


// ======================================================
// Authenticated AI Agent API Request
// ======================================================

agentForm.addEventListener("submit", async function (event) {

    event.preventDefault();

    const token = getToken();

    if (!token) {

        window.location.href = "login.html";

        return;
    }

    analyzeBtn.disabled = true;
    sampleBtn.disabled = true;

    analyzeBtn.textContent = "Analyzing...";

    message.textContent =
        "AI Agent is processing security evidence...";

    message.style.color = "#38bdf8";

    results.hidden = true;

    const controller = new AbortController();

    const timer = setTimeout(
        () => controller.abort(),
        120000
    );

    try {

        const response = await fetch(
            `${API_BASE}/api/agent/analyze`,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${token}`
                },

                body: JSON.stringify(
                    collectEvidence()
                ),

                signal: controller.signal
            }
        );


        // Authentication Error

        if (response.status === 401) {

            clearToken();

            window.location.href = "login.html";

            return;
        }


        // Authorization Error

        if (response.status === 403) {

            throw new Error(
                "You do not have permission to use this feature."
            );
        }


        // Input Validation Error

        if (response.status === 422) {

            throw new Error(
                "Invalid evidence. Check the input fields."
            );
        }


        // Rate Limit Error

        if (response.status === 429) {

            throw new Error(
                "Request limit reached. Try again later."
            );
        }


        // General API Error

        if (!response.ok) {

            throw new Error(
                `Analysis failed (HTTP ${response.status}).`
            );
        }


        // Process AI Response

        const data = await response.json();

        renderResult(data);


        // Verify Workflow Status

        const workflowSuccessful =
            data.llm_status === "SUCCESS" &&
            data.structure_status === "VALID" &&
            data.evidence_validation?.validation_status ===
                "CONSISTENT_FOR_REVIEW";

        if (workflowSuccessful) {

            message.textContent =
                "Analysis completed successfully. " +
                "Human verification is required.";

            message.style.color = "#00dfad";

        } else {

            message.textContent =
                "Analysis returned with limitations. " +
                "Review the result and validation status.";

            message.style.color = "#fbbf24";
        }

        results.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {

        if (error.name === "AbortError") {

            message.textContent =
                "Request timed out. Try again later.";

        } else if (error instanceof TypeError) {

            message.textContent =
                "Unable to connect to the backend. " +
                "Check the server connection.";

        } else {

            message.textContent =
                error.message || "AI analysis failed.";
        }

        message.style.color = "#f87171";

    } finally {

        clearTimeout(timer);

        analyzeBtn.disabled = false;

        sampleBtn.disabled = false;

        analyzeBtn.textContent = "Run AI Analysis";
    }
});
