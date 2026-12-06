
"use strict";

let currentReviewAnalysis = null;
let savedHumanReview = null;

const reviewDecision =
    document.getElementById("reviewDecision");

const reviewNotes =
    document.getElementById("reviewNotes");

const reviewMessage =
    document.getElementById("humanReviewMessage");

const exportReportBtn =
    document.getElementById("exportReportBtn");

function renderHumanReview(data) {
    currentReviewAnalysis = data;
    savedHumanReview = null;

    reviewDecision.value = "";
    reviewNotes.value = "";
    exportReportBtn.disabled = true;

    const canAccept =
        data.llm_status === "SUCCESS" &&
        data.structure_status === "VALID" &&
        data.evidence_validation?.validation_status ===
            "CONSISTENT_FOR_REVIEW";

    reviewDecision.querySelector(
        '[value="ACCEPT_OBSERVATIONS"]'
    ).disabled = !canAccept;

    reviewMessage.textContent = "Pending researcher review.";
    reviewMessage.style.color = "#fbbf24";
}

function invalidateSavedReview() {
    savedHumanReview = null;
    exportReportBtn.disabled = true;

    reviewMessage.textContent =
        "Unsaved review changes.";

    reviewMessage.style.color = "#fbbf24";
}

reviewDecision.addEventListener(
    "change", invalidateSavedReview
);

reviewNotes.addEventListener(
    "input", invalidateSavedReview
);

document.getElementById("saveReviewBtn")
    .addEventListener("click", function () {

        if (!currentReviewAnalysis) {
            return;
        }

        const decision = reviewDecision.value;
        const notes = reviewNotes.value.trim();

        const allowed = [
            "ACCEPT_OBSERVATIONS",
            "REJECT_ASSESSMENT",
            "NEEDS_MORE_EVIDENCE"
        ];

        if (!allowed.includes(decision) || !notes) {
            reviewMessage.textContent =
                "Select a decision and enter review notes.";

            reviewMessage.style.color = "#f87171";
            return;
        }

        if (
            decision === "ACCEPT_OBSERVATIONS" &&
            (
                currentReviewAnalysis.llm_status !== "SUCCESS" ||
                currentReviewAnalysis.structure_status !== "VALID" ||
                currentReviewAnalysis.evidence_validation
                    ?.validation_status !== "CONSISTENT_FOR_REVIEW"
            )
        ) {
            reviewMessage.textContent =
                "The current AI assessment cannot be accepted.";

            reviewMessage.style.color = "#f87171";
            return;
        }

        savedHumanReview = {
            decision: decision,
            notes: notes,
            reviewed_at: new Date().toISOString(),
            review_scope: "SUPPLIED_SECURITY_EVIDENCE",
            exploitability: "NOT_ESTABLISHED"
        };

        reviewMessage.textContent =
            "Review saved temporarily. Export to retain a copy.";

        reviewMessage.style.color = "#00dfad";
        exportReportBtn.disabled = false;
    });

exportReportBtn.addEventListener(
    "click", function () {

        if (!currentReviewAnalysis || !savedHumanReview) {
            return;
        }

        const report = {
            project: "VulnHunter AI",
            report_type: "AI Security Evidence Assessment",
            exported_at: new Date().toISOString(),
            ai_analysis: currentReviewAnalysis,
            human_review: savedHumanReview,
            limitation:
                "This report does not establish exploitability."
        };

        const blob = new Blob(
            [JSON.stringify(report, null, 2)],
            { type: "application/json" }
        );

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download =
            "VulnHunter-AI-Review-" + Date.now() + ".json";

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(
            () => URL.revokeObjectURL(url),
            1000
        );
    }
);
