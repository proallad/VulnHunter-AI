/* Fixed, same-origin academic research. No arbitrary URLs or server-side fetch. */
(() => {
    "use strict";
    const panel = document.getElementById("ownedResearch");
    if (!panel) return;
    const $ = id => document.getElementById(id);
    const target = "https://vulnhunter-ai.onrender.com/";
    const cloud = location.origin === new URL(target).origin;
    const names = ["content-security-policy", "strict-transport-security", "x-content-type-options"];
    const run = $("ownedRun"), status = $("ownedStatus"), output = $("ownedOutput");
    const review = $("ownedReview"), decision = $("ownedDecision"), notes = $("ownedNotes"), save = $("ownedExport");
    let latest = null;
    function reset() {
        latest = null; output.hidden = true; output.textContent = "";
        review.hidden = true; decision.value = ""; notes.value = ""; save.disabled = true;
    }
    function setStatus(text) { status.textContent = text; }
    if (!cloud) {
        run.disabled = true;
        if (["localhost", "127.0.0.1"].includes(location.hostname)) $("ownedLocal").hidden = false;
        setStatus("Cloud collection is available only on the approved deployment. Local users can open the local research preview.");
        return;
    }
    async function request(path, options, signal) {
        return fetch(new URL(path, target).href, {
            ...options, signal, redirect: "error", cache: "no-store", credentials: "omit",
            referrerPolicy: "no-referrer", mode: "same-origin"
        });
    }
    function check(response, label) {
        if (response.status === 401) throw new Error("Session expired. Sign in again.");
        if (response.status === 403) throw new Error("This operation is not permitted.");
        if (response.status === 429) throw new Error("Request limit reached. Try again later.");
        if (!response.ok) throw new Error(`${label} returned HTTP ${response.status}.`);
    }
    run.addEventListener("click", async () => {
        reset();
        const token = getToken();
        if (!token) { location.href = "login.html"; return; }
        run.disabled = true;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 120000);
        const auth = {Authorization: `Bearer ${token}`};
        try {
            setStatus("Checking reviewer session...");
            const session = await request("/api/auth/me", {method: "GET", headers: auth}, controller.signal);
            check(session, "Session check");
            setStatus("Collecting three public response headers from this website...");
            const response = await request("/", {method: "GET"}, controller.signal);
            if (response.status !== 200 || response.url !== target) throw new Error("Approved homepage did not return the expected HTTP 200 response.");
            const headers = {};
            for (const name of names) {
                const value = response.headers.get(name);
                if (value !== null) {
                    if (value.length > 4096 || /[\r\n]/.test(value)) throw new Error("Header exceeds supported input limits.");
                    headers[name] = value;
                }
            }
            if (response.body) response.body.cancel().catch(() => {});
            const evidence = {url: target, method: "GET", http_status: 200, collected_at_utc: new Date().toISOString(),
                provenance: "BROWSER_COLLECTED_CLIENT_SUPPLIED", scope: "Approved homepage only; three browser-visible response headers",
                scheme: "https", headers, complete: true,
                limitations: ["Browser-visible header values may combine duplicate headers; raw wire evidence is not available.", "Collection is client-side and not independently authenticated by the analysis backend.", "Completeness refers only to the three selected browser-visible headers."]};
            setStatus("Sending selected evidence to the existing AI Agent...");
            const result = await request("/api/agent/analyze", {method: "POST", headers: {...auth, "Content-Type": "application/json"},
                body: JSON.stringify({scheme: evidence.scheme, headers: evidence.headers, complete: evidence.complete})}, controller.signal);
            check(result, "AI analysis");
            const analysis = await result.json();
            if (!analysis || typeof analysis.llm_status !== "string") throw new Error("Unexpected analysis response.");
            latest = {evidence, analysis};
            output.textContent = JSON.stringify(latest, null, 2); output.hidden = false; review.hidden = false;
            const valid = analysis.llm_status === "SUCCESS" && analysis.structure_status === "VALID" && analysis.evidence_validation?.validation_status === "CONSISTENT_FOR_REVIEW";
            $("ownedAccept").disabled = !valid;
            setStatus(`LLM: ${analysis.llm_status}; structure: ${analysis.structure_status || "UNKNOWN"}; validation: ${analysis.evidence_validation?.validation_status || "NOT_EVALUATED"}. Human review required.`);
        } catch (err) {
            reset(); setStatus(err.name === "AbortError" ? "Request timed out. No successful result recorded." : (err.message || "Research request failed."));
        } finally { clearTimeout(timer); run.disabled = false; }
    });
    decision.addEventListener("change", () => { save.disabled = !latest || !decision.value; });
    save.addEventListener("click", () => {
        if (!latest || !["NEEDS_MORE_EVIDENCE", "REJECT_ASSESSMENT", "ACCEPT_OBSERVATIONS"].includes(decision.value)) return;
        if (decision.value === "ACCEPT_OBSERVATIONS" && $("ownedAccept").disabled) return;
        const report = {project: "VulnHunter AI", report_type: "Owned homepage header research draft", exported_at: new Date().toISOString(),
            ...latest, human_review: {decision: decision.value, notes: notes.value, reviewed_at: new Date().toISOString(), review_scope: "BROWSER_COLLECTED_CLIENT_SUPPLIED_EVIDENCE"},
            exploitability: "NOT_ESTABLISHED", submission_status: "NOT_SUBMITTED"};
        const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: "application/json"}));
        const link = document.createElement("a"); link.href = url; link.download = "VulnHunter-Owned-Research-Draft.json"; link.click(); URL.revokeObjectURL(url);
    });
})();
