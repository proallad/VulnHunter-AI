function toggleMenu(){
  document.getElementById("mainNav").classList.toggle("active");
}
document.querySelectorAll(".nav a").forEach(a=>{
  a.addEventListener("click",()=>document.getElementById("mainNav")?.classList.remove("active"));
});

function scanWebsite(){
  const input = document.getElementById("urlInput");
  const url = input.value.trim() || "https://example.com";
  const https = url.startsWith("https://");
  const score = https ? 74 : 46;
  const level = score >= 80 ? "Low" : score >= 60 ? "Medium" : "High";
  const result = document.getElementById("scanResult");
  result.innerHTML = `
    <div class="report-score">
      <div>
        <small style="color:var(--muted)">Analyzed Target</small>
        <h3>${escapeHtml(url)}</h3>
        <p style="color:var(--muted)">Security posture assessment completed.</p>
      </div>
      <div class="ring">${score}%</div>
    </div>
    <div class="findings">
      <div><b>Risk Level:</b> ${level}</div>
      <div><b>Content-Security-Policy:</b> Missing — recommended to reduce XSS risk.</div>
      <div><b>Strict-Transport-Security:</b> Missing — recommended to enforce HTTPS.</div>
      <div><b>X-Frame-Options:</b> Review — protects against clickjacking.</div>
      <div><b>X-Content-Type-Options:</b> Add nosniff to prevent MIME sniffing.</div>
      <div><b>Referrer-Policy:</b> Recommended to protect user privacy.</div>
    </div>
    <p style="margin-top:16px;color:var(--muted)">
      <b style="color:var(--green)">AI Guidance:</b> Prioritize CSP and HSTS first, then configure clickjacking, MIME sniffing, and privacy-related headers.
    </p>
  `;
}

function simulateThreat(type){
  const data = {
    "SQL Injection": {
      payload:"' OR 1=1 --",
      risk:"High",
      text:"This input attempts to alter SQL query logic and may bypass authentication.",
      fix:"Use prepared statements, parameterized queries, ORM, and input validation."
    },
    "XSS": {
      payload:"<script>alert('XSS')</script>",
      risk:"High",
      text:"This payload may execute JavaScript in a user's browser if output is not encoded.",
      fix:"Use input sanitization, output encoding, and Content-Security-Policy."
    },
    "Brute Force": {
      payload:"Multiple failed login requests from same IP",
      risk:"Medium",
      text:"Repeated credential attempts can lead to account takeover.",
      fix:"Apply rate limiting, MFA, lockout policy, and login monitoring."
    },
    "Anomaly": {
      payload:"100+ requests per minute from same client",
      risk:"Medium",
      text:"Unusual traffic volume may indicate scraping, scanning, or automated abuse.",
      fix:"Use throttling, anomaly detection, monitoring, and alert rules."
    }
  };
  const d = data[type];
  document.getElementById("simResult").innerHTML = `
    <p><span>$</span> Scenario: ${escapeHtml(type)}</p>
    <p><span>$</span> Payload / Behavior: ${escapeHtml(d.payload)}</p>
    <p><span>$</span> Risk Level: ${d.risk}</p>
    <p><span>$</span> Explanation: ${d.text}</p>
    <p><span>$</span> Recommended Fix: ${d.fix}</p>
  `;
}

function askExpert(){
  const finding = document.getElementById("expertSelect").value;
  const map = {
    "Missing CSP Header":["Medium","A missing CSP allows browsers to load scripts from untrusted sources, increasing XSS exposure.","Add Content-Security-Policy with default-src 'self' and restrict script sources."],
    "Missing HSTS Header":["Medium","Without HSTS, users may be exposed to HTTP downgrade or SSL stripping attacks.","Add Strict-Transport-Security with a suitable max-age and includeSubDomains where appropriate."],
    "SQL Injection Pattern":["High","Attackers may read, modify, or delete database records through unsafe queries.","Use parameterized queries, prepared statements, and strong validation."],
    "XSS Payload Detected":["High","Malicious JavaScript may steal sessions, redirect users, or modify page content.","Sanitize input, encode output, and enforce CSP."],
    "Clickjacking Protection Missing":["Medium","Attackers can embed the site in an invisible frame and trick users into unwanted clicks.","Add X-Frame-Options DENY/SAMEORIGIN or frame-ancestors directive in CSP."],
    "X-Content-Type-Options Missing":["Medium","Browsers may guess file types incorrectly and execute unsafe content.","Add X-Content-Type-Options: nosniff."]
  };
  const x = map[finding];
  document.getElementById("expertResult").innerHTML = `
    <h3>${escapeHtml(finding)}</h3>
    <p><b style="color:var(--green)">Risk Level:</b> ${x[0]}</p>
    <p><b>Business Impact:</b> ${x[1]}</p>
    <p><b>Recommended Action:</b> ${x[2]}</p>
    <p><b>Learning Path:</b> Review Security Headers, OWASP Top 10, and secure coding practices.</p>
  `;
}

function escapeHtml(s){
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

window.addEventListener("load",()=>{
  const ctx = document.getElementById("threatChart");
  if(ctx){
    new Chart(ctx,{
      type:"line",
      data:{
        labels:["Mon","Tue","Wed","Thu","Fri","Sat","Sun"],
        datasets:[
          {label:"Threat Alerts",data:[6,9,5,12,8,11,7],tension:.35,borderWidth:3},
          {label:"Resolved Findings",data:[3,4,6,7,5,9,6],tension:.35,borderWidth:3}
        ]
      },
      options:{
        responsive:true,
        plugins:{legend:{labels:{color:"#eef7ff"}}},
        scales:{
          x:{ticks:{color:"#9db4ca"},grid:{color:"rgba(255,255,255,.08)"}},
          y:{ticks:{color:"#9db4ca"},grid:{color:"rgba(255,255,255,.08)"}}
        }
      }
    });
  }

  const donut = document.getElementById("riskChart");
  if(donut){
    new Chart(donut,{
      type:"doughnut",
      data:{
        labels:["High","Medium","Low","Info"],
        datasets:[{data:[8,24,54,12],borderWidth:0}]
      },
      options:{plugins:{legend:{labels:{color:"#eef7ff"}}}}
    });
  }
});

// ===== Header Auth State =====
document.addEventListener("DOMContentLoaded", () => {
  const token = localStorage.getItem("tg_token");
  const navActions = document.querySelector(".nav-actions");

  if (!navActions) return;

  if (token) {
    // User is logged in — change buttons
    navActions.innerHTML = `
      <a class="login-link" href="#" onclick="logout(); return false;">Log Out</a>
      <a class="nav-cta" href="dashboard.html">Dashboard</a>
    `;
  }
});

function logout() {
  localStorage.removeItem("tg_token");
  localStorage.removeItem("tg_user");
  window.location.href = "index.html";
}