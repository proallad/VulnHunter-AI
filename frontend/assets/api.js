// ===== VulnHunter AI - API Client =====

const API_BASE = "http://127.0.0.1:8001";

// ----- Token helpers -----
function saveToken(token) {
  localStorage.setItem("tg_token", token);
}

function getToken() {
  return localStorage.getItem("tg_token");
}

function clearToken() {
  localStorage.removeItem("tg_token");
  localStorage.removeItem("tg_user");
}

function saveUser(user) {
  localStorage.setItem("tg_user", JSON.stringify(user));
}

function getUser() {
  const raw = localStorage.getItem("tg_user");
  return raw ? JSON.parse(raw) : null;
}

function isLoggedIn() {
  return !!getToken();
}

// ----- Auth API -----

async function apiRegister(name, email, password) {
  const res = await fetch(`${API_BASE}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password }),
  });
  if (!res.ok) {
    const err = await res.json();
    throw new Error(err.detail || "Registration failed");
  }
  const data = await res.json();
  saveToken(data.access_token);
  saveUser(data.user);
  return data;
}

async function apiLogin(email, password) {
  const res = await fetch(`${API_BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    const err = await res.json();
    throw new Error(err.detail || "Login failed");
  }
  const data = await res.json();
  saveToken(data.access_token);
  saveUser(data.user);
  return data;
}

async function apiGetMe() {
  const token = getToken();
  if (!token) return null;
  const res = await fetch(`${API_BASE}/api/auth/me`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) return null;
  return await res.json();
}

// ----- Scanner API -----

async function apiCreateScan(url) {
  const token = getToken();
  if (!token) throw new Error("Not logged in");
  const res = await fetch(`${API_BASE}/api/scans`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) {
    const err = await res.json();
    throw new Error(err.detail || "Scan creation failed");
  }
  return await res.json();
}

async function apiGetScan(scanId) {
  const token = getToken();
  const res = await fetch(`${API_BASE}/api/scans/${scanId}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error("Failed to fetch scan");
  return await res.json();
}

// ----- Dashboard API -----

async function apiDashboardSummary() {
  const token = getToken();
  const res = await fetch(`${API_BASE}/api/dashboard/summary`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error("Failed to load summary");
  return await res.json();
}

async function apiDashboardRecent() {
  const token = getToken();
  const res = await fetch(`${API_BASE}/api/dashboard/recent`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error("Failed to load recent scans");
  return await res.json();
}

function logout() {
  clearToken();
  window.location.href = "login.html";
}