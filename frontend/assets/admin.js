
"use strict";

const ADMIN_API = "http://127.0.0.1:8001";

const $ = (id) => document.getElementById(id);

let currentAdmin = null;
let loadedUsers = [];

function token() {
  return localStorage.getItem("tg_token");
}

function escapeHTML(value) {
  return String(value ?? "—").replace(
    /[&<>"']/g,
    (char) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    })[char]
  );
}

function dateText(value) {
  if (!value) return "—";

  // Backend currently stores SQLite timestamps without
  // an explicit timezone. Display as stored, not as a
  // guaranteed browser-local time.
  return escapeHTML(String(value).replace("T", " ").slice(0, 19));
}

function notify(message, isError = false) {
  const box = $("notice");
  box.textContent = message;
  box.className = isError ? "notice error" : "notice";
  box.style.display = "block";
}

async function api(path, options = {}) {
  const headers = {
    Authorization: `Bearer ${token()}`,
    ...(options.headers || {}),
  };

  const response = await fetch(
    `${ADMIN_API}${path}`,
    { ...options, headers }
  );

  let data;

  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (!response.ok) {
    if (response.status === 401) {
      localStorage.removeItem("tg_token");
      localStorage.removeItem("tg_user");
      window.location.replace("login.html");
      throw new Error("Authentication expired");
    }

    if (response.status === 403) {
      throw new Error("Administrator access denied");
    }

    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : `API error ${response.status}`
    );
  }

  return data;
}

async function verifyAdmin() {
  if (!token()) {
    window.location.replace("login.html");
    return false;
  }

  try {
    const user = await api("/api/auth/me");

    if (user.role !== "ADMIN") {
      $("accessStatus").textContent =
        "Access denied: administrator account required.";
      return false;
    }

    currentAdmin = user;
    $("accessStatus").style.display = "none";
    $("adminApp").style.display = "block";

    return true;
  } catch (error) {
    $("accessStatus").textContent = error.message;
    return false;
  }
}

async function loadStats() {
  const stats = await api("/api/admin/stats");

  $("totalUsers").textContent = stats.total_users;
  $("activeUsers").textContent = stats.active_users;
  $("totalScans").textContent = stats.total_scans;
  $("completedScans").textContent = stats.completed_scans;
  $("premiumUsers").textContent = stats.premium_users;
  $("logins24h").textContent = stats.logins_24h;
  $("failedLogins24h").textContent = stats.failed_logins_24h;
}

function renderUsers(users) {
  const body = $("usersBody");

  if (!users.length) {
    body.innerHTML =
      '<tr><td colspan="8" class="empty">No users found</td></tr>';
    return;
  }

  body.innerHTML = users.map((u) => {
    const isAdmin = u.role === "ADMIN";
    const canManage = !isAdmin;

    return `
      <tr>
        <td>${escapeHTML(u.id)}</td>
        <td>${escapeHTML(u.name)}</td>
        <td>${escapeHTML(u.email)}</td>
        <td>
          <span class="pill ${isAdmin ? "bad" : ""}">
            ${escapeHTML(u.role)}
          </span>
        </td>
        <td>${escapeHTML(u.plan)}</td>
        <td>
          <span class="pill ${u.is_active ? "good" : "bad"}">
            ${u.is_active ? "Active" : "Blocked"}
          </span>
        </td>
        <td>${dateText(u.joined_at)}</td>
        <td>
          <div class="row-actions">
            <button
              class="admin-button"
              data-action="upgrade"
              data-user-id="${Number(u.id)}"
              ${!canManage || u.plan === "PREMIUM" ? "disabled" : ""}
            >Premium</button>

            <button
              class="admin-button danger"
              data-action="toggle"
              data-user-id="${Number(u.id)}"
              ${!canManage ? "disabled" : ""}
            >${u.is_active ? "Block" : "Unblock"}</button>
          </div>
        </td>
      </tr>
    `;
  }).join("");
}

async function loadUsers() {
  loadedUsers = await api("/api/admin/users?limit=500");
  filterUsers();
}

function filterUsers() {
  const query = $("userSearch").value.toLowerCase().trim();

  renderUsers(
    loadedUsers.filter((user) => (
      `${user.name} ${user.email} ${user.id}`
        .toLowerCase()
        .includes(query)
    ))
  );
}

async function loadScans() {
  const scans = await api("/api/admin/scans?limit=100");
  const body = $("scansBody");

  if (!scans.length) {
    body.innerHTML =
      '<tr><td colspan="7" class="empty">No scans yet</td></tr>';
    return;
  }

  body.innerHTML = scans.map((s) => `
    <tr>
      <td>${escapeHTML(s.id)}</td>
      <td>${escapeHTML(s.user_email || s.user_id)}</td>
      <td>${escapeHTML(s.url)}</td>
      <td>${escapeHTML(s.status)}</td>
      <td>${escapeHTML(s.score)}</td>
      <td>${escapeHTML(s.risk)}</td>
      <td>${dateText(s.created_at)}</td>
    </tr>
  `).join("");
}

async function loadActivity() {
  const logs = await api("/api/admin/activity?limit=100");
  const body = $("activityBody");

  if (!logs.length) {
    body.innerHTML =
      '<tr><td colspan="5" class="empty">No audit events yet</td></tr>';
    return;
  }

  body.innerHTML = logs.map((log) => `
    <tr>
      <td>${escapeHTML(log.id)}</td>
      <td>${escapeHTML(log.email || log.user_id || "Unknown")}</td>
      <td>${escapeHTML(log.action)}</td>
      <td>${escapeHTML(log.detail)}</td>
      <td>${dateText(log.created_at)}</td>
    </tr>
  `).join("");
}

async function refreshDashboard() {
  $("refreshBtn").disabled = true;

  try {
    const results = await Promise.allSettled([
      loadStats(),
      loadUsers(),
      loadScans(),
      loadActivity(),
    ]);

    const failed = results.filter(
      (result) => result.status === "rejected"
    );

    if (failed.length) {
      notify(
        `${failed.length} section(s) could not load. ` +
        failed.map((r) => r.reason.message).join("; "),
        true
      );
    } else {
      notify("Dashboard updated successfully.");
    }
  } finally {
    $("refreshBtn").disabled = false;
  }
}

async function manageUser(action, userId) {
  if (!Number.isSafeInteger(userId) || userId <= 0) return;

  if (currentAdmin && userId === currentAdmin.id) {
    notify("You cannot modify your own admin account.", true);
    return;
  }

  const question = action === "upgrade"
    ? "Upgrade this user to PREMIUM?"
    : "Change this user's active/blocked status?";

  if (!window.confirm(question)) return;

  const path = action === "upgrade"
    ? `/api/admin/users/${userId}/upgrade`
    : `/api/admin/users/${userId}/toggle-status`;

  try {
    const result = await api(path, { method: "POST" });
    notify(result.message || "Action completed.");
    await Promise.all([loadUsers(), loadStats(), loadActivity()]);
  } catch (error) {
    notify(error.message, true);
  }
}

function setupTabs() {
  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(
        (tab) => tab.classList.remove("active")
      );

      document.querySelectorAll(".panel").forEach(
        (panel) => panel.classList.remove("active")
      );

      button.classList.add("active");
      $(`panel-${button.dataset.tab}`).classList.add("active");
    });
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  setupTabs();

  $("userSearch").addEventListener("input", filterUsers);

  $("refreshBtn").addEventListener("click", refreshDashboard);

  $("usersBody").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;

    manageUser(
      button.dataset.action,
      Number(button.dataset.userId)
    );
  });

  $("logoutBtn").addEventListener("click", () => {
    localStorage.removeItem("tg_token");
    localStorage.removeItem("tg_user");
    window.location.replace("login.html");
  });

  if (await verifyAdmin()) {
    await refreshDashboard();
  }
});
