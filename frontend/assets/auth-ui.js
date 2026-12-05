
/**
 * VulnHunter AI - Authentication UI Helper
 *
 * Features:
 * - Updates website header after login
 * - Shows Admin Panel link for administrators
 * - Shows Dashboard link for normal users
 * - Securely escapes displayed user names
 * - Handles logout
 * - Uses existing tg_token and tg_user storage
 *
 * Note:
 * Backend role verification remains the security boundary.
 */

(function () {
  "use strict";

  const TOKEN_KEY = "tg_token";
  const USER_KEY = "tg_user";

  function getStoredUser() {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (error) {
      return null;
    }
  }

  function isAdmin(user) {
    return (
      user &&
      String(user.role || "").toUpperCase() === "ADMIN"
    );
  }

  function getLandingPage(user) {
    return isAdmin(user)
      ? "admin.html"
      : "dashboard.html";
  }

  function clearAuth() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }

  function updateHeader() {
    const navActions = document.querySelector(".nav-actions");

    if (!navActions) return;

    const token = localStorage.getItem(TOKEN_KEY);
    const user = getStoredUser();

    // Remove previous generated links.
    navActions.replaceChildren();

    if (token && user) {
      const displayName = String(
        user.name || "Account"
      ).split(" ")[0];

      const accountLink = document.createElement("a");
      accountLink.className = "login-link";
      accountLink.href = getLandingPage(user);
      accountLink.textContent = displayName;

      navActions.appendChild(accountLink);

      if (isAdmin(user)) {
        const adminLink = document.createElement("a");
        adminLink.className = "login-link";
        adminLink.href = "admin.html";
        adminLink.textContent = "Admin Panel";

        navActions.appendChild(adminLink);
      }

      const logoutLink = document.createElement("a");
      logoutLink.className = "nav-cta";
      logoutLink.href = "#";
      logoutLink.id = "tgLogoutBtn";
      logoutLink.textContent = "Log Out";

      navActions.appendChild(logoutLink);

    } else {
      const loginLink = document.createElement("a");
      loginLink.className = "login-link";
      loginLink.href = "login.html";
      loginLink.textContent = "Log In";

      const scanLink = document.createElement("a");
      scanLink.className = "nav-cta";
      scanLink.href = "scanner.html";
      scanLink.textContent = "Start Scan";

      navActions.appendChild(loginLink);
      navActions.appendChild(scanLink);
    }
  }

  function handleLogout(event) {
    const logoutButton = event.target.closest(
      "#tgLogoutBtn"
    );

    if (!logoutButton) return;

    event.preventDefault();

    clearAuth();

    window.location.replace("index.html");
  }

  // Expose only the navigation helper for the login page.
  window.ThreatGuardAuth = {
    getStoredUser,
    getLandingPage,
    clearAuth,
    updateHeader
  };

  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      updateHeader
    );
  } else {
    updateHeader();
  }

  document.addEventListener("click", handleLogout);
})();
