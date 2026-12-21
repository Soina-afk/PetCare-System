function getToken() {
  return localStorage.getItem("petcare_token") || "";
}

function getCurrentUser() {
  const raw = localStorage.getItem("petcare_user");
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function saveAuth(token, user) {
  localStorage.setItem("petcare_token", token);
  localStorage.setItem("petcare_user", JSON.stringify(user));
}

function clearAuth() {
  localStorage.removeItem("petcare_token");
  localStorage.removeItem("petcare_user");
}

function requireLogin() {
  const token = getToken();
  const user = getCurrentUser();
  if (!token || !user) {
    window.location.href = "/login.html";
    return null;
  }
  return user;
}

async function apiFetch(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const resp = await fetch(path, Object.assign({}, options, { headers }));
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && !path.includes("/api/login")) {
    clearAuth();
    window.location.href = "/login.html";
    throw new Error(data.error || "登录已过期，请重新登录");
  }
  if (!resp.ok) {
    throw new Error(data.error || `请求失败 (${resp.status})`);
  }
  return data;
}

function showAlert(elId, message, type = "error") {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = message;
  el.className = `alert show ${type === "success" ? "alert-success" : "alert-error"}`;
}

function hideAlert(elId) {
  const el = document.getElementById(elId);
  if (el) el.className = "alert";
}

function renderNavbar(activePage) {
  const user = getCurrentUser();
  const header = document.getElementById("navbar");
  if (!header || !user) return;

  const isAdmin = user.role === "admin";
  const roleLabel = isAdmin ? "门店管理员" : "宠物主人";
  const roleClass = isAdmin ? "admin" : "owner";

  header.innerHTML = `
    <div class="topbar-inner">
      <a class="brand" href="/index.html">
        <span class="brand-badge">PetCare</span>
        <span>宠物寄养与健康护理系统</span>
      </a>
      <nav class="nav-links">
        <a href="/index.html" class="${activePage === "index" ? "active" : ""}">宠物档案与统计</a>
        <a href="/orders.html" class="${activePage === "orders" ? "active" : ""}">${isAdmin ? "寄养入住与结算" : "我的寄养预约"}</a>
        <a href="/zones.html" class="${activePage === "zones" ? "active" : ""}">寄养房型分区</a>
        <a href="/pet_form.html" class="${activePage === "pet_form" ? "active" : ""}">+ 新增宠物档案</a>
        ${isAdmin ? `<a href="/logs.html" class="${activePage === "logs" ? "active" : ""}">操作修改记录</a>` : ""}
      </nav>
      <div class="user-area">
        <span>${escapeHtml(user.real_name)}</span>
        <span class="role-pill ${roleClass}">${roleLabel}</span>
        <button class="btn btn-sm btn-ghost" onclick="changePassword()">改密</button>
        <button class="btn btn-sm btn-ghost" onclick="logout()">退出</button>
      </div>
    </div>
  `;
}

async function changePassword() {
  const old_password = prompt("请输入当前原密码：");
  if (old_password === null) return;
  const new_password = prompt("请输入新密码（至少 6 位）：");
  if (new_password === null) return;
  if (new_password.trim().length < 6) {
    alert("新密码长度不能少于 6 位");
    return;
  }
  try {
    const res = await apiFetch("/api/change-password", {
      method: "POST",
      body: JSON.stringify({ old_password: old_password.trim(), new_password: new_password.trim() }),
    });
    alert(res.message);
  } catch (err) {
    alert("修改失败：" + err.message);
  }
}

async function logout() {
  try {
    await apiFetch("/api/logout", { method: "POST" });
  } catch (_) {}
  clearAuth();
  window.location.href = "/login.html";
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function vaccineBadge(status) {
  const map = {
    "已接种": '<span class="badge badge-green">已接种</span>',
    "待补种": '<span class="badge badge-yellow">待补种</span>',
    "未接种": '<span class="badge badge-red">未接种</span>',
  };
  return map[status] || `<span class="badge badge-gray">${escapeHtml(status)}</span>`;
}

function orderStatusBadge(status) {
  const map = {
    pending: '<span class="badge badge-yellow">待确认入住</span>',
    boarding: '<span class="badge badge-blue">寄养中</span>',
    completed: '<span class="badge badge-green">已结清离店</span>',
    cancelled: '<span class="badge badge-gray">已取消</span>',
  };
  return map[status] || `<span class="badge badge-gray">${escapeHtml(status)}</span>`;
}
