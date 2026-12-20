const views = {
  pair: document.getElementById("view-pair"),
  offline: document.getElementById("view-offline"),
  locked: document.getElementById("view-locked"),
  main: document.getElementById("view-main"),
};
const badge = document.getElementById("badge");
let activeTab = null;

function showView(name) {
  for (const [k, el] of Object.entries(views)) {
    el.classList.toggle("hidden", k !== name);
  }
}

function setMsg(id, text, ok = false) {
  const el = document.getElementById(id);
  el.className = ok ? "msg ok" : "msg";
  el.textContent = text || "";
}

async function getCurrentTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] || null;
}

function renderItems(items, allowFill) {
  const list = document.getElementById("item-list");
  list.innerHTML = "";
  if (!items || !items.length) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.style.margin = "8px 0 2px";
    empty.textContent = "暂无匹配记录（可点击右上角「➕ 保存当前页」手动添加）";
    list.appendChild(empty);
    return;
  }
  for (const it of items) {
    const row = document.createElement("div");
    row.className = "item";

    const info = document.createElement("div");
    info.className = "item-info";
    const nm = document.createElement("div");
    nm.className = "item-name";
    nm.textContent = `${it.favorite ? "⭐ " : ""}${it.name}`;
    const us = document.createElement("div");
    us.className = "item-user";
    us.textContent = it.username || "（无用户名）";
    info.append(nm, us);

    const acts = document.createElement("div");
    acts.className = "item-acts";

    if (allowFill && activeTab && /^https?:\/\//i.test(activeTab.url || "")) {
      const fillBtn = document.createElement("button");
      fillBtn.textContent = "填充";
      fillBtn.addEventListener("click", async () => {
        const res = await chrome.tabs.sendMessage(activeTab.id, {
          type: "FILL_CREDENTIALS",
          username: it.username,
          password: it.password,
        }).catch(() => ({ ok: false }));
        if (res && res.ok) {
          setMsg("main-msg", `✅ 已填充「${it.name}」`, true);
          setTimeout(() => window.close(), 500);
        } else {
          setMsg("main-msg", "未在当前网页找到输入框，可点右侧复制按钮");
        }
      });
      acts.appendChild(fillBtn);
    }

    const cpUser = document.createElement("button");
    cpUser.textContent = "账号";
    cpUser.title = "复制用户名";
    cpUser.addEventListener("click", async () => {
      await navigator.clipboard.writeText(it.username || "");
      setMsg("main-msg", `已复制「${it.name}」的用户名`, true);
    });

    const cpPw = document.createElement("button");
    cpPw.textContent = "密码";
    cpPw.title = "复制密码";
    cpPw.addEventListener("click", async () => {
      await navigator.clipboard.writeText(it.password || "");
      setMsg("main-msg", `已复制「${it.name}」的密码`, true);
    });

    acts.append(cpUser, cpPw);
    row.append(info, acts);
    list.appendChild(row);
  }
}

async function refreshVaultList() {
  const q = document.getElementById("search-input").value.trim();
  const url = activeTab ? activeTab.url || "" : "";
  const res = await chrome.runtime.sendMessage({ type: "QUERY_VAULT", url, q });
  if (!res || !res.ok) {
    await init();
    return;
  }
  if (!res.unlocked) {
    badge.className = "badge warn";
    badge.textContent = "已锁定";
    showView("locked");
    return;
  }
  const titleEl = document.getElementById("list-title");
  if (q) {
    titleEl.textContent = `搜索结果 (${(res.results || []).length})`;
    renderItems(res.results || [], true);
  } else {
    titleEl.textContent = `当前网页匹配账号 (${(res.matches || []).length})`;
    renderItems(res.matches || [], true);
  }
}

async function init() {
  activeTab = await getCurrentTab();
  const st = await chrome.runtime.sendMessage({ type: "BRIDGE_STATUS" });
  if (!st || !st.ok) {
    if (st && (st.error === "no_token" || st.error === "bad_token")) {
      badge.className = "badge warn";
      badge.textContent = "待配对";
      showView("pair");
      if (st.error === "bad_token") {
        setMsg("pair-msg", "配对码已失效，请重新粘贴桌面端配对码");
      }
      return;
    }
    badge.className = "badge";
    badge.textContent = "未连接";
    document.getElementById("offline-text").textContent =
      (st && st.message) || "未检测到桌面端运行，请先打开 Password Manager。";
    showView("offline");
    return;
  }

  if (!st.unlocked) {
    badge.className = "badge warn";
    badge.textContent = "已锁定";
    showView("locked");
    return;
  }

  badge.className = "badge ok";
  badge.textContent = `已解锁 (${st.count})`;
  showView("main");
  await refreshVaultList();
}

// 绑定配对码
document.getElementById("pair-btn").addEventListener("click", async () => {
  const token = document.getElementById("pair-input").value.trim();
  if (!token) {
    setMsg("pair-msg", "请先粘贴配对码");
    return;
  }
  const st = await chrome.runtime.sendMessage({ type: "BRIDGE_STATUS", token });
  if (st && st.ok) {
    await chrome.storage.local.set({ pm_token: token });
    setMsg("pair-msg", "");
    await init();
  } else {
    setMsg("pair-msg", (st && st.message) || "配对失败，请确认桌面端已打开且配对码正确");
  }
});

document.getElementById("retry-btn").addEventListener("click", init);
document.getElementById("re-pair-1").addEventListener("click", () => showView("pair"));
document.getElementById("re-pair-2").addEventListener("click", () => showView("pair"));

document.getElementById("unlock-btn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "BRIDGE_FOCUS" });
  setMsg("locked-msg", "已在桌面唤起解锁窗口，输入主密码解锁后再点开此处即可。", true);
});

document.getElementById("search-input").addEventListener("input", () => {
  refreshVaultList();
});

// 手动保存当前页展开面板
document.getElementById("toggle-add-btn").addEventListener("click", async () => {
  const box = document.getElementById("add-box");
  const opening = box.classList.contains("hidden");
  box.classList.toggle("hidden");
  if (opening && activeTab && activeTab.id && /^https?:\/\//i.test(activeTab.url || "")) {
    const scraped = await chrome.tabs.sendMessage(activeTab.id, { type: "SCRAPE_CURRENT_FORM" }).catch(() => null);
    if (scraped && scraped.ok) {
      if (scraped.username) document.getElementById("add-user").value = scraped.username;
      if (scraped.password) document.getElementById("add-pw").value = scraped.password;
    }
  }
});

const addEye = document.getElementById("add-eye");
const addPw = document.getElementById("add-pw");
addEye.addEventListener("mousedown", () => { addPw.type = "text"; });
addEye.addEventListener("mouseup", () => { addPw.type = "password"; });
addEye.addEventListener("mouseleave", () => { addPw.type = "password"; });

document.getElementById("add-save-btn").addEventListener("click", async () => {
  const url = activeTab ? activeTab.url || "" : "";
  if (!/^https?:\/\//i.test(url)) {
    setMsg("main-msg", "当前标签页不是普通 http/https 网页");
    return;
  }
  const password = addPw.value;
  if (!password) {
    setMsg("main-msg", "请填写要保存的密码");
    return;
  }
  const res = await chrome.runtime.sendMessage({
    type: "SAVE_CREDENTIALS",
    tabId: activeTab.id,
    overrideUrl: url,
    name: document.getElementById("add-name").value.trim(),
    username: document.getElementById("add-user").value.trim(),
    password,
  });
  if (res && res.ok) {
    document.getElementById("add-box").classList.add("hidden");
    addPw.value = "";
    setMsg("main-msg", res.mode === "updated" ? `✅ 已更新「${res.name}」` : `✅ 已保存「${res.name}」`, true);
    await refreshVaultList();
  } else {
    setMsg("main-msg", (res && res.message) || "保存失败");
  }
});

init();
