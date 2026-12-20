// Password Manager 本地通信后台服务（Manifest V3 Service Worker）
const BRIDGE_BASE = "http://127.0.0.1:47831";
const PENDING_TTL_MS = 60 * 1000;
const memPending = new Map(); // tabId -> pending record (session storage 兜底)

async function getToken() {
  const d = await chrome.storage.local.get(["pm_token"]);
  return (d.pm_token || "").trim();
}

async function callBridge(path, payload = {}, customToken = null) {
  const token = customToken !== null ? customToken : await getToken();
  if (!token) {
    return { ok: false, error: "no_token", message: "尚未绑定桌面端配对码" };
  }
  try {
    const resp = await fetch(`${BRIDGE_BASE}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PM-Token": token,
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, ...data };
  } catch (err) {
    return {
      ok: false,
      error: "offline",
      message: "未检测到 Password Manager 运行，请先打开桌面软件",
    };
  }
}

async function setPending(tabId, record) {
  const key = `pending_${tabId}`;
  if (!record) {
    memPending.delete(tabId);
    if (chrome.storage.session) {
      await chrome.storage.session.remove([key]).catch(() => {});
    }
    return;
  }
  memPending.set(tabId, record);
  if (chrome.storage.session) {
    await chrome.storage.session.set({ [key]: record }).catch(() => {});
  }
}

async function getPending(tabId) {
  const key = `pending_${tabId}`;
  let rec = memPending.get(tabId);
  if (!rec && chrome.storage.session) {
    const d = await chrome.storage.session.get([key]).catch(() => ({}));
    rec = d[key];
  }
  if (!rec) return null;
  if (Date.now() > rec.expiresAt) {
    await setPending(tabId, null);
    return null;
  }
  return rec;
}

// 登录跳转新页面加载完成后，像 Google 密码管理器一样在右上角弹出“是否保存密码？”
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  const rec = await getPending(tabId);
  if (!rec) return;
  if (tab.url && /^https?:\/\//i.test(tab.url)) {
    chrome.tabs.sendMessage(tabId, { type: "SHOW_SAVE_BANNER", pending: rec }).catch(() => {});
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  setPending(tabId, null);
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tabId = sender.tab ? sender.tab.id : msg.tabId;
    const trustedUrl = sender.tab ? sender.tab.url : msg.url;

    if (msg.type === "BRIDGE_STATUS") {
      sendResponse(await callBridge("/api/status", {}, msg.token ?? null));
      return;
    }

    if (msg.type === "BRIDGE_FOCUS") {
      sendResponse(await callBridge("/api/focus"));
      return;
    }

    if (msg.type === "QUERY_VAULT") {
      sendResponse(await callBridge("/api/query", { url: trustedUrl || "", q: msg.q || "" }));
      return;
    }

    if (msg.type === "GET_PENDING") {
      const rec = tabId ? await getPending(tabId) : null;
      sendResponse({ ok: true, pending: rec });
      return;
    }

    if (msg.type === "DISMISS_PENDING") {
      if (tabId) await setPending(tabId, null);
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "CANDIDATE_LOGIN") {
      if (!tabId || !trustedUrl || !/^https?:\/\//i.test(trustedUrl) || !msg.password) {
        sendResponse({ ok: false });
        return;
      }
      const check = await callBridge("/api/check", {
        url: trustedUrl,
        username: msg.username || "",
        password: msg.password,
      });
      if (!check.ok || check.action === "none") {
        // 如果密码库已经存了一模一样的密码，就不打扰用户
        if (check.ok && check.action === "none") {
          await setPending(tabId, null);
        }
        sendResponse({ ok: true, action: "none" });
        return;
      }
      const pending = {
        url: trustedUrl,
        site: check.site || new URL(trustedUrl).hostname.replace(/^www\./i, ""),
        username: msg.username || "",
        password: msg.password,
        action: check.action, // "save" | "update"
        expiresAt: Date.now() + PENDING_TTL_MS,
      };
      await setPending(tabId, pending);
      chrome.tabs.sendMessage(tabId, { type: "SHOW_SAVE_BANNER", pending }).catch(() => {});
      sendResponse({ ok: true, action: check.action, pending });
      return;
    }

    if (msg.type === "SAVE_CREDENTIALS") {
      // 允许保存当前网页或刚才暂存的登录网址
      let saveUrl = trustedUrl || "";
      if (tabId) {
        const pending = await getPending(tabId);
        if (pending && pending.url) {
          saveUrl = pending.url;
        }
      }
      if (msg.overrideUrl && !sender.tab) {
        saveUrl = msg.overrideUrl;
      }
      const res = await callBridge("/api/save", {
        url: saveUrl,
        username: msg.username || "",
        password: msg.password || "",
        name: msg.name || "",
      });
      if (res.ok && tabId) {
        await setPending(tabId, null);
      }
      sendResponse(res);
      return;
    }

    sendResponse({ ok: false, error: "unknown_message" });
  })();
  return true; // 异步响应
});
