// Password Manager 网页注入脚本（运行在隔离世界，UI 全部放入 closed Shadow DOM 防止网页脚本窥探）
(() => {
  if (window.__pmContentLoaded) return;
  window.__pmContentLoaded = true;

  const ICON_URL = chrome.runtime.getURL("icons/icon48.png");
  let lastTypedUsername = "";
  let lastSubmitHash = "";
  let activeInput = null;
  let cachedMatches = null;
  let bannerCloseFn = null;
  let pickerCloseFn = null;

  const USER_SELECTORS = [
    'input[autocomplete="username"]',
    'input[autocomplete="email"]',
    'input[type="email"]',
    'input[type="tel"]',
    'input[name*="user" i]',
    'input[name*="login" i]',
    'input[name*="account" i]',
    'input[name*="mail" i]',
    'input[name*="phone" i]',
    'input[name*="mobile" i]',
    'input[id*="user" i]',
    'input[id*="login" i]',
    'input[id*="account" i]',
    'input[id*="mail" i]',
    'input[type="text"]',
  ];

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 30 || rect.height < 14) return false;
    const st = window.getComputedStyle(el);
    return st.visibility !== "hidden" && st.display !== "none" && parseFloat(st.opacity) !== 0;
  }

  function isUsernameCandidate(el) {
    if (!el || el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel", "number", "search"].includes(t)) return false;
    const meta = `${el.name} ${el.id} ${el.placeholder} ${el.autocomplete}`.toLowerCase();
    // 排除验证码、搜索框
    if (/captcha|verify|vcode|otp|search|query|keyword|验证码|搜索/.test(meta) && !/user|mail|login|account|phone/.test(meta)) {
      return false;
    }
    return isVisible(el);
  }

  function findPasswordInputs(root = document) {
    return Array.from(root.querySelectorAll('input[type="password"]')).filter(isVisible);
  }

  function findUsernameForPassword(pwEl) {
    const scope = pwEl.closest("form") || pwEl.closest('[role="dialog"], .login, .auth, main, section, body') || document.body;
    const allInputs = Array.from(scope.querySelectorAll("input"));
    const pwIdx = allInputs.indexOf(pwEl);
    // 优先找密码框前面的可见账号框
    for (let i = pwIdx - 1; i >= 0; i--) {
      if (isUsernameCandidate(allInputs[i])) return allInputs[i];
    }
    for (const sel of USER_SELECTORS) {
      const found = Array.from(scope.querySelectorAll(sel)).find(isUsernameCandidate);
      if (found) return found;
    }
    return null;
  }

  function setNativeValue(input, value) {
    if (!input) return;
    input.focus();
    const proto = Object.getPrototypeOf(input);
    const desc = Object.getOwnPropertyDescriptor(proto, "value") ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (desc && desc.set) {
      desc.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillCredentials(username, password) {
    const pws = findPasswordInputs();
    const pwEl = (activeInput && activeInput.type === "password" ? activeInput : pws[0]) || null;
    let userEl = null;
    if (pwEl) {
      userEl = findUsernameForPassword(pwEl);
    } else if (activeInput && isUsernameCandidate(activeInput)) {
      userEl = activeInput;
    } else {
      for (const sel of USER_SELECTORS) {
        userEl = Array.from(document.querySelectorAll(sel)).find(isUsernameCandidate);
        if (userEl) break;
      }
    }
    if (userEl && username) setNativeValue(userEl, username);
    if (pwEl && password) setNativeValue(pwEl, password);
    return Boolean(userEl || pwEl);
  }

  function readCurrentCredentials() {
    const pws = findPasswordInputs();
    // 若存在修改密码页（旧密码 + 新密码 + 确认密码），取最后一个非空密码框或第一个
    const nonEmptyPws = pws.filter((el) => el.value && el.value.length >= 1);
    const pwEl = nonEmptyPws.length >= 2 ? nonEmptyPws[nonEmptyPws.length - 1] : (nonEmptyPws[0] || pws[0]);
    const password = pwEl ? pwEl.value : "";
    const userEl = pwEl ? findUsernameForPassword(pwEl) : null;
    const username = ((userEl && userEl.value) || lastTypedUsername || "").trim();
    return { username, password };
  }

  // 记录账号输入（兼容分两步登录：第一步输账号，第二步才渲染密码框）
  document.addEventListener("input", (e) => {
    const t = e.target;
    if (t && t.tagName === "INPUT" && t.type !== "password" && isUsernameCandidate(t)) {
      const v = t.value.trim();
      if (v) lastTypedUsername = v;
    }
  }, true);

  function reportCandidateLogin() {
    const { username, password } = readCurrentCredentials();
    if (!password) return;
    const sig = `${location.origin}|${username}|${password}`;
    if (sig === lastSubmitHash) return;
    lastSubmitHash = sig;
    setTimeout(() => {
      if (lastSubmitHash === sig) lastSubmitHash = "";
    }, 4000);
    chrome.runtime.sendMessage({
      type: "CANDIDATE_LOGIN",
      username,
      password,
    }).catch(() => {});
  }

  // 捕获各种网页登录提交方式：原生 form submit / 密码框回车 / 点击登录按钮 / 页面跳转前
  document.addEventListener("submit", () => reportCandidateLogin(), true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.target && e.target.tagName === "INPUT") {
      reportCandidateLogin();
    }
  }, true);
  document.addEventListener("click", (e) => {
    const btn = e.target && e.target.closest && e.target.closest('button, input[type="submit"], [role="button"], a.btn, a[class*="login" i], div[class*="btn" i]');
    if (btn) {
      reportCandidateLogin();
    }
  }, true);

  // ---------------- 输入框旁的小盾牌与一键自动填充菜单（closed Shadow DOM） ----------------
  let badgeHost = null;
  let badgeTarget = null;

  function removePicker() {
    if (pickerCloseFn) {
      pickerCloseFn();
      pickerCloseFn = null;
    }
  }

  function attachInputBadge(input, matches) {
    if (!input || !matches || !matches.length) return;
    badgeTarget = input;
    if (!badgeHost) {
      badgeHost = document.createElement("div");
      badgeHost.style.cssText = "position:fixed;z-index:2147483645;pointer-events:auto;";
      const shadow = badgeHost.attachShadow({ mode: "closed" });
      shadow.innerHTML = `
        <style>
          .shield {
            width: 22px; height: 22px; border-radius: 6px; border: 1px solid rgba(59,130,246,0.45);
            background: #0f172a url("${ICON_URL}") center/16px 16px no-repeat;
            cursor: pointer; box-shadow: 0 2px 6px rgba(0,0,0,0.25);
            transition: transform 0.12s ease, border-color 0.12s ease;
          }
          .shield:hover { transform: scale(1.08); border-color: #60a5fa; }
        </style>
        <div class="shield" title="使用 Password Manager 自动填充"></div>
      `;
      shadow.querySelector(".shield").addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        showAutofillPicker(badgeTarget, cachedMatches || matches);
      });
      document.documentElement.appendChild(badgeHost);
    }
    positionBadge();
  }

  function positionBadge() {
    if (!badgeHost || !badgeTarget || !document.contains(badgeTarget) || !isVisible(badgeTarget)) {
      if (badgeHost) badgeHost.style.display = "none";
      return;
    }
    const r = badgeTarget.getBoundingClientRect();
    badgeHost.style.display = "block";
    badgeHost.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
    badgeHost.style.left = `${Math.round(r.right - 28)}px`;
  }

  window.addEventListener("scroll", positionBadge, true);
  window.addEventListener("resize", positionBadge);

  function showAutofillPicker(anchor, items) {
    removePicker();
    if (!anchor || !items || !items.length) return;
    const host = document.createElement("div");
    const r = anchor.getBoundingClientRect();
    host.style.cssText = `position:fixed;z-index:2147483646;top:${Math.round(r.bottom + 6)}px;left:${Math.max(8, Math.round(r.left))}px;`;
    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .menu {
          min-width: 250px; max-width: 320px; background: #0f172a; color: #e5e7eb;
          border: 1px solid #334155; border-radius: 10px; padding: 6px;
          box-shadow: 0 12px 30px rgba(0,0,0,0.45);
          font: 13px/1.4 "Microsoft YaHei UI", system-ui, sans-serif;
        }
        .hdr {
          display: flex; align-items: center; gap: 6px; padding: 4px 8px 6px;
          font-size: 11px; color: #94a3b8; border-bottom: 1px solid #1e293b; margin-bottom: 4px;
        }
        .hdr img { width: 14px; height: 14px; border-radius: 3px; }
        .item {
          display: flex; flex-direction: column; padding: 7px 10px; border-radius: 7px;
          cursor: pointer; transition: background 0.12s;
        }
        .item:hover { background: #1e293b; }
        .user { font-weight: 600; color: #f8fafc; word-break: break-all; }
        .sub { font-size: 11px; color: #94a3b8; }
      </style>
      <div class="menu">
        <div class="hdr"><img src="${ICON_URL}"><span>选择账号自动填充</span></div>
        <div class="list"></div>
      </div>
    `;
    const list = shadow.querySelector(".list");
    for (const it of items) {
      const row = document.createElement("div");
      row.className = "item";
      const u = document.createElement("div");
      u.className = "user";
      u.textContent = it.username || "（无用户名）";
      const sub = document.createElement("div");
      sub.className = "sub";
      sub.textContent = `${it.favorite ? "⭐ " : ""}${it.name} · ••••••••`;
      row.append(u, sub);
      row.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        fillCredentials(it.username, it.password);
        removePicker();
      });
      list.appendChild(row);
    }
    document.documentElement.appendChild(host);
    const onDocDown = (ev) => {
      if (ev.target !== host) removePicker();
    };
    setTimeout(() => document.addEventListener("mousedown", onDocDown, true), 10);
    pickerCloseFn = () => {
      document.removeEventListener("mousedown", onDocDown, true);
      host.remove();
    };
  }

  document.addEventListener("focusin", (e) => {
    const t = e.target;
    if (!t || t.tagName !== "INPUT") return;
    if (t.type !== "password" && !isUsernameCandidate(t)) return;
    activeInput = t;
    // 只有页面上有密码框（或当前框就是密码框）时才查询匹配账号
    if (t.type !== "password" && findPasswordInputs().length === 0) return;
    chrome.runtime.sendMessage({ type: "QUERY_VAULT" }).then((res) => {
      if (res && res.ok && res.unlocked && res.matches && res.matches.length > 0) {
        cachedMatches = res.matches;
        attachInputBadge(t, res.matches);
      }
    }).catch(() => {});
  }, true);

  // ---------------- 右上角 Google 风格“是否保存/更新密码？”悬浮卡片 ----------------
  function showSaveBanner(pending) {
    if (!pending || !pending.password) return;
    if (bannerCloseFn) bannerCloseFn();

    const host = document.createElement("div");
    host.style.cssText = "position:fixed;top:16px;right:16px;z-index:2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });
    const isUpdate = pending.action === "update";

    shadow.innerHTML = `
      <style>
        .card {
          width: 330px; background: #0f172a; color: #e5e7eb;
          border: 1px solid #334155; border-radius: 14px; padding: 16px;
          box-shadow: 0 18px 42px rgba(0, 0, 0, 0.5);
          font: 13px/1.45 "Microsoft YaHei UI", system-ui, sans-serif;
          animation: slideIn 0.18s ease-out;
        }
        @keyframes slideIn {
          from { opacity: 0; transform: translateY(-10px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .top { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
        .top img { width: 28px; height: 28px; border-radius: 7px; }
        .title { font-size: 14px; font-weight: 700; color: #f8fafc; flex: 1; }
        .close {
          background: none; border: none; color: #94a3b8; font-size: 18px;
          cursor: pointer; padding: 0 4px; line-height: 1;
        }
        .close:hover { color: #f8fafc; }
        .field { margin-bottom: 9px; }
        .lbl { font-size: 11px; color: #94a3b8; margin-bottom: 3px; }
        .row { display: flex; gap: 6px; }
        input {
          flex: 1; background: #1a2438; color: #f8fafc; border: 1px solid #334155;
          border-radius: 7px; padding: 7px 10px; font: inherit; outline: none;
        }
        input:focus { border-color: #3b82f6; }
        .eye {
          background: #1e2a40; color: #cbd5e1; border: 1px solid #334155;
          border-radius: 7px; padding: 0 10px; cursor: pointer; user-select: none;
        }
        .eye:hover { border-color: #3b82f6; color: #fff; }
        .msg { font-size: 12px; margin: 6px 0; min-height: 16px; color: #fbbf24; }
        .msg.ok { color: #34d399; }
        .btns { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
        button.act {
          border-radius: 8px; padding: 7px 15px; font: inherit; font-weight: 600; cursor: pointer;
        }
        .cancel { background: #1e2a40; color: #cbd5e1; border: 1px solid #334155; }
        .cancel:hover { background: #2a3a57; }
        .save { background: #3b82f6; color: #ffffff; border: 1px solid #3b82f6; }
        .save:hover { background: #2563eb; }
      </style>
      <div class="card">
        <div class="top">
          <img src="${ICON_URL}">
          <div class="title">${isUpdate ? "更新 Password Manager 密码？" : "保存到 Password Manager？"}</div>
          <button class="close" title="关闭">×</button>
        </div>
        <div class="field">
          <div class="lbl">名称</div>
          <div class="row"><input id="site" type="text"></div>
        </div>
        <div class="field">
          <div class="lbl">用户名</div>
          <div class="row"><input id="user" type="text" placeholder="（可留空或补充账号）"></div>
        </div>
        <div class="field">
          <div class="lbl">密码（按住 👁 查看）</div>
          <div class="row">
            <input id="pw" type="password">
            <button class="eye" id="eye" type="button" title="按住查看密码">👁</button>
          </div>
        </div>
        <div class="msg" id="msg"></div>
        <div class="btns">
          <button class="act cancel" id="no" type="button">暂不</button>
          <button class="act save" id="yes" type="button">${isUpdate ? "更新密码" : "保存"}</button>
        </div>
      </div>
    `;

    const siteIn = shadow.getElementById("site");
    const userIn = shadow.getElementById("user");
    const pwIn = shadow.getElementById("pw");
    const eyeBtn = shadow.getElementById("eye");
    const msgEl = shadow.getElementById("msg");
    const yesBtn = shadow.getElementById("yes");

    siteIn.value = pending.site || "";
    userIn.value = pending.username || "";
    pwIn.value = pending.password || "";

    const showPw = () => { pwIn.type = "text"; };
    const hidePw = () => { pwIn.type = "password"; };
    eyeBtn.addEventListener("mousedown", showPw);
    eyeBtn.addEventListener("mouseup", hidePw);
    eyeBtn.addEventListener("mouseleave", hidePw);

    const dismiss = () => {
      chrome.runtime.sendMessage({ type: "DISMISS_PENDING" }).catch(() => {});
      host.remove();
      bannerCloseFn = null;
    };
    shadow.querySelector(".close").addEventListener("click", dismiss);
    shadow.getElementById("no").addEventListener("click", dismiss);

    yesBtn.addEventListener("click", async () => {
      yesBtn.disabled = true;
      msgEl.className = "msg";
      msgEl.textContent = "正在加密写入本地密码库…";
      const res = await chrome.runtime.sendMessage({
        type: "SAVE_CREDENTIALS",
        name: siteIn.value.trim(),
        username: userIn.value.trim(),
        password: pwIn.value,
      }).catch(() => ({ ok: false, message: "与插件后台通信失败" }));

      if (res && res.ok) {
        msgEl.className = "msg ok";
        msgEl.textContent = res.mode === "updated"
          ? `✅ 已更新「${res.name}」的密码（旧密码已存入历史）`
          : `✅ 已保存「${res.name}」（分类：${res.category}）`;
        setTimeout(() => {
          host.remove();
          bannerCloseFn = null;
        }, 1200);
      } else {
        yesBtn.disabled = false;
        msgEl.textContent = (res && res.message) || "保存失败，请确认桌面端已打开并解锁";
      }
    });

    document.documentElement.appendChild(host);
    bannerCloseFn = () => {
      host.remove();
      bannerCloseFn = null;
    };
  }

  // 页面刚加载时检查是否有刚才登录跳转过来的待保存密码
  chrome.runtime.sendMessage({ type: "GET_PENDING" }).then((res) => {
    if (res && res.ok && res.pending) {
      showSaveBanner(res.pending);
    }
  }).catch(() => {});

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.type === "SHOW_SAVE_BANNER") {
      showSaveBanner(msg.pending);
      sendResponse({ ok: true });
    } else if (msg.type === "FILL_CREDENTIALS") {
      const ok = fillCredentials(msg.username, msg.password);
      sendResponse({ ok });
    } else if (msg.type === "SCRAPE_CURRENT_FORM") {
      sendResponse({ ok: true, ...readCurrentCredentials() });
    }
  });
})();
