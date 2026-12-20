# -*- coding: utf-8 -*-
"""
密码管理器 —— 本地加密保存，支持添加 / 修改 / 删除、自动分类、搜索、
收藏置顶、密码历史、两步验证备用码、加密备份、TXT/截图识别导入。

加密方式：
  主密码 --PBKDF2-HMAC-SHA256(600,000 次)--> 256 位密钥 --AES-256-GCM--> vault.dat
主密码本身不会被保存，忘记后数据无法找回。
"""
import base64
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import sys
import threading
import time
import uuid
import webbrowser
import zlib
from urllib.parse import urlparse
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    _r = tk.Tk()
    _r.withdraw()
    messagebox.showerror("缺少依赖", "请先安装 cryptography 库：\n\npython -m pip install cryptography")
    sys.exit(1)

import importer
import bridge

IS_FROZEN = getattr(sys, "frozen", False)
if IS_FROZEN:
    APP_DIR = os.path.dirname(sys.executable)
    RES_DIR = getattr(sys, "_MEIPASS", APP_DIR)
else:
    APP_DIR = RES_DIR = os.path.dirname(os.path.abspath(__file__))
ICON_PATH = os.path.join(APP_DIR, "icon.ico")
if not os.path.exists(ICON_PATH):
    ICON_PATH = os.path.join(RES_DIR, "icon.ico")
VAULT_PATH = os.path.join(APP_DIR, "vault.dat")
LOCKOUT_PATH = os.path.join(APP_DIR, "lockout.json")
RECOVERY_LOCKOUT_PATH = os.path.join(APP_DIR, "recovery_lockout.json")
AAD = b"pwvault-v1"
AAD_RECOVERY = b"pwvault-recovery-v1"
SECURITY_QUESTIONS = [
    "我小学班主任的名字是？",
    "我第一只宠物的名字是？",
    "我出生的城市是？",
    "我母亲的生日是？（如 0315）",
    "我最好的童年朋友叫什么？",
    "我第一部手机的品牌型号是？",
]
PBKDF2_ITERATIONS = 600_000
AUTO_LOCK_SECONDS = 10 * 60      # 闲置 10 分钟自动锁定
CLIPBOARD_CLEAR_MS = 30 * 1000   # 复制后 30 秒清空剪贴板
HISTORY_LIMIT = 10               # 每条记录最多保留 10 个历史密码
FREE_ATTEMPTS = 5                # 主密码可以连续输错 5 次
LOCKOUT_BASE = 30                # 之后每次错误等待 30s、60s、120s…
LOCKOUT_MAX = 15 * 60            # 最长等待 15 分钟
FONT = ("Microsoft YaHei UI", 10)
BOLD = ("Microsoft YaHei UI", 10, "bold")
AUTO_LABEL = "自动分类"
ALL_LABEL = "全部"
FAV_LABEL = "⭐ 收藏"

# ---------------------------------------------------------------- 自动分类
# 按顺序匹配，先匹配到的优先（例如“企业微信”先归到工作，“QQ邮箱”先归到邮箱）
CATEGORY_RULES = [
    ("邮箱", ["邮箱", "mail", "outlook", "163.com", "126.com", "yeah.net", "foxmail", "hotmail", "icloud"]),
    ("工作开发", ["企业微信", "钉钉", "dingtalk", "飞书", "feishu", "lark", "github", "gitlab", "gitee",
              "slack", "notion", "jira", "confluence", "aws", "azure", "阿里云", "aliyun", "腾讯云",
              "华为云", "服务器", "server", "vpn", "office", "microsoft", "公司", "工作", "oa"]),
    ("金融理财", ["银行", "bank", "支付宝", "alipay", "paypal", "证券", "股票", "基金", "信用卡", "理财",
              "招商", "工商", "建设", "农业", "icbc", "ccb", "cmb", "boc", "云闪付", "保险"]),
    ("购物", ["淘宝", "taobao", "天猫", "tmall", "京东", "jd.com", "拼多多", "pinduoduo", "闲鱼", "amazon",
            "亚马逊", "ebay", "唯品会", "得物", "苏宁", "shop", "购物", "商城"]),
    ("游戏", ["steam", "epic", "游戏", "game", "原神", "米哈游", "mihoyo", "hoyoverse", "暴雪", "blizzard",
            "battle.net", "战网", "nintendo", "任天堂", "playstation", "psn", "xbox", "wegame", "ubisoft",
            "ea.com", "riot", "王者", "lol"]),
    ("视频娱乐", ["bilibili", "b站", "哔哩", "youtube", "netflix", "爱奇艺", "iqiyi", "优酷", "youku",
              "腾讯视频", "芒果", "抖音", "douyin", "tiktok", "快手", "spotify", "网易云", "qq音乐",
              "音乐", "music", "disney", "直播", "斗鱼", "虎牙"]),
    ("社交", ["微信", "wechat", "weixin", "qq", "微博", "weibo", "小红书", "xiaohongshu", "知乎", "zhihu",
            "豆瓣", "douban", "facebook", "twitter", "x.com", "instagram", "telegram", "discord",
            "whatsapp", "line", "linkedin", "领英", "reddit", "贴吧"]),
    ("学习", ["学习", "网课", "课程", "学校", "大学", "教务", "知网", "cnki", ".edu", "coursera", "udemy",
            "duolingo", "多邻国", "慕课", "mooc", "考试", "图书馆"]),
    ("生活出行", ["美团", "饿了么", "大众点评", "滴滴", "高德", "百度地图", "12306", "携程", "ctrip",
              "去哪儿", "飞猪", "航空", "airbnb", "uber", "外卖", "水电", "燃气", "物业", "电信", "移动",
              "联通", "快递", "顺丰", "医院", "健康"]),
]
DEFAULT_CATEGORY = "其他"
BUILTIN_CATEGORIES = [c for c, _ in CATEGORY_RULES] + [DEFAULT_CATEGORY]


def auto_category(name, url=""):
    text = f"{name} {url}".lower()
    for cat, keywords in CATEGORY_RULES:
        for kw in keywords:
            kw = kw.lower()
            # 纯英文短词（如 qq、oa、lol）要求独立出现，避免误判
            if kw.isascii() and kw.isalpha() and len(kw) <= 3:
                if re.search(rf"(?<![a-z]){re.escape(kw)}(?![a-z])", text):
                    return cat
            elif kw in text:
                return cat
    return DEFAULT_CATEGORY


def new_entry(**kw):
    now = time.time()
    e = {"id": uuid.uuid4().hex, "name": "", "url": "", "username": "", "password": "",
         "category": DEFAULT_CATEGORY, "auto": True, "notes": "", "codes": "", "favorite": False,
         "history": [], "created": now, "updated": now}
    e.update(kw)
    return e


def fmt_time(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


# ---------------------------------------------------------------- 加密存储
def b64e(b):
    return base64.b64encode(b).decode("ascii")


def b64d(s):
    return base64.b64decode(s.encode("ascii"))


def derive_key(password, salt, iterations=PBKDF2_ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)


class Vault:
    def __init__(self, path):
        self.path = path
        self.key = None
        self.salt = None
        self.iterations = PBKDF2_ITERATIONS
        self.entries = []
        self.recovery = None       # 写在文件头：密保问题 + 用答案加密过的主密码
        self.recovery_key = None   # 由答案派生的密钥，保存在主密码加密的数据里，用于改主密码时重新封装

    def exists(self):
        return os.path.exists(self.path)

    def create(self, password, question=None, answer=None):
        self.salt = secrets.token_bytes(16)
        self.iterations = PBKDF2_ITERATIONS
        self.key = derive_key(password, self.salt, self.iterations)
        self.entries = []
        self.recovery = None
        self.recovery_key = None
        if question and answer:
            self.set_recovery(password, question, answer, save=False)
        self.save()

    # --- 密保问题
    @staticmethod
    def normalize_answer(answer):
        """答案不区分大小写，忽略所有空格"""
        return re.sub(r"\s+", "", answer or "").lower()

    def has_recovery(self):
        return bool(self.recovery and self.recovery_key)

    def set_recovery(self, password, question, answer, save=True):
        salt = secrets.token_bytes(16)
        self.recovery_key = derive_key(self.normalize_answer(answer), salt, PBKDF2_ITERATIONS)
        self.recovery = {"question": question, "salt": b64e(salt), "iterations": PBKDF2_ITERATIONS}
        self._wrap_master(password)
        if save:
            self.save()

    def _wrap_master(self, password):
        nonce = secrets.token_bytes(12)
        self.recovery["nonce"] = b64e(nonce)
        self.recovery["data"] = b64e(AESGCM(self.recovery_key).encrypt(
            nonce, password.encode("utf-8"), AAD_RECOVERY))

    def _read_header(self):
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def recovery_question(self):
        """不解锁也能读到密保问题（问题本身不是秘密）"""
        try:
            r = self._read_header().get("recovery") or {}
            return r.get("question") if r.get("data") else None
        except (OSError, ValueError):
            return None

    def recover(self, answer):
        """用密保答案解出主密码，答错返回 None"""
        r = self._read_header().get("recovery")
        if not r or not r.get("data"):
            return None
        key = derive_key(self.normalize_answer(answer), b64d(r["salt"]),
                         int(r.get("iterations", PBKDF2_ITERATIONS)))
        try:
            return AESGCM(key).decrypt(b64d(r["nonce"]), b64d(r["data"]), AAD_RECOVERY).decode("utf-8")
        except InvalidTag:
            return None

    def unlock(self, password):
        with open(self.path, "r", encoding="utf-8") as f:
            blob = json.load(f)
        salt = b64d(blob["salt"])
        iterations = int(blob.get("iterations", PBKDF2_ITERATIONS))
        key = derive_key(password, salt, iterations)
        try:
            plain = AESGCM(key).decrypt(b64d(blob["nonce"]), b64d(blob["data"]), AAD)
        except InvalidTag:
            return False
        self.salt, self.key, self.iterations = salt, key, iterations
        payload = json.loads(plain.decode("utf-8"))
        rk = payload.get("recovery_key")
        self.recovery_key = b64d(rk) if rk else None
        self.recovery = blob.get("recovery") if self.recovery_key else None
        entries = [new_entry(**e) for e in payload.get("entries", [])]
        for e in entries:
            if importer.looks_like_url(e["name"]):
                if not e["url"]:
                    e["url"] = e["name"]
                e["name"] = importer.name_from_url(e["name"])
                if e.get("auto", True):
                    e["category"] = auto_category(e["name"], e["url"])
        self.entries = entries
        return True

    def verify(self, password):
        return hmac.compare_digest(derive_key(password, self.salt, self.iterations), self.key)

    def change_password(self, new_password):
        self.salt = secrets.token_bytes(16)
        self.iterations = PBKDF2_ITERATIONS
        self.key = derive_key(new_password, self.salt, self.iterations)
        if self.has_recovery():  # 密保问题同步改为找回新主密码
            self._wrap_master(new_password)
        self.save()

    def _write(self, path):
        nonce = secrets.token_bytes(12)
        payload = {"entries": self.entries}
        if self.has_recovery():
            payload["recovery_key"] = b64e(self.recovery_key)
        plain = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        blob = {
            "version": 1,
            "kdf": "pbkdf2-sha256",
            "iterations": self.iterations,
            "salt": b64e(self.salt),
            "nonce": b64e(nonce),
            "data": b64e(AESGCM(self.key).encrypt(nonce, plain, AAD)),
        }
        if self.has_recovery():
            blob["recovery"] = self.recovery
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(blob, f)
        return tmp

    def save(self):
        tmp = self._write(self.path)
        if os.path.exists(self.path):
            shutil.copy2(self.path, self.path + ".bak")  # 保留上一版
        os.replace(tmp, self.path)

    def export_backup(self, path):
        """导出加密备份：用当前主密码加密，恢复时需要输入导出时的主密码"""
        os.replace(self._write(path), path)

    def merge(self, others):
        """合并另一个保险库的记录：相同记录保留较新的一份。返回 (新增, 更新)"""
        by_id = {e["id"]: e for e in self.entries}
        added = updated = 0
        for o in others:
            mine = by_id.get(o["id"])
            if mine is None:
                self.entries.append(o)
                added += 1
            elif o.get("updated", 0) > mine.get("updated", 0):
                mine.update(o)
                updated += 1
        return added, updated

    def lock(self):
        self.key = None
        self.entries = []
        self.recovery = None
        self.recovery_key = None


class Lockout:
    """连续输错主密码后要求等待，等待时间逐次翻倍。"""

    def __init__(self, path):
        self.path = path
        self.fails, self.until = 0, 0.0
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.fails, self.until = int(d.get("fails", 0)), float(d.get("until", 0))
        except (OSError, ValueError):
            pass

    def remaining(self):
        return max(0, int(self.until - time.time() + 0.999))

    def attempts_left(self):
        return max(0, FREE_ATTEMPTS - self.fails)

    def fail(self):
        self.fails += 1
        if self.fails >= FREE_ATTEMPTS:
            self.until = time.time() + min(LOCKOUT_MAX, LOCKOUT_BASE * 2 ** (self.fails - FREE_ATTEMPTS))
        self._save()

    def reset(self):
        self.fails, self.until = 0, 0.0
        try:
            os.remove(self.path)
        except OSError:
            pass

    def _save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump({"fails": self.fails, "until": self.until}, f)
        except OSError:
            pass


# ---------------------------------------------------------------- 主题（浅色 / 深色）
SETTINGS_PATH = os.path.join(APP_DIR, "settings.json")
THEME_MODES = [  # (值, 菜单文字)
    ("light", "☀ 浅色"),
    ("dark", "🌙 深色"),
    ("system", "🖥 跟随 Windows"),
    ("time", "🕖 按时间自动"),
]
PALETTES = {
    "light": {"bg": "#f3f4f6", "field": "#ffffff", "fg": "#1f2328", "muted": "#6b7280",
              "border": "#d0d7de", "btn": "#ffffff", "hover": "#e7eefb", "heading": "#eef1f5",
              "accent": "#2c7be5", "sel_fg": "#ffffff", "fav": "#fff6dc", "danger": "#c0392b"},
    "dark": {"bg": "#0f172a", "field": "#1a2438", "fg": "#e5e7eb", "muted": "#94a3b8",
             "border": "#334155", "btn": "#1e2a40", "hover": "#2a3a57", "heading": "#16213a",
             "accent": "#3b82f6", "sel_fg": "#ffffff", "fav": "#3a3220", "danger": "#f87171"},
}


SHORTCUT_NAME = "Password Manager" if IS_FROZEN else "Password Manager (Preview)"
AVATAR_COLORS = (
    "#3b82f6", "#8b5cf6", "#ec4899", "#ef4444", "#f97316",
    "#eab308", "#10b981", "#14b8a6", "#06b6d4", "#6366f1",
)
GENERIC_SUBDOMAINS = {
    "www", "m", "wap", "login", "passport", "auth", "account",
    "accounts", "id", "my", "sso", "mail", "store", "user",
}
CATEGORY_ICONS = {  # (Segoe Fluent / MDL2 图标码位, 背景色)
    ALL_LABEL: ("\uE8A9", "#3b82f6"),
    FAV_LABEL: ("\uE735", "#f59e0b"),
    "邮箱": ("\uE715", "#0ea5e9"),
    "工作开发": ("\uE821", "#6366f1"),
    "金融理财": ("\uE8C7", "#10b981"),
    "购物": ("\uE7BF", "#f97316"),
    "游戏": ("\uE7FC", "#8b5cf6"),
    "视频娱乐": ("\uE714", "#ec4899"),
    "社交": ("\uE8BD", "#14b8a6"),
    "学习": ("\uE82D", "#06b6d4"),
    "生活出行": ("\uE804", "#84cc16"),
    "其他": ("\uE7B8", "#64748b"),
}
CUSTOM_CAT_ICON = ("\uE8EC", "#0284c7")


def avatar_spec(name, url=""):
    """根据名称（或网址主域名）提取 (首字母/首字, 颜色)"""
    label = (name or "").strip() or importer.name_from_url(url)
    ch = ""
    for c in label:
        if c.isalnum() or "\u4e00" <= c <= "\u9fff":
            ch = c.upper()
            break
    ch = ch or "?"
    seed = (importer.name_from_url(url) or label or "?").lower().encode("utf-8")
    return ch, AVATAR_COLORS[zlib.crc32(seed) % len(AVATAR_COLORS)]


class IconFactory:
    """用 Pillow 绘制高清抗锯齿的分类图标和网站首字母头像，并缓存 PhotoImage"""

    def __init__(self):
        self._cache = {}
        self._fonts = {}

    def _font(self, candidates, px):
        key = (candidates, px)
        if key not in self._fonts:
            from PIL import ImageFont
            win_fonts = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
            loaded = None
            for name in candidates:
                fp = os.path.join(win_fonts, name)
                if os.path.exists(fp):
                    try:
                        loaded = ImageFont.truetype(fp, px)
                        break
                    except OSError:
                        pass
            self._fonts[key] = loaded or ImageFont.load_default()
        return self._fonts[key]

    def _badge(self, text, color, size, font_candidates, font_ratio=0.52, radius_ratio=0.28):
        key = ("badge", text, color, size, font_candidates, font_ratio, radius_ratio)
        if key in self._cache:
            return self._cache[key]
        try:
            from PIL import Image, ImageDraw, ImageTk
            s = size * 4
            im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
            draw = ImageDraw.Draw(im)
            draw.rounded_rectangle((0, 0, s - 1, s - 1), radius=int(s * radius_ratio), fill=color)
            font = self._font(font_candidates, max(8, int(s * font_ratio)))
            bb = draw.textbbox((0, 0), text, font=font)
            x = (s - (bb[2] - bb[0])) / 2 - bb[0]
            y = (s - (bb[3] - bb[1])) / 2 - bb[1]
            draw.text((x, y), text, fill="#ffffff", font=font)
            photo = ImageTk.PhotoImage(im.resize((size, size), Image.LANCZOS))
        except Exception:
            photo = None
        self._cache[key] = photo
        return photo

    def category_icon(self, cat, size=22):
        glyph, color = CATEGORY_ICONS.get(cat, CUSTOM_CAT_ICON)
        return self._badge(glyph, color, size, ("SegoeIcons.ttf", "segmdl2.ttf", "seguisym.ttf"),
                           font_ratio=0.54, radius_ratio=0.28)

    def entry_avatar(self, name, url="", size=24):
        ch, color = avatar_spec(name, url)
        ratio = 0.54 if ch.isascii() else 0.50
        return self._badge(ch, color, size, ("msyhbd.ttc", "msyh.ttc", "arialbd.ttf"),
                           font_ratio=ratio, radius_ratio=0.28)


def load_settings():
    s = {
        "theme": "system",
        "light_start": 7,
        "light_end": 19,
        "shortcut_prompted": False,
        "lock_on_minimize": True,
        "bridge_enabled": True,
        "bridge_token": "",
    }
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
            s.update(json.load(f))
    except (OSError, ValueError):
        pass
    if not s.get("bridge_token"):
        s["bridge_token"] = secrets.token_hex(24)
        save_settings(s)
    return s


def save_settings(s):
    try:
        with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def get_desktop_dir():
    """获取当前用户的桌面路径（兼容 OneDrive 重定向或自定义位置）"""
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x0010, None, 0, buf) == 0 and buf.value:
            return buf.value
    except Exception:
        pass
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            val, _ = winreg.QueryValueEx(k, "Desktop")
            if val:
                return os.path.expandvars(val)
    except OSError:
        pass
    return os.path.join(os.path.expanduser("~"), "Desktop")


def create_desktop_shortcut(desktop_dir=None):
    """在桌面创建名为 Password Manager 的快捷方式，使用工作区内的 icon.ico"""
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

        def __init__(self, d1, d2, d3, *d4):
            super().__init__(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))

    def vcall(ptr, idx, restype, *argtypes):
        vtbl = ctypes.cast(ptr.contents, ctypes.POINTER(ctypes.c_void_p))
        fn = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtbl[idx])
        return lambda *args: fn(ptr, *args)

    def check(hr):
        if hr < 0:
            raise ctypes.WinError(hr)

    desktop = desktop_dir or get_desktop_dir()
    lnk_path = os.path.join(desktop, f"{SHORTCUT_NAME}.lnk")
    icon_path = ICON_PATH if os.path.exists(ICON_PATH) else (sys.executable if IS_FROZEN else "")
    if IS_FROZEN:
        target, args = sys.executable, ""
    else:
        pw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        target = pw if os.path.exists(pw) else sys.executable
        args = f'"{os.path.abspath(__file__)}"'

    clsid_shell_link = GUID(0x00021401, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)
    iid_shell_link_w = GUID(0x000214F9, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)
    iid_persist_file = GUID(0x0000010B, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46)

    ole32 = ctypes.windll.ole32
    ole32.CoInitialize(None)
    sl = ctypes.POINTER(ctypes.c_void_p)()
    check(ole32.CoCreateInstance(ctypes.byref(clsid_shell_link), None, 1,
                                 ctypes.byref(iid_shell_link_w), ctypes.byref(sl)))
    try:
        check(vcall(sl, 20, ctypes.HRESULT, wintypes.LPCWSTR)(target))
        check(vcall(sl, 11, ctypes.HRESULT, wintypes.LPCWSTR)(args))
        check(vcall(sl, 9, ctypes.HRESULT, wintypes.LPCWSTR)(APP_DIR))
        check(vcall(sl, 7, ctypes.HRESULT, wintypes.LPCWSTR)("密码管理器"))
        if os.path.exists(icon_path):
            check(vcall(sl, 17, ctypes.HRESULT, wintypes.LPCWSTR, ctypes.c_int)(icon_path, 0))
        pf = ctypes.POINTER(ctypes.c_void_p)()
        check(vcall(sl, 0, ctypes.HRESULT, ctypes.POINTER(GUID),
                    ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))(ctypes.byref(iid_persist_file), ctypes.byref(pf)))
        try:
            check(vcall(pf, 6, ctypes.HRESULT, wintypes.LPCWSTR, wintypes.BOOL)(lnk_path, True))
        finally:
            vcall(pf, 2, wintypes.ULONG)()
    finally:
        vcall(sl, 2, wintypes.ULONG)()
    return lnk_path


def windows_is_dark():
    """读取 Windows 设置里的“应用模式”（浅色/深色）"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


class Theme:
    def __init__(self, app):
        self.app = app
        self.root = app.root
        self.settings = load_settings()
        self.style = ttk.Style(self.root)
        self.style.theme_use("clam")
        self.current = None
        self.mode_var = tk.StringVar(value=self.settings["theme"])

    @property
    def mode(self):
        return self.settings["theme"]

    def effective(self):
        m = self.mode
        if m == "system":
            return "dark" if windows_is_dark() else "light"
        if m == "time":
            h = time.localtime().tm_hour
            return "light" if self.settings["light_start"] <= h < self.settings["light_end"] else "dark"
        return m if m in PALETTES else "light"

    def describe(self):
        label = dict(THEME_MODES).get(self.mode, "")
        now = "深色" if self.current == "dark" else "浅色"
        if self.mode == "time":
            return f"{label}（{self.settings['light_start']}:00–{self.settings['light_end']}:00 浅色，现在是{now}）"
        if self.mode == "system":
            return f"{label}（现在是{now}）"
        return label

    def set_mode(self, mode):
        self.settings["theme"] = mode
        self.mode_var.set(mode)
        save_settings(self.settings)
        self.apply(force=True)

    def watch(self):
        """每 30 秒检查一次 Windows 设置 / 当前时间，变了就自动切换"""
        if self.mode in ("system", "time") and self.effective() != self.current:
            self.apply()
        self.root.after(30_000, self.watch)

    # --- 应用配色
    def apply(self, force=False):
        name = self.effective()
        if name == self.current and not force:
            return
        self.current = name
        p = PALETTES[name]
        st = self.style
        st.configure(".", background=p["bg"], foreground=p["fg"], fieldbackground=p["field"],
                     bordercolor=p["border"], lightcolor=p["bg"], darkcolor=p["bg"], troughcolor=p["bg"],
                     selectbackground=p["accent"], selectforeground=p["sel_fg"], insertcolor=p["fg"],
                     focuscolor=p["accent"], font=FONT)
        scale = max(1.0, self.root.winfo_fpixels("1i") / 96)
        row_h = int(34 * scale)
        st.configure("TFrame", background=p["bg"])
        st.configure("Border.TFrame", background=p["border"])
        st.configure("Card.TFrame", background=p["field"])
        st.configure("TLabel", background=p["bg"], foreground=p["fg"])
        st.configure("Muted.TLabel", foreground=p["muted"])
        st.configure("Danger.TLabel", foreground=p["danger"])
        st.configure("Accent.TLabel", foreground=p["accent"])
        st.configure("Card.TLabel", background=p["field"], foreground=p["fg"])
        st.configure("CardMuted.TLabel", background=p["field"], foreground=p["muted"])
        st.configure("CardAccent.TLabel", background=p["field"], foreground=p["accent"])
        st.configure("CardLink.TLabel", background=p["field"], foreground=p["accent"],
                     font=("Microsoft YaHei UI", 10, "underline"))
        st.configure("TSeparator", background=p["border"])
        st.configure("TButton", background=p["btn"], foreground=p["fg"], bordercolor=p["border"],
                     lightcolor=p["btn"], darkcolor=p["btn"], padding=(10, 4), focusthickness=0)
        st.map("TButton", background=[("disabled", p["bg"]), ("pressed", p["accent"]), ("active", p["hover"])],
               foreground=[("disabled", p["muted"]), ("pressed", p["sel_fg"])],
               bordercolor=[("active", p["accent"])])
        st.configure("Small.TButton", font=("Microsoft YaHei UI", 9), padding=(6, 2))
        st.configure("Eye.TButton", font=("Segoe MDL2 Assets", 11), padding=(6, 3), width=3)
        st.map("Eye.TButton", background=[("pressed", p["accent"]), ("active", p["hover"])],
               foreground=[("pressed", p["sel_fg"])])
        st.configure("Link.TLabel", background=p["bg"], foreground=p["accent"],
                     font=("Microsoft YaHei UI", 9, "underline"))
        st.configure("TEntry", fieldbackground=p["field"], foreground=p["fg"], insertcolor=p["fg"],
                     bordercolor=p["border"], lightcolor=p["field"], darkcolor=p["field"], padding=4)
        st.map("TEntry", bordercolor=[("focus", p["accent"])], lightcolor=[("focus", p["accent"])],
               fieldbackground=[("disabled", p["bg"])], foreground=[("disabled", p["muted"])])
        st.configure("TCombobox", fieldbackground=p["field"], background=p["btn"], foreground=p["fg"],
                     arrowcolor=p["fg"], bordercolor=p["border"], lightcolor=p["field"],
                     darkcolor=p["field"], padding=4)
        st.map("TCombobox", fieldbackground=[("readonly", p["field"])], bordercolor=[("focus", p["accent"])],
               background=[("active", p["hover"])])
        st.configure("TCheckbutton", background=p["bg"], foreground=p["fg"],
                     indicatorbackground=p["field"], indicatorforeground=p["accent"])
        st.map("TCheckbutton", background=[("active", p["bg"])],
               indicatorbackground=[("selected", p["field"]), ("active", p["hover"])])
        st.configure("Treeview", background=p["field"], fieldbackground=p["field"], foreground=p["fg"],
                     bordercolor=p["border"], lightcolor=p["field"], darkcolor=p["field"],
                     rowheight=int(28 * scale), font=FONT)
        st.map("Treeview", background=[("selected", p["accent"])], foreground=[("selected", p["sel_fg"])])
        st.configure("Treeview.Heading", background=p["heading"], foreground=p["fg"], font=BOLD,
                     bordercolor=p["border"], lightcolor=p["heading"], darkcolor=p["heading"], relief="flat")
        st.map("Treeview.Heading", background=[("active", p["hover"])])

        no_ind_layout = [
            ("Treeitem.padding", {"sticky": "nswe", "children": [
                ("Treeitem.image", {"side": "left", "sticky": ""}),
                ("Treeitem.text", {"side": "left", "sticky": ""}),
            ]})
        ]
        for sname, pad in [("AvatarTree.Treeview", (8, 0, 4, 0)), ("Sidebar.Treeview", (8, 0, 6, 0))]:
            st.layout(sname + ".Item", no_ind_layout)
            st.configure(sname + ".Item", padding=pad)
            st.configure(sname, background=p["field"], fieldbackground=p["field"], foreground=p["fg"],
                         bordercolor=p["border"], lightcolor=p["field"], darkcolor=p["field"],
                         rowheight=row_h, font=FONT, relief="flat", borderwidth=0)
            st.map(sname, background=[("selected", p["accent"])], foreground=[("selected", p["sel_fg"])])
        st.configure("AvatarTree.Treeview.Heading", background=p["heading"], foreground=p["fg"], font=BOLD,
                     bordercolor=p["border"], lightcolor=p["heading"], darkcolor=p["heading"], relief="flat")
        st.map("AvatarTree.Treeview.Heading", background=[("active", p["hover"])])
        st.configure("TScrollbar", background=p["btn"], troughcolor=p["bg"], arrowcolor=p["fg"],
                     bordercolor=p["border"], lightcolor=p["btn"], darkcolor=p["btn"])
        st.map("TScrollbar", background=[("active", p["hover"])])
        st.configure("TProgressbar", background=p["accent"], troughcolor=p["field"], bordercolor=p["border"])
        st.configure("TPanedwindow", background=p["bg"])
        st.configure("Sash", background=p["border"])

        # 之后新建的经典 tk 控件 / 下拉框列表 / 菜单
        for pattern, value in [("*Menu.background", p["field"]), ("*Menu.foreground", p["fg"]),
                               ("*Menu.activeBackground", p["accent"]), ("*Menu.activeForeground", p["sel_fg"]),
                               ("*TCombobox*Listbox.background", p["field"]),
                               ("*TCombobox*Listbox.foreground", p["fg"]),
                               ("*TCombobox*Listbox.selectBackground", p["accent"]),
                               ("*TCombobox*Listbox.selectForeground", p["sel_fg"])]:
            self.root.option_add(pattern, value)
        self.root.configure(bg=p["bg"])
        self.restyle(self.root)

    def restyle(self, widget):
        """给经典 tk 控件（列表框、文本框、菜单、弹窗）上色，并设置标题栏颜色"""
        p = PALETTES[self.current or "light"]
        if isinstance(widget, (tk.Tk, tk.Toplevel)):
            widget.configure(bg=p["bg"])
            self.titlebar(widget)
        for w in [widget] + self._descendants(widget):
            try:
                if isinstance(w, tk.Listbox):
                    w.configure(bg=p["field"], fg=p["fg"], selectbackground=p["accent"],
                                selectforeground=p["sel_fg"], relief="flat", borderwidth=0,
                                highlightthickness=1, highlightbackground=p["border"],
                                highlightcolor=p["accent"])
                elif isinstance(w, tk.Text):
                    sub = getattr(w, "_subtle", False)
                    w.configure(bg=p["bg"] if sub else p["field"], fg=p["muted"] if getattr(w, "_empty", False) else p["fg"],
                                insertbackground=p["fg"], selectbackground=p["accent"], selectforeground=p["sel_fg"],
                                relief="flat", borderwidth=4, highlightthickness=1,
                                highlightbackground=p["border"], highlightcolor=p["accent"])
                elif isinstance(w, tk.Menu):
                    w.configure(bg=p["field"], fg=p["fg"], activebackground=p["accent"],
                                activeforeground=p["sel_fg"], selectcolor=p["fg"])
                elif isinstance(w, tk.Toplevel) and w is not widget:
                    w.configure(bg=p["bg"])
                    self.titlebar(w)
                elif isinstance(w, ttk.Treeview):
                    w.tag_configure("fav", background=p["fav"], foreground=p["fg"])
            except tk.TclError:
                pass

    @staticmethod
    def _descendants(w):
        out = []
        for c in w.winfo_children():
            out.append(c)
            out.extend(Theme._descendants(c))
        return out

    def titlebar(self, win):
        """Windows 10/11 深色标题栏"""
        try:
            import ctypes
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id()) or win.winfo_id()
            val = ctypes.c_int(1 if self.current == "dark" else 0)
            for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE（新/旧版本号）
                if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val),
                                                              ctypes.sizeof(val)) == 0:
                    break
            if win.winfo_viewable():  # 让标题栏立即重绘
                win.attributes("-alpha", 0.99)
                win.after(10, lambda: win.winfo_exists() and win.attributes("-alpha", 1.0))
        except Exception:
            pass


# ---------------------------------------------------------------- 小眼睛：按住显示密码
EYE_GLYPH = "\uE890"  # Segoe MDL2 Assets 里的“眼睛”图标


def attach_eye(parent, entry, mask="•"):
    """创建一个小眼睛按钮：按住时显示 entry 里的明文，松开或移开就重新隐藏"""
    btn = ttk.Button(parent, text=EYE_GLYPH, style="Eye.TButton", takefocus=False)

    def reveal(_e=None):
        entry.config(show="")

    def hide(_e=None):
        entry.config(show=mask)

    btn.bind("<ButtonPress-1>", reveal, add="+")
    btn.bind("<ButtonRelease-1>", hide, add="+")
    btn.bind("<Leave>", hide, add="+")
    return btn


def password_row(parent, width=30, mask="•"):
    """一行：密码输入框 + 右侧小眼睛，返回 (容器, 输入框)"""
    row = ttk.Frame(parent)
    ent = ttk.Entry(row, show=mask, width=width, font=FONT)
    ent.pack(side="left", fill="x", expand=True)
    attach_eye(row, ent, mask).pack(side="left", padx=(4, 0), fill="y")
    return row, ent


# ---------------------------------------------------------------- 界面：登录
class LoginFrame(ttk.Frame):
    def __init__(self, app):
        super().__init__(app.root, padding=40)
        self.app = app
        self.is_new = not app.vault.exists()
        self.lockout = Lockout(LOCKOUT_PATH)

        ttk.Label(self, text="🔐 密码管理器", font=("Microsoft YaHei UI", 18, "bold")).pack(pady=(0, 16))
        ttk.Label(self, text="首次使用，请设置一个主密码" if self.is_new else "请输入主密码解锁",
                  font=FONT).pack(anchor="w")

        row, self.pw = password_row(self, width=32)
        row.pack(fill="x", pady=(6, 6))
        self.pw.focus_set()

        self.pw2 = self.question = self.answer = None
        if self.is_new:
            ttk.Label(self, text="再输入一次确认", font=FONT).pack(anchor="w")
            row2, self.pw2 = password_row(self, width=32)
            row2.pack(fill="x", pady=(6, 6))

            ttk.Separator(self, orient="horizontal").pack(fill="x", pady=(8, 8))
            ttk.Label(self, text="🛡 密保问题（忘记主密码时用来找回）", font=BOLD).pack(anchor="w")
            self.question = ttk.Combobox(self, values=SECURITY_QUESTIONS, font=FONT, width=32)
            self.question.set(SECURITY_QUESTIONS[0])
            self.question.pack(fill="x", pady=(6, 2))
            ttk.Label(self, text="可以从下拉列表选，也可以自己输入问题", style="Muted.TLabel",
                      font=("Microsoft YaHei UI", 9)).pack(anchor="w")
            ttk.Label(self, text="答案", font=FONT).pack(anchor="w", pady=(6, 0))
            row3, self.answer = password_row(self, width=32)
            row3.pack(fill="x", pady=(6, 2))
            ttk.Label(self, text="答案不区分大小写和空格，请选一个别人猜不到、自己不会忘的",
                      style="Muted.TLabel", font=("Microsoft YaHei UI", 9)).pack(anchor="w")
            ttk.Label(self, text="⚠ 主密码和密保答案都忘记的话，数据将无法找回！",
                      style="Danger.TLabel", font=FONT).pack(anchor="w", pady=(8, 0))
        else:
            link = ttk.Label(self, text="忘记密码？", style="Link.TLabel", cursor="hand2")
            link.pack(anchor="e")
            link.bind("<Button-1>", lambda e: RecoveryDialog(self.app, self))

        self.msg = ttk.Label(self, text="", style="Danger.TLabel", font=FONT)
        self.msg.pack(anchor="w", pady=(6, 0))
        self.btn = ttk.Button(self, text="创建" if self.is_new else "解锁", command=self.submit)
        self.btn.pack(fill="x", pady=(10, 0))
        for w in (self.pw, self.pw2, self.answer):
            if w is not None:
                w.bind("<Return>", lambda e: self.submit())
        self.tick()

    def tick(self):
        """输错太多次时倒计时"""
        if not self.winfo_exists():
            return
        left = self.lockout.remaining()
        if left > 0 and not self.is_new:
            self.btn.state(["disabled"])
            self.pw.state(["disabled"])
            self.msg.config(text=f"输错次数过多，请 {left} 秒后再试")
            self.after(1000, self.tick)
        elif self.btn.instate(["disabled"]):
            self.btn.state(["!disabled"])
            self.pw.state(["!disabled"])
            self.msg.config(text="")
            self.pw.focus_set()

    def submit(self, override_pw=None):
        """override_pw：通过密保问题找回的主密码，直接用它登录（不受输错等待限制）"""
        if self.btn.instate(["disabled"]) and override_pw is None:
            return
        pw = override_pw if override_pw is not None else self.pw.get()
        question = answer = None
        if self.is_new:
            if len(pw) < 6:
                self.msg.config(text="主密码至少 6 位")
                return
            if pw != self.pw2.get():
                self.msg.config(text="两次输入不一致")
                return
            question = self.question.get().strip()
            answer = self.answer.get()
            if not question:
                self.msg.config(text="请选择或填写一个密保问题")
                return
            if len(Vault.normalize_answer(answer)) < 2:
                self.msg.config(text="密保答案至少 2 个字")
                return
        self.msg.config(text="正在处理…")
        self.app.root.config(cursor="watch")
        self.app.root.update()
        try:
            if self.is_new:
                self.app.vault.create(pw, question, answer)
                ok = True
            else:
                ok = self.app.vault.unlock(pw)
        except Exception as e:  # 文件损坏等
            self.app.root.config(cursor="")
            messagebox.showerror("错误", f"无法读取数据文件：\n{e}")
            self.msg.config(text="")
            return
        finally:
            self.app.root.config(cursor="")
        if ok:
            self.lockout.reset()
            app = self.app
            app.show_main()
            # 老用户：还没设置密保问题就提醒一次
            if not app.vault.has_recovery() and not app.theme.settings.get("recovery_reminded"):
                app.root.after(300, lambda: app.remind_recovery(pw))
            return
        self.lockout.fail()
        self.pw.delete(0, "end")
        if self.lockout.remaining():
            self.tick()
        else:
            self.msg.config(text=f"主密码错误（再错 {self.lockout.attempts_left()} 次将暂时锁定）")


# ---------------------------------------------------------------- 界面：弹窗
class Dialog(tk.Toplevel):
    def __init__(self, app, title, parent=None):
        super().__init__(parent or app.root)
        self.app = app
        self.title(title)
        self.transient(parent or app.root)
        self.bind("<Escape>", lambda e: self.destroy())

    def show(self, focus=None):
        self.app.theme.restyle(self)
        self.app.center(self)
        if focus:
            focus.focus_set()
        self.grab_set()
        self.wait_window()


class EntryDialog(Dialog):
    """添加 / 编辑一条记录"""

    def __init__(self, app, entry=None, parent=None, title=None):
        super().__init__(app, title or ("编辑记录" if entry and entry.get("id") else "添加记录"), parent)
        self.entry = entry or {}
        self.result = None
        self.history = list(self.entry.get("history", []))
        self.resizable(False, False)

        f = ttk.Frame(self, padding=16)
        f.pack(fill="both", expand=True)
        e = self.entry

        def row(r, label):
            ttk.Label(f, text=label, font=FONT).grid(row=r, column=0, sticky="nw", pady=4, padx=(0, 8))

        def entry_field(r, label, key, width=40):
            row(r, label)
            w = ttk.Entry(f, width=width, font=FONT)
            w.insert(0, e.get(key, ""))
            w.grid(row=r, column=1, columnspan=2, sticky="ew", pady=2)
            return w

        self._name_manual = bool(e.get("name"))
        self.name = entry_field(0, "名称", "name")
        self.url = entry_field(1, "网址", "url")
        self.username = entry_field(2, "用户名", "username")

        row(3, "密码")
        self.password = ttk.Entry(f, width=30, font=FONT, show="•")
        self.password.insert(0, e.get("password", ""))
        self.password.grid(row=3, column=1, sticky="ew", pady=2)
        pw_tools = ttk.Frame(f)
        pw_tools.grid(row=3, column=2, sticky="w", padx=(6, 0))
        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(pw_tools, text="显示", variable=self.show_var,
                        command=lambda: self.password.config(show="" if self.show_var.get() else "•")
                        ).pack(side="left")
        self.hist_btn = ttk.Button(pw_tools, text="", command=self.open_history, width=9)
        self.hist_btn.pack(side="left", padx=(4, 0))
        self.update_hist_btn()

        row(4, "分类")
        self.category = ttk.Combobox(f, values=[AUTO_LABEL] + app.all_categories(), width=38, font=FONT)
        self.category.set(AUTO_LABEL if e.get("auto", True) else e.get("category", DEFAULT_CATEGORY))
        self.category.grid(row=4, column=1, columnspan=2, sticky="ew", pady=2)
        self.hint = ttk.Label(f, text="", style="Accent.TLabel", font=FONT)
        self.hint.grid(row=5, column=1, columnspan=2, sticky="w")

        self.fav_var = tk.BooleanVar(value=e.get("favorite", False))
        ttk.Checkbutton(f, text="⭐ 收藏（置顶显示）", variable=self.fav_var).grid(
            row=6, column=1, columnspan=2, sticky="w", pady=2)

        row(7, "备注")
        self.notes = tk.Text(f, width=40, height=3, font=FONT, relief="solid", borderwidth=1)
        self.notes.insert("1.0", e.get("notes", ""))
        self.notes.grid(row=7, column=1, columnspan=2, sticky="ew", pady=4)

        row(8, "两步验证\n备用码")
        self.codes = tk.Text(f, width=40, height=4, font=("Consolas", 10), relief="solid", borderwidth=1)
        self.codes.insert("1.0", e.get("codes", ""))
        self.codes.grid(row=8, column=1, columnspan=2, sticky="ew", pady=4)
        ttk.Label(f, text="网站给的恢复码/备用码，手机丢了时用来登录。每行一个。",
                  style="Muted.TLabel", font=FONT).grid(row=9, column=1, columnspan=2, sticky="w")

        btns = ttk.Frame(f)
        btns.grid(row=10, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right")
        ttk.Button(btns, text="保存", command=self.save).pack(side="right", padx=6)

        self.name.bind("<KeyRelease>", self.on_name_key)
        self.url.bind("<KeyRelease>", self.on_url_key)
        self.category.bind("<<ComboboxSelected>>", lambda ev: self.update_hint())
        self.category.bind("<KeyRelease>", lambda ev: self.update_hint())
        self.update_hint()
        self.show(self.name)

    def on_name_key(self, _ev=None):
        self._name_manual = bool(self.name.get().strip())
        self.update_hint()

    def on_url_key(self, _ev=None):
        if not self._name_manual:
            derived = importer.name_from_url(self.url.get().strip())
            self.name.delete(0, "end")
            if derived:
                self.name.insert(0, derived)
        self.update_hint()

    def update_hint(self):
        if self.category.get().strip() in ("", AUTO_LABEL):
            self.hint.config(text=f"自动识别为：{auto_category(self.name.get(), self.url.get())}"
                                  "（也可以直接输入新的分类名）")
        else:
            self.hint.config(text="")

    def update_hist_btn(self):
        n = len(self.history)
        self.hist_btn.config(text=f"历史({n})")
        self.hist_btn.state(["!disabled"] if n else ["disabled"])

    def open_history(self):
        HistoryDialog(self.app, self)

    def save(self):
        url = self.url.get().strip()
        name = self.name.get().strip() or importer.name_from_url(url)
        if not name:
            messagebox.showwarning("提示", "请填写名称或网址", parent=self)
            return
        cat = self.category.get().strip()
        is_auto = cat in ("", AUTO_LABEL)
        new_pw = self.password.get()
        old_pw = self.entry.get("password", "")
        history = self.history
        if self.entry.get("id") and old_pw and new_pw != old_pw:
            # 密码变了：把旧密码记入历史
            history = [{"password": old_pw, "changed": time.time()}] + \
                      [h for h in history if h["password"] != new_pw]
            history = history[:HISTORY_LIMIT]
        self.result = new_entry(
            id=self.entry.get("id") or uuid.uuid4().hex,
            name=name, url=url,
            username=self.username.get().strip(), password=new_pw,
            category=auto_category(name, url) if is_auto else cat, auto=is_auto,
            notes=self.notes.get("1.0", "end").strip(), codes=self.codes.get("1.0", "end").strip(),
            favorite=self.fav_var.get(), history=history,
            created=self.entry.get("created") or time.time(), updated=time.time(),
        )
        self.destroy()


class HistoryDialog(Dialog):
    """查看某条记录的历史密码，可复制或恢复（支持从编辑弹窗或详情面板打开）"""

    def __init__(self, app, source, on_restore=None):
        parent = source if isinstance(source, tk.Toplevel) else app.root
        super().__init__(app, "历史密码", parent)
        self.ed = source if isinstance(source, EntryDialog) else None
        self.history = self.ed.history if self.ed else list(source.get("history", []))
        self.on_restore = on_restore
        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="修改密码时，旧密码会自动保存在这里（最多 10 个）", font=FONT,
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 6))
        self.tree = ttk.Treeview(f, columns=("time", "pw"), show="headings", height=8, selectmode="browse")
        self.tree.heading("time", text="被替换的时间")
        self.tree.heading("pw", text="旧密码")
        self.tree.column("time", width=150)
        self.tree.column("pw", width=240)
        self.tree.pack(fill="both", expand=True)
        self.show_var = tk.BooleanVar(value=False)
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Checkbutton(bar, text="显示密码", variable=self.show_var, command=self.fill).pack(side="left")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")
        if self.ed or self.on_restore:
            ttk.Button(bar, text="恢复为当前密码", command=self.restore).pack(side="right", padx=4)
        ttk.Button(bar, text="复制", command=self.copy).pack(side="right")
        self.fill()
        self.show()

    def fill(self):
        self.tree.delete(*self.tree.get_children())
        for i, h in enumerate(self.history):
            pw = h["password"] if self.show_var.get() else "•" * min(len(h["password"]), 12)
            self.tree.insert("", "end", iid=str(i), values=(fmt_time(h["changed"]), pw))

    def pick(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择一条", parent=self)
            return None
        return self.history[int(sel[0])]

    def copy(self):
        h = self.pick()
        if h:
            self.app.copy(h["password"], secret=True)

    def restore(self):
        h = self.pick()
        if not h:
            return
        if self.ed:
            self.ed.password.delete(0, "end")
            self.ed.password.insert(0, h["password"])
            self.destroy()
        elif self.on_restore:
            if messagebox.askyesno("确认恢复", "要将这个历史密码恢复为当前密码吗？", parent=self):
                self.on_restore(h["password"])
                self.destroy()


class ChangePasswordDialog(Dialog):
    def __init__(self, app):
        super().__init__(app, "修改主密码")
        self.resizable(False, False)
        f = ttk.Frame(self, padding=16)
        f.pack()
        self.fields = []
        for i, label in enumerate(["当前主密码", "新主密码", "确认新主密码"]):
            ttk.Label(f, text=label, font=FONT).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 8))
            row, ent = password_row(f, width=28)
            row.grid(row=i, column=1, pady=4, sticky="ew")
            self.fields.append(ent)
        ttk.Button(f, text="确定", command=self.submit).grid(row=3, column=1, sticky="e", pady=(10, 0))
        self.bind("<Return>", lambda e: self.submit())
        self.show(self.fields[0])

    def submit(self):
        old, new, new2 = (e.get() for e in self.fields)
        if not self.app.vault.verify(old):
            messagebox.showerror("错误", "当前主密码不正确", parent=self)
            return
        if len(new) < 6:
            messagebox.showwarning("提示", "新主密码至少 6 位", parent=self)
            return
        if new != new2:
            messagebox.showwarning("提示", "两次输入的新密码不一致", parent=self)
            return
        self.app.vault.change_password(new)
        extra = "\n\n密保问题已同步更新，忘记时会找回这个新主密码。" if self.app.vault.has_recovery() else ""
        messagebox.showinfo("完成", "主密码已修改。" + extra +
                            "\n\n注意：以前导出的备份仍然需要用旧主密码恢复。", parent=self)
        self.destroy()


class SecurityQuestionDialog(Dialog):
    """设置 / 修改密保问题。password 已知（刚登录时）就不再要求输入主密码"""

    def __init__(self, app, password=None):
        super().__init__(app, "设置密保问题")
        self.resizable(False, False)
        self.password = password
        self.done = False
        f = ttk.Frame(self, padding=16)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="忘记主密码时，回答正确就能找回主密码。", style="Muted.TLabel",
                  font=FONT).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        r = 1
        self.cur = None
        if password is None:
            ttk.Label(f, text="当前主密码", font=FONT).grid(row=r, column=0, sticky="w", pady=4, padx=(0, 8))
            row, self.cur = password_row(f, width=30)
            row.grid(row=r, column=1, sticky="ew", pady=4)
            r += 1
        ttk.Label(f, text="密保问题", font=FONT).grid(row=r, column=0, sticky="w", pady=4, padx=(0, 8))
        self.question = ttk.Combobox(f, values=SECURITY_QUESTIONS, font=FONT, width=32)
        old_q = (app.vault.recovery or {}).get("question")
        self.question.set(old_q or SECURITY_QUESTIONS[0])
        self.question.grid(row=r, column=1, sticky="ew", pady=4)
        r += 1
        ttk.Label(f, text="答案", font=FONT).grid(row=r, column=0, sticky="w", pady=4, padx=(0, 8))
        row, self.answer = password_row(f, width=30)
        row.grid(row=r, column=1, sticky="ew", pady=4)
        r += 1
        ttk.Label(f, text="确认答案", font=FONT).grid(row=r, column=0, sticky="w", pady=4, padx=(0, 8))
        row, self.answer2 = password_row(f, width=30)
        row.grid(row=r, column=1, sticky="ew", pady=4)
        r += 1
        ttk.Label(f, text="答案不区分大小写和空格", style="Muted.TLabel",
                  font=("Microsoft YaHei UI", 9)).grid(row=r, column=1, sticky="w")
        r += 1
        btns = ttk.Frame(f)
        btns.grid(row=r, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right")
        ttk.Button(btns, text="保存", command=self.submit).pack(side="right", padx=6)
        self.bind("<Return>", lambda e: self.submit())
        self.show(self.cur or self.answer)

    def submit(self):
        pw = self.password
        if pw is None:
            pw = self.cur.get()
            if not self.app.vault.verify(pw):
                messagebox.showerror("错误", "当前主密码不正确", parent=self)
                return
        q = self.question.get().strip()
        a = self.answer.get()
        if not q:
            messagebox.showwarning("提示", "请选择或填写一个密保问题", parent=self)
            return
        if len(Vault.normalize_answer(a)) < 2:
            messagebox.showwarning("提示", "密保答案至少 2 个字", parent=self)
            return
        if Vault.normalize_answer(a) != Vault.normalize_answer(self.answer2.get()):
            messagebox.showwarning("提示", "两次输入的答案不一致", parent=self)
            return
        self.app.vault.set_recovery(pw, q, a)
        self.done = True
        messagebox.showinfo("完成", "密保问题已设置。\n忘记主密码时，在登录界面点「忘记密码？」即可找回。",
                            parent=self)
        self.destroy()


class RecoveryDialog(Dialog):
    """登录界面的「忘记密码？」：回答密保问题找回主密码"""

    def __init__(self, app, login_frame):
        question = app.vault.recovery_question()
        if not question:
            messagebox.showinfo("无法找回", "这个密码库还没有设置密保问题，无法找回主密码。\n\n"
                                        "如果有以前导出的备份，也可以试试用当时的主密码恢复。",
                                parent=app.root)
            return
        super().__init__(app, "找回主密码")
        self.resizable(False, False)
        self.login = login_frame
        self.lockout = Lockout(RECOVERY_LOCKOUT_PATH)
        self.recovered = None

        f = ttk.Frame(self, padding=18)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="🛡 回答密保问题", font=BOLD).pack(anchor="w")
        ttk.Label(f, text=question, font=("Microsoft YaHei UI", 11), wraplength=380,
                  style="Accent.TLabel").pack(anchor="w", pady=(8, 8))
        row, self.answer = password_row(f, width=32)
        row.pack(fill="x")
        self.answer.bind("<Return>", lambda e: self.check())
        self.msg = ttk.Label(f, text="", style="Danger.TLabel", font=FONT)
        self.msg.pack(anchor="w", pady=(6, 0))
        self.check_btn = ttk.Button(f, text="找回主密码", command=self.check)
        self.check_btn.pack(fill="x", pady=(8, 0))

        # 找回成功后显示的区域
        self.result_box = ttk.Frame(f)
        ttk.Separator(self.result_box, orient="horizontal").pack(fill="x", pady=(12, 8))
        ttk.Label(self.result_box, text="✅ 回答正确，你的主密码是（按住小眼睛查看）：",
                  font=FONT).pack(anchor="w")
        prow, self.pw_view = password_row(self.result_box, width=32)
        prow.pack(fill="x", pady=(6, 6))
        acts = ttk.Frame(self.result_box)
        acts.pack(fill="x")
        ttk.Button(acts, text="复制", command=self.copy_pw).pack(side="left")
        ttk.Button(acts, text="用此密码登录", command=self.login_with).pack(side="right")
        ttk.Label(self.result_box, text="建议登录后到「更多 → 修改主密码」换一个更好记的。",
                  style="Muted.TLabel", font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(8, 0))

        self.tick()
        self.show(self.answer)

    def tick(self):
        if not self.winfo_exists() or self.recovered:
            return
        left = self.lockout.remaining()
        if left > 0:
            self.check_btn.state(["disabled"])
            self.answer.state(["disabled"])
            self.msg.config(text=f"答错次数过多，请 {left} 秒后再试")
            self.after(1000, self.tick)
        elif self.check_btn.instate(["disabled"]):
            self.check_btn.state(["!disabled"])
            self.answer.state(["!disabled"])
            self.msg.config(text="")
            self.answer.focus_set()

    def check(self):
        if self.check_btn.instate(["disabled"]) or self.recovered:
            return
        self.config(cursor="watch")
        self.update()
        try:
            pw = self.app.vault.recover(self.answer.get())
        except Exception as ex:
            pw = None
            messagebox.showerror("错误", f"无法读取数据文件：\n{ex}", parent=self)
        finally:
            self.config(cursor="")
        if pw is None:
            self.lockout.fail()
            self.answer.delete(0, "end")
            if self.lockout.remaining():
                self.tick()
            else:
                self.msg.config(text=f"答案不正确（再错 {self.lockout.attempts_left()} 次将暂时锁定）")
            return
        self.lockout.reset()
        self.recovered = pw
        self.msg.config(text="")
        self.answer.state(["disabled"])
        self.check_btn.pack_forget()
        self.pw_view.insert(0, pw)
        self.pw_view.state(["readonly"])
        self.result_box.pack(fill="x")
        self.app.theme.restyle(self)

    def copy_pw(self):
        if self.recovered:
            self.app.copy(self.recovered, secret=True)
            messagebox.showinfo("已复制", f"主密码已复制，{CLIPBOARD_CLEAR_MS // 1000} 秒后自动清空剪贴板。",
                                parent=self)

    def login_with(self):
        pw = self.recovered
        login = self.login
        self.destroy()
        if pw and login.winfo_exists():
            login.submit(override_pw=pw)


class BrowserExtensionDialog(Dialog):
    """浏览器插件安装指引与配对码管理"""

    def __init__(self, app):
        super().__init__(app, "浏览器插件连接")
        self.resizable(False, False)
        f = ttk.Frame(self, padding=18)
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="🧩 Chrome / Edge 浏览器插件联动", font=("Microsoft YaHei UI", 12, "bold")).pack(anchor="w")
        self.status_lbl = ttk.Label(f, text="", font=FONT)
        self.status_lbl.pack(anchor="w", pady=(4, 8))

        self.enable_var = tk.BooleanVar(value=app.theme.settings.get("bridge_enabled", True))
        ttk.Checkbutton(
            f, text="启用浏览器插件连接（仅限 127.0.0.1 本机内部通信，绝不联网）",
            variable=self.enable_var, command=self.on_toggle
        ).pack(anchor="w", pady=(0, 10))

        ttk.Separator(f, orient="horizontal").pack(fill="x", pady=(0, 10))

        # 1. 插件文件夹
        ttk.Label(f, text="① 插件文件夹位置：", font=BOLD).pack(anchor="w")
        ext_dir = app.extension_dir()
        dir_row = ttk.Frame(f)
        dir_row.pack(fill="x", pady=(4, 10))
        dir_ent = ttk.Entry(dir_row, font=FONT, width=44)
        dir_ent.insert(0, ext_dir)
        dir_ent.state(["readonly"])
        dir_ent.pack(side="left", fill="x", expand=True)
        ttk.Button(dir_row, text="复制路径", command=lambda: app.copy(ext_dir)).pack(side="left", padx=(6, 0))
        ttk.Button(dir_row, text="📂 打开文件夹", command=lambda: self.open_dir(ext_dir)).pack(side="left", padx=(6, 0))

        # 2. 配对码
        ttk.Label(f, text="② 插件专属配对码（按住小眼睛可查看）：", font=BOLD).pack(anchor="w")
        tok_row = ttk.Frame(f)
        tok_row.pack(fill="x", pady=(4, 10))
        pw_box, self.tok_ent = password_row(tok_row, width=32)
        pw_box.pack(side="left", fill="x", expand=True)
        self._load_token()
        ttk.Button(tok_row, text="📋 复制配对码", command=self.copy_token).pack(side="left", padx=(6, 0))
        ttk.Button(tok_row, text="重置", command=self.reset_token).pack(side="left", padx=(6, 0))

        # 3. 安装步骤说明
        ttk.Separator(f, orient="horizontal").pack(fill="x", pady=(2, 10))
        guide = (
            "首次安装只需 3 步（Chrome / Edge 通用）：\n"
            "  1. 浏览器地址栏输入 chrome://extensions（Edge 输入 edge://extensions），打开右上角「开发者模式」\n"
            "  2. 点击「加载已解压的扩展程序」，选择上面的 browser_extension 文件夹\n"
            "  3. 点击浏览器右上角的插件图标，粘贴上面的「配对码」完成绑定，之后登录网页就会自动提示保存！"
        )
        ttk.Label(f, text=guide, style="Muted.TLabel", font=("Microsoft YaHei UI", 9),
                  justify="left").pack(anchor="w")

        ttk.Button(f, text="关闭", command=self.destroy).pack(anchor="e", pady=(12, 0))
        self.refresh_status()
        self.show()

    def _load_token(self):
        self.tok_ent.state(["!readonly"])
        self.tok_ent.delete(0, "end")
        self.tok_ent.insert(0, self.app.theme.settings.get("bridge_token", ""))
        self.tok_ent.state(["readonly"])

    def refresh_status(self):
        enabled = self.app.theme.settings.get("bridge_enabled", True)
        if not enabled:
            self.status_lbl.config(text="⚪ 状态：已关闭浏览器插件连接", style="Muted.TLabel")
        elif self.app.bridge.running:
            self.status_lbl.config(
                text=f"🟢 状态：本地加密通道运行中（127.0.0.1:{bridge.BRIDGE_PORT}）",
                style="Accent.TLabel",
            )
        else:
            err = self.app.bridge.last_error or "端口被占用"
            self.status_lbl.config(text=f"🔴 状态：启动失败（{err}）", style="Danger.TLabel")

    def on_toggle(self):
        val = bool(self.enable_var.get())
        self.app.set_bridge_enabled(val)
        self.refresh_status()

    def copy_token(self):
        self.app.copy(self.app.theme.settings.get("bridge_token", ""), secret=True)
        messagebox.showinfo("已复制", "配对码已复制，请点击浏览器右上角插件图标粘贴绑定。", parent=self)

    def reset_token(self):
        if not messagebox.askyesno("重置配对码", "重置后，已在浏览器绑定的插件需要重新粘贴新配对码，确定吗？",
                                   parent=self):
            return
        self.app.theme.settings["bridge_token"] = secrets.token_hex(24)
        save_settings(self.app.theme.settings)
        self._load_token()

    def open_dir(self, path):
        if os.path.isdir(path):
            os.startfile(path)
        else:
            messagebox.showwarning("未找到文件夹", f"未找到插件目录：\n{path}", parent=self)


class ImportDialog(Dialog):
    """识别结果预览：可修改识别文字、重新解析、逐条编辑后再导入"""

    def __init__(self, app, text, source_desc, from_ocr=False):
        super().__init__(app, f"识别导入 - {source_desc}")
        self.result = None
        s = max(1.0, app.root.winfo_fpixels("1i") / 96)
        w = min(int(1180 * s), int(app.root.winfo_screenwidth() * 0.86))
        h = min(int(680 * s), int(app.root.winfo_screenheight() * 0.82))
        self.geometry(f"{w}x{h}")
        self.minsize(int(780 * s), int(440 * s))
        existing = {(e["name"].lower(), e["username"].lower()) for e in app.vault.entries}
        self.existing = existing

        # 先固定底部操作栏，保证任何分辨率/窗口大小下都能第一时间看到“导入”按钮
        bottom = ttk.Frame(self, padding=10)
        bottom.pack(side="bottom", fill="x")
        tip = "⚠ 截图识别可能认错相似字符（如 l/1/I、O/0、S/5），导入前请务必核对密码！" if from_ocr \
            else "提示：标为“已存在”的记录默认不勾选，避免重复。"
        ttk.Label(bottom, text=tip, style="Danger.TLabel" if from_ocr else "Muted.TLabel", font=FONT).pack(side="left")
        ttk.Button(bottom, text="取消", command=self.destroy).pack(side="right")
        self.ok_btn = ttk.Button(bottom, text="导入", command=self.do_import)
        self.ok_btn.pack(side="right", padx=6)

        pan = ttk.PanedWindow(self, orient="horizontal")
        pan.pack(side="top", fill="both", expand=True, padx=10, pady=(10, 0))

        # 左：原始文字
        left = ttk.Frame(pan)
        pan.add(left, weight=1)
        ttk.Label(left, text="识别到的文字（可以直接修改）", font=BOLD).pack(anchor="w")
        ttk.Button(left, text="🔄 按修改后的文字重新解析", command=self.reparse).pack(side="bottom", fill="x")
        self.text = tk.Text(left, width=34, height=12, font=("Microsoft YaHei UI", 10), relief="solid",
                            borderwidth=1, undo=True, wrap="none")
        self.text.insert("1.0", text)
        self.text.pack(side="top", fill="both", expand=True, pady=4)

        # 右：解析结果
        right = ttk.Frame(pan)
        pan.add(right, weight=2)
        ttk.Label(right, text="解析结果（点 ☑ 列勾选/取消，双击某行可修改）", font=BOLD).pack(anchor="w")

        tools = ttk.Frame(right)
        tools.pack(side="bottom", fill="x")
        ttk.Button(tools, text="全选", command=lambda: self.set_all(True)).pack(side="left")
        ttk.Button(tools, text="全不选", command=lambda: self.set_all(False)).pack(side="left", padx=4)
        ttk.Button(tools, text="删除此行", command=self.remove_row).pack(side="left")
        self.show_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(tools, text="显示密码", variable=self.show_var, command=self.fill).pack(side="left", padx=10)

        cols = ("sel", "name", "username", "password", "url", "category", "status")
        tf = ttk.Frame(right)
        tf.pack(side="top", fill="both", expand=True, pady=4)
        self.tree = ttk.Treeview(tf, columns=cols, show="headings", height=10, selectmode="browse")
        for c, label, cw in [("sel", "☑", int(42 * s)), ("name", "名称", int(125 * s)),
                             ("username", "用户名", int(150 * s)), ("password", "密码", int(125 * s)),
                             ("url", "网址", int(165 * s)), ("category", "分类", int(80 * s)),
                             ("status", "状态", int(68 * s))]:
            self.tree.heading(c, text=label)
            self.tree.column(c, width=cw, anchor="center" if c in ("sel", "status") else "w",
                             stretch=c not in ("sel", "status"))
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        self.tree.bind("<Button-1>", self.on_click)
        self.tree.bind("<Double-1>", self.on_double)
        self.tree.bind("<space>", lambda e: self.toggle(self.tree.focus()))
        self.tree.bind("<Delete>", lambda e: self.remove_row())

        self.rows = []  # [{"entry": dict, "sel": bool}]
        self.reparse()
        self.show()

    def reparse(self):
        self.rows = []
        for c in importer.parse_text(self.text.get("1.0", "end")):
            cat = c.pop("category", "")
            e = new_entry(**c, category=cat or auto_category(c["name"], c["url"]), auto=not cat)
            dup = (e["name"].lower(), e["username"].lower()) in self.existing
            self.rows.append({"entry": e, "sel": not dup, "dup": dup})
        self.fill()

    def fill(self):
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(self.rows):
            e = r["entry"]
            pw = e["password"] if self.show_var.get() else "•" * min(len(e["password"]), 10)
            self.tree.insert("", "end", iid=str(i), values=(
                "☑" if r["sel"] else "☐", e["name"], e["username"], pw, e["url"], e["category"],
                "已存在" if r["dup"] else "新"))
        n = sum(r["sel"] for r in self.rows)
        self.ok_btn.config(text=f"导入选中的 {n} 条")
        self.ok_btn.state(["!disabled"] if n else ["disabled"])

    def toggle(self, iid):
        if iid:
            r = self.rows[int(iid)]
            r["sel"] = not r["sel"]
            self.fill()
            self.tree.selection_set(iid)
            self.tree.focus(iid)

    def set_all(self, v):
        for r in self.rows:
            r["sel"] = v
        self.fill()

    def remove_row(self):
        sel = self.tree.selection()
        if sel:
            del self.rows[int(sel[0])]
            self.fill()

    def on_click(self, event):
        if self.tree.identify_column(event.x) == "#1" and self.tree.identify_region(event.x, event.y) == "cell":
            self.toggle(self.tree.identify_row(event.y))
            return "break"

    def on_double(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid or self.tree.identify_column(event.x) == "#1":
            return
        r = self.rows[int(iid)]
        tmp = dict(r["entry"], id="")  # 无 id => 按“新记录”编辑
        d = EntryDialog(self.app, tmp, parent=self, title="修改识别结果")
        if d.result:
            r["entry"] = d.result
            r["dup"] = (d.result["name"].lower(), d.result["username"].lower()) in self.existing
            r["sel"] = True
            self.fill()

    def do_import(self):
        self.result = [r["entry"] for r in self.rows if r["sel"]]
        self.destroy()


class BusyDialog(tk.Toplevel):
    """后台任务运行时的“请稍候”小窗口"""

    def __init__(self, app, text):
        super().__init__(app.root)
        self.title("请稍候")
        self.transient(app.root)
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", lambda: None)
        f = ttk.Frame(self, padding=20)
        f.pack()
        ttk.Label(f, text=text, font=FONT).pack(pady=(0, 10))
        bar = ttk.Progressbar(f, mode="indeterminate", length=260)
        bar.pack()
        bar.start(12)
        app.theme.restyle(self)
        app.center(self)
        self.grab_set()


# ---------------------------------------------------------------- 界面：右侧详情面板 & 主窗口
class DetailPanel(ttk.Frame):
    """右侧详情面板：选中记录后直接查看完整信息、显示/复制密码和备用码、打开网址"""

    def __init__(self, parent, main_frame, width=330):
        super().__init__(parent, style="Border.TFrame", padding=1, width=width)
        self.pack_propagate(False)
        self.mf = main_frame
        self.app = main_frame.app
        self.entry = None
        self._entry_id = None
        self.pw_shown = False
        self.codes_shown = False
        scale = max(1.0, self.app.root.winfo_fpixels("1i") / 96)
        self.avatar_size = int(44 * scale)

        self.card = ttk.Frame(self, style="Card.TFrame", padding=14)
        self.card.pack(fill="both", expand=True)

        # 未选中时的占位页
        self.empty_view = ttk.Frame(self.card, style="Card.TFrame")
        ttk.Label(self.empty_view, text="👈 选择一条记录查看详情", style="CardMuted.TLabel",
                  font=("Microsoft YaHei UI", 11), justify="center").pack(expand=True)

        # 详情内容页
        self.content = ttk.Frame(self.card, style="Card.TFrame")

        # 顶部：大号网站首字母头像 + 名称 + 分类 + 收藏按钮
        hdr = ttk.Frame(self.content, style="Card.TFrame")
        hdr.pack(fill="x")
        self.avatar_lbl = ttk.Label(hdr, style="Card.TLabel")
        self.avatar_lbl.pack(side="left", padx=(0, 10))
        title_box = ttk.Frame(hdr, style="Card.TFrame")
        title_box.pack(side="left", fill="x", expand=True)
        self.title_lbl = ttk.Label(title_box, style="Card.TLabel", font=("Microsoft YaHei UI", 13, "bold"),
                                   wraplength=int(180 * scale))
        self.title_lbl.pack(anchor="w")
        self.sub_lbl = ttk.Label(title_box, style="CardMuted.TLabel", font=("Microsoft YaHei UI", 9))
        self.sub_lbl.pack(anchor="w", pady=(2, 0))
        self.fav_btn = ttk.Button(hdr, text="☆", style="Small.TButton", width=3,
                                  command=self.mf.toggle_favorite)
        self.fav_btn.pack(side="right", anchor="n")

        ttk.Separator(self.content, orient="horizontal").pack(fill="x", pady=10)

        # 字段行构造器
        self.user_val, (self.user_copy_btn,) = self._field_row("用户名", [("复制", self.mf.copy_username)])
        self.pw_val, (self.pw_show_btn, self.pw_copy_btn) = self._field_row(
            "密码", [("显示", self.toggle_pw), ("复制", self.mf.copy_password)], mono=True)
        self.url_val, (self.url_open_btn, self.url_copy_btn) = self._field_row(
            "网址（点击可直接打开）", [("打开 ↗", self.open_url), ("复制", self.copy_url)])
        self.url_val.bind("<Button-1>", lambda e: self.open_url())

        # 两步验证备用码
        codes_hdr = ttk.Frame(self.content, style="Card.TFrame")
        codes_hdr.pack(fill="x", pady=(6, 2))
        ttk.Label(codes_hdr, text="两步验证备用码", style="CardMuted.TLabel",
                  font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.codes_copy_btn = ttk.Button(codes_hdr, text="复制", style="Small.TButton",
                                         command=self.mf.copy_codes)
        self.codes_copy_btn.pack(side="right")
        self.codes_show_btn = ttk.Button(codes_hdr, text="显示", style="Small.TButton",
                                         command=self.toggle_codes)
        self.codes_show_btn.pack(side="right", padx=4)
        self.codes_box = tk.Text(self.content, height=3, font=("Consolas", 10), wrap="word", state="disabled")
        self.codes_box._subtle = True
        self.codes_box.pack(fill="x", pady=(0, 6))

        # 备注
        ttk.Label(self.content, text="备注", style="CardMuted.TLabel",
                  font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(2, 2))
        self.notes_box = tk.Text(self.content, height=4, font=FONT, wrap="word", state="disabled")
        self.notes_box._subtle = True
        self.notes_box.pack(fill="both", expand=True, pady=(0, 8))

        # 时间信息 & 历史密码
        meta = ttk.Frame(self.content, style="Card.TFrame")
        meta.pack(fill="x", pady=(0, 8))
        self.meta_lbl = ttk.Label(meta, style="CardMuted.TLabel", font=("Microsoft YaHei UI", 9), justify="left")
        self.meta_lbl.pack(side="left")
        self.hist_btn = ttk.Button(meta, text="", style="Small.TButton", command=self.open_history)
        self.hist_btn.pack(side="right")

        # 底部操作栏
        ttk.Separator(self.content, orient="horizontal").pack(fill="x", pady=(0, 8))
        actions = ttk.Frame(self.content, style="Card.TFrame")
        actions.pack(fill="x")
        ttk.Button(actions, text="✏ 编辑", command=self.mf.edit).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(actions, text="🗑 删除", command=self.mf.delete).pack(side="left", fill="x", expand=True, padx=(4, 0))

        self.show_entry(None)

    def _field_row(self, title, buttons, mono=False):
        box = ttk.Frame(self.content, style="Card.TFrame")
        box.pack(fill="x", pady=(0, 6))
        top = ttk.Frame(box, style="Card.TFrame")
        top.pack(fill="x")
        ttk.Label(top, text=title, style="CardMuted.TLabel", font=("Microsoft YaHei UI", 9)).pack(side="left")
        created_btns = []
        for text, cmd in reversed(buttons):
            b = ttk.Button(top, text=text, style="Small.TButton", command=cmd)
            b.pack(side="right", padx=(4, 0))
            created_btns.append(b)
        created_btns.reverse()
        val = ttk.Label(box, style="Card.TLabel", font=("Consolas", 10) if mono else FONT)
        val.pack(anchor="w", pady=(1, 0))
        return val, created_btns

    @staticmethod
    def _set_text(widget, content, placeholder):
        empty = not content
        widget._empty = empty
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", placeholder if empty else content)
        widget.config(state="disabled")

    @staticmethod
    def _clip(text, limit=34):
        return (text[:limit - 1] + "…") if len(text) > limit else text

    def show_entry(self, entry):
        if entry is None:
            self.entry = None
            self._entry_id = None
            self.content.pack_forget()
            self.empty_view.pack(fill="both", expand=True)
            return
        if entry["id"] != self._entry_id:
            self._entry_id = entry["id"]
            self.pw_shown = False
            self.codes_shown = False
        self.entry = entry
        self.empty_view.pack_forget()
        self.content.pack(fill="both", expand=True)

        img = self.app.icons.entry_avatar(entry["name"], entry["url"], self.avatar_size)
        self.avatar_lbl.config(image=img or "")
        self.title_lbl.config(text=entry["name"])
        cat_txt = f"分类：{entry['category']}" + ("（自动）" if entry.get("auto") else "")
        if entry.get("favorite"):
            cat_txt = "⭐ 已收藏  ·  " + cat_txt
        self.sub_lbl.config(text=cat_txt)
        self.fav_btn.config(text="★" if entry.get("favorite") else "☆")

        u = entry.get("username", "")
        self.user_val.config(text=self._clip(u) if u else "—",
                             style="Card.TLabel" if u else "CardMuted.TLabel")
        self.user_copy_btn.state(["!disabled"] if u else ["disabled"])

        self._refresh_pw()

        url = entry.get("url", "").strip()
        if url:
            self.url_val.config(text=self._clip(url, 36), style="CardLink.TLabel", cursor="hand2")
            for b in (self.url_open_btn, self.url_copy_btn):
                b.state(["!disabled"])
        else:
            self.url_val.config(text="—", style="CardMuted.TLabel", cursor="")
            for b in (self.url_open_btn, self.url_copy_btn):
                b.state(["disabled"])

        self._refresh_codes()
        self._set_text(self.notes_box, entry.get("notes", ""), "无备注")

        self.meta_lbl.config(text=f"创建：{fmt_time(entry.get('created'))}\n修改：{fmt_time(entry.get('updated'))}")
        nh = len(entry.get("history", []))
        if nh:
            self.hist_btn.config(text=f"历史({nh})")
            self.hist_btn.pack(side="right")
        else:
            self.hist_btn.pack_forget()
        self.app.theme.restyle(self)

    def _refresh_pw(self):
        pw = (self.entry or {}).get("password", "")
        if not pw:
            self.pw_val.config(text="—", style="CardMuted.TLabel")
            self.pw_show_btn.state(["disabled"])
            self.pw_copy_btn.state(["disabled"])
        else:
            txt = self._clip(pw, 30) if self.pw_shown else "•" * min(max(len(pw), 8), 16)
            self.pw_val.config(text=txt, style="Card.TLabel")
            self.pw_show_btn.config(text="隐藏" if self.pw_shown else "显示")
            self.pw_show_btn.state(["!disabled"])
            self.pw_copy_btn.state(["!disabled"])

    def _refresh_codes(self):
        codes = (self.entry or {}).get("codes", "").strip()
        if not codes:
            self._set_text(self.codes_box, "", "未设置")
            self.codes_show_btn.state(["disabled"])
            self.codes_copy_btn.state(["disabled"])
        else:
            lines = [ln for ln in codes.splitlines() if ln.strip()]
            masked = f"••••-•••• （共 {len(lines)} 个，点“显示”查看）"
            self._set_text(self.codes_box, codes if self.codes_shown else masked, "")
            self.codes_show_btn.config(text="隐藏" if self.codes_shown else "显示")
            self.codes_show_btn.state(["!disabled"])
            self.codes_copy_btn.state(["!disabled"])
        self.app.theme.restyle(self.codes_box)

    def toggle_pw(self):
        self.pw_shown = not self.pw_shown
        self._refresh_pw()

    def toggle_codes(self):
        self.codes_shown = not self.codes_shown
        self._refresh_codes()

    def copy_url(self):
        if self.entry and self.entry.get("url", "").strip():
            self.app.copy(self.entry["url"].strip())
            self.mf.set_status(f"已复制「{self.entry['name']}」的网址")

    def open_url(self):
        if not self.entry or not self.entry.get("url", "").strip():
            return
        u = self.entry["url"].strip()
        if "://" not in u:
            u = "https://" + u
        if urlparse(u).scheme.lower() not in ("http", "https"):
            messagebox.showwarning("无法打开", f"仅支持打开 http/https 网页链接：\n{u}")
            return
        webbrowser.open(u)
        self.mf.set_status(f"已在默认浏览器中打开：{u}")

    def open_history(self):
        if not self.entry or not self.entry.get("history"):
            return
        e = self.entry

        def restore_pw(old_pw):
            cur_pw = e.get("password", "")
            if cur_pw and cur_pw != old_pw:
                hist = [{"password": cur_pw, "changed": time.time()}] + \
                       [h for h in e.get("history", []) if h["password"] != old_pw]
                e["history"] = hist[:HISTORY_LIMIT]
            e["password"] = old_pw
            e["updated"] = time.time()
            self.mf.commit(e["id"], f"已恢复「{e['name']}」的历史密码")

        HistoryDialog(self.app, e, on_restore=restore_pw)


class MainFrame(ttk.Frame):
    def __init__(self, app):
        super().__init__(app.root, padding=10)
        self.app = app
        self.vault = app.vault
        self.current_cat = ALL_LABEL
        scale = max(1.0, app.root.winfo_fpixels("1i") / 96)
        self.cat_icon_size = int(22 * scale)
        self.row_icon_size = int(24 * scale)

        # --- 顶部工具栏
        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="🔍", font=FONT).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.refresh_list())
        search = ttk.Entry(top, textvariable=self.search_var, width=26, font=FONT)
        search.pack(side="left", padx=(4, 10))
        search.bind("<Escape>", lambda e: self.search_var.set(""))
        for text, cmd in [("➕ 添加", self.add), ("✏ 编辑", self.edit), ("🗑 删除", self.delete)]:
            ttk.Button(top, text=text, command=cmd).pack(side="left", padx=2)

        imp_menu = tk.Menu(self, tearoff=0, font=FONT)
        imp_menu.add_command(label="📄 从 TXT / CSV 文件…", command=self.import_text_file)
        imp_menu.add_command(label="🖼 从截图 / 图片文件…", command=self.import_image_file)
        imp_menu.add_command(label="📋 从剪贴板（复制的文字或截图）", command=self.import_clipboard)
        self.menu_button(top, "📥 识别导入 ▾", imp_menu).pack(side="left", padx=2)
        ttk.Button(top, text="🧩 浏览器插件", command=lambda: BrowserExtensionDialog(app)).pack(side="left", padx=2)

        ttk.Button(top, text="🔒 锁定", command=app.lock).pack(side="right", padx=2)
        theme_menu = tk.Menu(self, tearoff=0, font=FONT)
        for value, label in THEME_MODES:
            theme_menu.add_radiobutton(label=label, value=value, variable=app.theme.mode_var,
                                       command=lambda v=value: self.set_theme(v))
        self.menu_button(top, "🌓 主题 ▾", theme_menu).pack(side="right", padx=2)
        more_menu = tk.Menu(self, tearoff=0, font=FONT)
        more_menu.add_command(label="💾 导出加密备份…", command=self.export_backup)
        more_menu.add_command(label="♻ 从备份恢复/合并…", command=self.import_backup)
        more_menu.add_separator()
        more_menu.add_checkbutton(label="🔒 最小化时需重输主密码", variable=app.lock_on_min_var,
                                  command=app.toggle_lock_on_minimize)
        more_menu.add_command(label="🧩 浏览器插件连接…", command=lambda: BrowserExtensionDialog(app))
        more_menu.add_command(label="🖥 创建桌面快捷方式", command=app.make_shortcut_interactive)
        more_menu.add_command(label="🔑 修改主密码…", command=lambda: ChangePasswordDialog(app))
        more_menu.add_command(label="🛡 设置 / 修改密保问题…", command=lambda: SecurityQuestionDialog(app))
        self.menu_button(top, "更多 ▾", more_menu).pack(side="right", padx=2)

        # --- 主体：左侧分类 + 中间列表 + 右侧详情面板
        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)

        left = ttk.Frame(body)
        left.pack(side="left", fill="y", padx=(0, 8))
        ttk.Label(left, text="分类", font=BOLD).pack(anchor="w", pady=(0, 4))
        cat_wrap = ttk.Frame(left, style="Border.TFrame", padding=1)
        cat_wrap.pack(fill="y", expand=True)
        self.cat_list = ttk.Treeview(cat_wrap, style="Sidebar.Treeview", show="tree", selectmode="browse")
        self.cat_list.column("#0", width=int(168 * scale), anchor="w")
        self.cat_list.pack(fill="y", expand=True)
        self.cat_list.bind("<<TreeviewSelect>>", self.on_cat_select)

        # 右侧详情面板先靠右停靠，中间列表自适应剩余宽度
        self.detail = DetailPanel(body, self, width=int(330 * scale))
        self.detail.pack(side="right", fill="y", padx=(8, 0))

        center = ttk.Frame(body, style="Border.TFrame", padding=1)
        center.pack(side="left", fill="both", expand=True)
        cols = ("username", "password", "category", "updated")
        self.tree = ttk.Treeview(center, style="AvatarTree.Treeview", columns=cols,
                                 show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="名称", anchor="w")
        self.tree.column("#0", width=int(185 * scale), anchor="w", stretch=True)
        for c, label, w in [("username", "用户名 📋", int(180 * scale)),
                            ("password", "密码 📋", int(115 * scale)),
                            ("category", "分类", int(85 * scale)),
                            ("updated", "最后修改", int(130 * scale))]:
            self.tree.heading(c, text=label, anchor="w")
            self.tree.column(c, width=w, anchor="w", stretch=c not in ("category", "updated"))
        sb = ttk.Scrollbar(center, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        self.tree.bind("<Double-1>", self.on_double)
        self.tree.bind("<Delete>", lambda e: self.delete())
        self.tree.bind("<Button-3>", self.popup)
        self.tree.tag_configure("fav", background="#fff8e1")

        self.status = ttk.Label(self, text="", style="Muted.TLabel", font=FONT)
        self.status.pack(fill="x", pady=(8, 0))

        search.focus_set()
        self.refresh_all()

    # --- 数据刷新
    @staticmethod
    def menu_button(parent, text, menu):
        """外观和普通按钮一样，点击后在下方弹出菜单"""
        btn = ttk.Button(parent, text=text)
        btn.config(command=lambda: menu.tk_popup(btn.winfo_rootx(), btn.winfo_rooty() + btn.winfo_height()))
        return btn

    def refresh_all(self):
        self.refresh_categories()
        self.refresh_list()

    def refresh_categories(self):
        counts = {}
        for e in self.vault.entries:
            counts[e["category"]] = counts.get(e["category"], 0) + 1
        favs = sum(1 for e in self.vault.entries if e.get("favorite"))
        self.cat_names = [ALL_LABEL] + ([FAV_LABEL] if favs else []) + \
                         [c for c in self.app.all_categories() if counts.get(c)]
        if self.current_cat not in self.cat_names:
            self.current_cat = ALL_LABEL
        self._updating_cat = True
        try:
            self.cat_list.delete(*self.cat_list.get_children())
            for i, c in enumerate(self.cat_names):
                n = len(self.vault.entries) if c == ALL_LABEL else favs if c == FAV_LABEL else counts[c]
                disp = "收藏" if c == FAV_LABEL else c
                icon = self.app.icons.category_icon(c, self.cat_icon_size)
                self.cat_list.insert("", "end", iid=str(i), text=f"  {disp}  ({n})", image=icon or "")
            self.cat_list.selection_set(str(self.cat_names.index(self.current_cat)))
        finally:
            self._updating_cat = False

    def refresh_list(self):
        prev_sel = self.tree.selection()[0] if self.tree.selection() else None
        terms = self.search_var.get().lower().split()
        self.tree.delete(*self.tree.get_children())
        shown = 0
        entries = sorted(self.vault.entries, key=lambda x: (not x.get("favorite"), x["name"].lower()))
        for e in entries:
            if self.current_cat == FAV_LABEL and not e.get("favorite"):
                continue
            if self.current_cat not in (ALL_LABEL, FAV_LABEL) and e["category"] != self.current_cat:
                continue
            hay = " ".join([e["name"], e["username"], e["url"], e["category"], e.get("notes", "")]).lower()
            if not all(t in hay for t in terms):
                continue
            fav = e.get("favorite")
            avatar = self.app.icons.entry_avatar(e["name"], e["url"], self.row_icon_size)
            self.tree.insert("", "end", iid=e["id"],
                             text=("  ⭐ " if fav else "  ") + e["name"],
                             image=avatar or "",
                             tags=("fav",) if fav else (),
                             values=(e["username"], "••••••••" if e["password"] else "",
                                     e["category"], fmt_time(e["updated"])))
            shown += 1
        children = self.tree.get_children()
        target = prev_sel if (prev_sel and self.tree.exists(prev_sel)) else (children[0] if children else None)
        if target:
            self.tree.selection_set(target)
        self.detail.show_entry(self.selected(quiet=True))
        self.set_status(f"共 {len(self.vault.entries)} 条记录，当前显示 {shown} 条　|　"
                        "双击用户名或密码复制，双击其他位置编辑")

    def on_cat_select(self, _event):
        if getattr(self, "_updating_cat", False):
            return
        sel = self.cat_list.selection()
        if sel:
            idx = int(sel[0])
            if 0 <= idx < len(self.cat_names) and self.cat_names[idx] != self.current_cat:
                self.current_cat = self.cat_names[idx]
                self.refresh_list()

    def on_tree_select(self, _event):
        self.detail.show_entry(self.selected(quiet=True))

    def set_status(self, text):
        self.status.config(text=text)

    def commit(self, select_id=None, msg=None):
        self.vault.save()
        self.refresh_all()
        if select_id and self.tree.exists(select_id):
            self.tree.selection_set(select_id)
            self.tree.see(select_id)
            self.detail.show_entry(self.selected(quiet=True))
        if msg:
            self.set_status(msg)

    # --- 增删改
    def selected(self, quiet=False):
        sel = self.tree.selection()
        if not sel:
            if not quiet:
                messagebox.showinfo("提示", "请先选择一条记录")
            return None
        return next((e for e in self.vault.entries if e["id"] == sel[0]), None)

    def add(self):
        d = EntryDialog(self.app)
        if d.result and self.vault.key:
            self.vault.entries.append(d.result)
            self.commit(d.result["id"], f"已添加「{d.result['name']}」，分类：{d.result['category']}")

    def edit(self):
        e = self.selected()
        if not e:
            return
        d = EntryDialog(self.app, e)
        if d.result and self.vault.key:
            e.update(d.result)
            self.commit(e["id"], f"已保存「{e['name']}」")

    def delete(self):
        e = self.selected()
        if e and messagebox.askyesno("确认删除", f"确定要删除「{e['name']}」吗？此操作无法撤销。"):
            self.vault.entries.remove(e)
            self.commit(msg=f"已删除「{e['name']}」")

    def _cell(self, event):
        region = self.tree.identify_region(event.x, event.y)
        if region == "tree":
            return self.tree.identify_row(event.y), "name"
        if region != "cell":
            return None, None
        col = self.tree.identify_column(event.x)  # "#1" 起
        if col == "#0":
            return self.tree.identify_row(event.y), "name"
        name = self.tree["columns"][int(col[1:]) - 1]
        return self.tree.identify_row(event.y), name

    def on_double(self, event):
        """双击用户名/密码格子直接复制，双击其他列打开编辑窗口"""
        row, col = self._cell(event)
        if not row:
            return
        self.tree.selection_set(row)
        if col == "username":
            self.copy_username()
        elif col == "password":
            self.copy_password()
        else:
            self.edit()

    def set_theme(self, mode):
        self.app.theme.set_mode(mode)
        self.set_status("主题：" + self.app.theme.describe())

    def toggle_favorite(self):
        e = self.selected()
        if e:
            e["favorite"] = not e.get("favorite")
            self.commit(e["id"], ("已收藏" if e["favorite"] else "已取消收藏") + f"「{e['name']}」")

    def popup(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        self.tree.selection_set(row)
        e = self.selected(quiet=True)
        m = tk.Menu(self, tearoff=0, font=FONT)
        m.add_command(label="复制用户名", command=self.copy_username)
        m.add_command(label="复制密码", command=self.copy_password)
        if e.get("codes"):
            m.add_command(label="复制备用码", command=self.copy_codes)
        m.add_separator()
        m.add_command(label="取消收藏" if e.get("favorite") else "⭐ 收藏", command=self.toggle_favorite)
        m.add_command(label="编辑", command=self.edit)
        m.add_command(label="删除", command=self.delete)
        m.tk_popup(event.x_root, event.y_root)

    def copy_username(self):
        e = self.selected()
        if e:
            self.app.copy(e["username"])
            self.set_status(f"已复制「{e['name']}」的用户名")

    def copy_password(self):
        e = self.selected()
        if e:
            self.app.copy(e["password"], secret=True)
            self.set_status(f"已复制「{e['name']}」的密码，{CLIPBOARD_CLEAR_MS // 1000} 秒后自动清空剪贴板")

    def copy_codes(self):
        e = self.selected()
        if e:
            self.app.copy(e["codes"], secret=True)
            self.set_status(f"已复制「{e['name']}」的备用码，{CLIPBOARD_CLEAR_MS // 1000} 秒后自动清空剪贴板")

    # --- 备份
    def export_backup(self):
        path = filedialog.asksaveasfilename(
            title="导出加密备份", defaultextension=".pmbak",
            initialfile=f"密码备份_{time.strftime('%Y%m%d')}.pmbak",
            filetypes=[("加密备份", "*.pmbak"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            self.vault.export_backup(path)
        except OSError as ex:
            messagebox.showerror("导出失败", str(ex))
            return
        messagebox.showinfo("导出成功", f"已导出 {len(self.vault.entries)} 条记录到：\n{path}\n\n"
                                       "备份文件是加密的，恢复时需要输入【现在的主密码】。\n"
                                       "建议存放在 U 盘或网盘中。")

    def import_backup(self):
        path = filedialog.askopenfilename(title="选择备份文件",
                                          filetypes=[("加密备份", "*.pmbak *.dat"), ("所有文件", "*.*")])
        if not path:
            return
        pw = simpledialog.askstring("备份密码", "请输入导出这个备份时使用的主密码：", show="•",
                                    parent=self.app.root)
        if not pw:
            return
        other = Vault(path)
        try:
            ok = other.unlock(pw)
        except Exception as ex:
            messagebox.showerror("恢复失败", f"无法读取备份文件：\n{ex}")
            return
        if not ok:
            messagebox.showerror("恢复失败", "密码不正确")
            return
        if not self.vault.key:
            return
        added, updated = self.vault.merge(other.entries)
        other.lock()
        self.commit(msg=f"备份恢复完成：新增 {added} 条，更新 {updated} 条")
        messagebox.showinfo("恢复完成", f"新增 {added} 条，更新 {updated} 条。\n"
                                       "（已有的记录会保留较新的版本，不会被删除）")

    # --- 识别导入
    def import_text_file(self):
        path = filedialog.askopenfilename(title="选择文本文件", filetypes=[
            ("文本文件", "*.txt *.csv *.tsv *.md"), ("所有文件", "*.*")])
        if path:
            self.import_path(path)

    def import_image_file(self):
        path = filedialog.askopenfilename(title="选择截图", filetypes=[
            ("图片", " ".join("*" + x for x in importer.IMAGE_EXTS)), ("所有文件", "*.*")])
        if path:
            self.import_path(path)

    def import_path(self, path):
        name = os.path.basename(path)
        if path.lower().endswith(importer.IMAGE_EXTS):
            self.run_ocr(path, name, source_file=path)
        else:
            try:
                text = importer.read_text_file(path)
            except OSError as ex:
                messagebox.showerror("读取失败", str(ex))
                return
            self.open_import(text, name, source_file=path)

    def import_clipboard(self):
        data = None
        try:
            from PIL import ImageGrab
            data = ImageGrab.grabclipboard()
        except Exception:
            pass
        if data is not None and not isinstance(data, list):
            self.run_ocr(data, "剪贴板截图")
            return
        if isinstance(data, list) and data:  # 复制的是文件
            self.import_path(data[0])
            return
        try:
            text = self.app.root.clipboard_get()
        except tk.TclError:
            text = ""
        if not text.strip():
            messagebox.showinfo("提示", "剪贴板里没有文字或图片。\n\n"
                                      "可以先截图（Win+Shift+S），或复制一段文字后再试。")
            return
        self.open_import(text, "剪贴板文字")

    def run_ocr(self, img, desc, source_file=None):
        if not importer.ocr_available():
            messagebox.showerror("缺少组件", "截图识别需要安装 OCR 组件：\n\n"
                                          "python -m pip install rapidocr_onnxruntime pillow")
            return
        busy = BusyDialog(self.app, "正在识别截图中的文字…（首次使用需要加载模型，稍等几秒）")

        def done(ok, value):
            busy.destroy()
            if not self.vault.key or not self.winfo_exists():
                return
            if not ok:
                messagebox.showerror("识别失败", f"无法识别这张图片：\n{value}")
            elif not value.strip():
                messagebox.showinfo("提示", "没有在图片里识别到文字")
            else:
                self.open_import(value, desc, source_file=source_file, from_ocr=True)

        self.app.run_in_thread(lambda: importer.ocr_image(img), done)

    def open_import(self, text, desc, source_file=None, from_ocr=False):
        if not importer.parse_text(text) and not from_ocr:
            if not messagebox.askyesno("没有识别到账号", "没有识别到账号密码。\n\n"
                                       "要打开识别窗口手动调整文字吗？"):
                return
        d = ImportDialog(self.app, text, desc, from_ocr=from_ocr)
        if not d.result or not self.vault.key:
            return
        self.vault.entries.extend(d.result)
        self.commit(d.result[0]["id"], f"已导入 {len(d.result)} 条记录")
        if source_file and os.path.exists(source_file):
            if messagebox.askyesno("导入完成", f"已成功导入 {len(d.result)} 条记录。\n\n"
                                   f"原文件「{os.path.basename(source_file)}」里有明文密码，\n"
                                   "为了安全，要现在删除它吗？"):
                try:
                    os.remove(source_file)
                    self.set_status(f"已导入 {len(d.result)} 条记录，并删除了原文件")
                except OSError as ex:
                    messagebox.showerror("删除失败", str(ex))
        else:
            messagebox.showinfo("导入完成", f"已成功导入 {len(d.result)} 条记录。")


# ---------------------------------------------------------------- 程序入口
class App:
    def __init__(self):
        try:  # 高分屏下文字更清晰
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        self.root = tk.Tk()
        self.root.title("密码管理器" if IS_FROZEN else "密码管理器（阅览版）")
        try:  # 窗口左上角和任务栏图标
            self.root.iconbitmap(default=ICON_PATH)
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("PasswordManager.App")
        except Exception:
            pass
        self.root.minsize(520, 380)
        self.icons = IconFactory()
        self.theme = Theme(self)
        self.lock_on_min_var = tk.BooleanVar(value=self.theme.settings.get("lock_on_minimize", True))
        self.theme.apply()

        self.vault = Vault(VAULT_PATH)
        self.frame = None
        self.last_secret = None
        self.last_activity = time.time()
        self._tasks = queue.Queue()
        self.bridge = bridge.LocalBridgeServer(self)
        if self.theme.settings.get("bridge_enabled", True):
            self.bridge.start()
        for seq in ("<Any-KeyPress>", "<Any-Button>", "<Motion>"):
            self.root.bind_all(seq, self.touch, add="+")
        self.root.bind("<Unmap>", self.on_unmap, add="+")
        self.root.after(5000, self.check_idle)
        self.root.after(100, self.poll_tasks)
        self.root.after(30_000, self.theme.watch)
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self.show_login()

    # --- 自动锁定
    def touch(self, _e=None):
        self.last_activity = time.time()

    def check_idle(self):
        if self.vault.key and time.time() - self.last_activity > AUTO_LOCK_SECONDS:
            self.lock()
        self.root.after(5000, self.check_idle)

    def on_unmap(self, event):
        # 最小化时立即锁定（如果开启了该开关）
        if (event.widget is self.root and self.vault.key
                and self.theme.settings.get("lock_on_minimize", True)
                and self.root.state() == "iconic"):
            self.lock()

    def toggle_lock_on_minimize(self):
        val = bool(self.lock_on_min_var.get())
        self.theme.settings["lock_on_minimize"] = val
        save_settings(self.theme.settings)
        if isinstance(self.frame, MainFrame) and self.frame.winfo_exists():
            state = "已开启（最小化后需重新输入主密码）" if val else "已关闭（最小化时不自动锁定）"
            self.frame.set_status("最小化锁定：" + state)

    # --- 后台任务（截图识别不卡界面）
    def run_in_thread(self, func, callback):
        def worker():
            try:
                self._tasks.put((callback, True, func()))
            except Exception as ex:
                self._tasks.put((callback, False, ex))
        threading.Thread(target=worker, daemon=True).start()

    def poll_tasks(self):
        try:
            while True:
                item = self._tasks.get_nowait()
                if len(item) == 1:
                    item[0]()
                else:
                    cb, ok, value = item
                    cb(ok, value)
        except queue.Empty:
            pass
        self.root.after(100, self.poll_tasks)

    def call_on_ui(self, fn):
        """线程安全地投递一个函数到 Tkinter 主线程执行"""
        self._tasks.put((fn,))

    def extension_dir(self):
        cand = os.path.join(APP_DIR, "browser_extension")
        if os.path.isdir(cand):
            return cand
        return os.path.join(RES_DIR, "browser_extension")

    def set_bridge_enabled(self, enabled):
        self.theme.settings["bridge_enabled"] = bool(enabled)
        save_settings(self.theme.settings)
        if enabled:
            self.bridge.start()
        else:
            self.bridge.stop()

    def bring_to_front(self):
        """当浏览器插件需要解锁时，把窗口弹到前台"""
        try:
            if self.root.state() == "iconic":
                self.root.deiconify()
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(300, lambda: self.root.winfo_exists() and self.root.attributes("-topmost", False))
            self.root.focus_force()
            if isinstance(self.frame, LoginFrame) and self.frame.winfo_exists():
                self.frame.pw.focus_set()
        except tk.TclError:
            pass

    def save_from_browser(self, url, username, password, custom_name=""):
        """在主线程中保存或更新来自浏览器插件的账号密码"""
        self.touch()
        now = time.time()
        matches = bridge.match_entries_for_url(self.vault.entries, url)
        for e in matches:
            if e.get("username", "").strip().lower() == username.lower():
                old_pw = e.get("password", "")
                if old_pw and old_pw != password:
                    hist = [{"password": old_pw, "changed": now}] + \
                           [h for h in e.get("history", []) if h["password"] != password]
                    e["history"] = hist[:HISTORY_LIMIT]
                e["password"] = password
                if not e.get("url"):
                    e["url"] = url
                e["updated"] = now
                if isinstance(self.frame, MainFrame) and self.frame.winfo_exists():
                    self.frame.commit(e["id"], f"🧩 已从浏览器同步更新「{e['name']}」的密码")
                else:
                    self.vault.save()
                return {"ok": True, "mode": "updated", "name": e["name"], "category": e["category"]}

        site_name = custom_name or importer.name_from_url(url) or "未命名"
        cat = auto_category(site_name, url)
        entry = new_entry(
            name=site_name,
            url=url,
            username=username,
            password=password,
            category=cat,
            auto=True,
        )
        self.vault.entries.append(entry)
        if isinstance(self.frame, MainFrame) and self.frame.winfo_exists():
            self.frame.commit(entry["id"], f"🧩 已从浏览器自动保存「{site_name}」（分类：{cat}）")
        else:
            self.vault.save()
        return {"ok": True, "mode": "created", "name": site_name, "category": cat}

    # --- 页面切换
    def switch(self, frame, geometry):
        if self.frame:
            self.frame.destroy()
        self.frame = frame
        self.frame.pack(fill="both", expand=True)
        self.theme.restyle(self.root)
        self.root.geometry(geometry)
        if self.root.state() != "iconic":
            self.center(self.root)

    def show_login(self):
        self.switch(LoginFrame(self), "")

    def show_main(self):
        self.touch()
        s = max(1.0, self.root.winfo_fpixels("1i") / 96)  # 按系统缩放比例放大窗口
        w = min(int(1280 * s), self.root.winfo_screenwidth() - 40)
        h = min(int(680 * s), self.root.winfo_screenheight() - 80)
        self.switch(MainFrame(self), f"{w}x{h}")

    def lock(self):
        for w in self.root.winfo_children():
            if isinstance(w, tk.Toplevel):
                w.destroy()
        self.clear_secret_clipboard()
        self.vault.lock()
        self.show_login()

    # --- 工具
    def all_categories(self):
        extra = sorted({e["category"] for e in self.vault.entries} - set(BUILTIN_CATEGORIES))
        return BUILTIN_CATEGORIES[:-1] + extra + [DEFAULT_CATEGORY]

    def copy(self, text, secret=False):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        if secret:
            self.last_secret = text
            self.root.after(CLIPBOARD_CLEAR_MS, lambda: self.clear_secret_clipboard(text))

    def clear_secret_clipboard(self, only=None):
        """如果剪贴板里还是我们复制的密码，就清空它"""
        target = only if only is not None else self.last_secret
        if target is None:
            return
        try:
            if self.root.clipboard_get() == target:
                self.root.clipboard_clear()
                self.root.clipboard_append("")
        except tk.TclError:
            pass
        if self.last_secret == target:
            self.last_secret = None

    def center(self, win):
        win.update_idletasks()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        w, h = win.winfo_width(), win.winfo_height()
        x = max(10, (sw - w) // 2)
        y = max(20, min((sh - h) // 2, sh - h - 70))
        win.geometry(f"+{x}+{y}")

    def remind_recovery(self, password):
        """老密码库还没有密保问题时，登录后提醒一次"""
        if not self.vault.key or self.vault.has_recovery():
            return
        if messagebox.askyesno("设置密保问题",
                               "你还没有设置密保问题。\n忘记主密码时，可以通过密保问题找回。\n\n现在设置吗？",
                               parent=self.root):
            SecurityQuestionDialog(self, password=password)
        else:
            self.theme.settings["recovery_reminded"] = True
            save_settings(self.theme.settings)
            if isinstance(self.frame, MainFrame) and self.frame.winfo_exists():
                self.frame.set_status("以后可以在「更多 → 设置 / 修改密保问题」里设置")

    def make_shortcut_interactive(self):
        try:
            lnk = create_desktop_shortcut()
            messagebox.showinfo("创建成功", f"已在桌面创建快捷方式「{SHORTCUT_NAME}」：\n{lnk}", parent=self.root)
        except Exception as ex:
            messagebox.showerror("创建失败", f"无法创建桌面快捷方式：\n{ex}", parent=self.root)

    def prompt_first_run_shortcut(self):
        """首次启动时询问是否在桌面创建快捷方式"""
        if self.theme.settings.get("shortcut_prompted"):
            return
        lnk_exists = os.path.exists(os.path.join(get_desktop_dir(), f"{SHORTCUT_NAME}.lnk"))
        self.theme.settings["shortcut_prompted"] = True
        save_settings(self.theme.settings)
        if lnk_exists:
            return
        if messagebox.askyesno("创建桌面快捷方式",
                               f"是否在桌面创建快捷方式「{SHORTCUT_NAME}」？",
                               parent=self.root):
            self.make_shortcut_interactive()
        if isinstance(self.frame, LoginFrame) and self.frame.winfo_exists():
            self.frame.pw.focus_set()

    def quit(self):
        self.bridge.stop()
        self.clear_secret_clipboard()
        self.vault.lock()
        self.root.destroy()

    def run(self):
        self.root.after(200, self.prompt_first_run_shortcut)
        self.root.mainloop()


if __name__ == "__main__":
    App().run()
