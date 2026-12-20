# -*- coding: utf-8 -*-
"""
识别导入：从 TXT / CSV 文本或截图里识别账号密码。

- 文本解析：支持「账号：xxx 密码：xxx」这类带标签的写法、表格/分隔符写法、
  浏览器导出的 CSV，以及“标题行 + 下面几行字段”的写法。
- 截图识别：使用 RapidOCR，完全离线运行，图片不会上传到任何地方。
"""
import csv
import io
import re
from urllib.parse import urlparse

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif", ".tif", ".tiff")
TEXT_EXTS = (".txt", ".csv", ".tsv", ".md", ".log")

# 字段标签（同义词）。匹配时按长度从长到短，避免“密码”抢先匹配“登录密码”之类
FIELD_LABELS = {
    "name": ["网站名称", "网站名", "网站", "名称", "平台", "应用名", "应用", "站点", "服务", "标题",
             "app", "site", "title", "name"],
    "url": ["网址", "链接", "登录地址", "地址", "域名", "url", "link", "website", "login_uri"],
    "username": ["邮箱地址", "用户名", "登录账号", "登录名", "账号", "帐号", "账户", "帐户", "用户",
                 "邮箱", "手机号", "手机", "username", "user", "account", "login", "email", "id"],
    "password": ["登录密码", "密码", "口令", "password", "passwd", "pass", "pwd", "pw"],
    "notes": ["备注", "说明", "notes", "note", "remark", "memo", "extra"],
    "codes": ["备用码", "恢复码", "两步验证", "验证码备份", "recovery codes", "backup codes", "2fa"],
    "category": ["分类", "类别", "category", "folder", "grouping", "group"],
}
_LABEL_TO_FIELD = {}
for _f, _labels in FIELD_LABELS.items():
    for _l in _labels:
        _LABEL_TO_FIELD[_l.lower()] = _f


def _label_pattern(label):
    p = re.escape(label).replace(r"\ ", r"\s+")
    if label.isascii():  # 英文标签两边不能紧贴字母，避免 username 里的 name 被误认
        return rf"(?<![A-Za-z0-9]){p}(?![A-Za-z])"
    return p


_ALTS = "|".join(_label_pattern(l) for l in sorted(_LABEL_TO_FIELD, key=len, reverse=True))
# “标签 + 冒号/等号”
LABEL_RE = re.compile(rf"({_ALTS})\s*[:：=]\s*", re.I)
# 行首“标签 + 空格”（截图识别时冒号经常丢）
LEAD_RE = re.compile(rf"^({_ALTS})\s+(\S.*)$", re.I)
DELIM_RE = re.compile(r"\t+|\s*-{3,}\s*|\s*\|\s*|\s*[,，;；]\s*|\s{2,}")
CODE_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9][A-Za-z0-9\- ]{3,40}$")


def _field_of(label):
    return _LABEL_TO_FIELD.get(re.sub(r"\s+", " ", label.strip().lower()))


def looks_like_url(s):
    s = s.strip()
    if "@" in s or " " in s:
        return False
    if re.match(r"^(https?://|www\.)", s, re.I):
        return True
    return bool(re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(:\d+)?(/\S*)?$", s, re.I))


_TWO_PART_TLDS = {
    ("com", "cn"), ("net", "cn"), ("org", "cn"), ("gov", "cn"), ("edu", "cn"), ("ac", "cn"),
    ("com", "hk"), ("com", "tw"), ("co", "uk"), ("org", "uk"), ("ac", "uk"),
    ("co", "jp"), ("ne", "jp"), ("com", "au"), ("co", "kr"), ("com", "sg"),
    ("github", "io"), ("vercel", "app"), ("netlify", "app"), ("pages", "dev"),
}
_BRAND_NAMES = {
    "github": "GitHub", "gitlab": "GitLab", "steampowered": "Steam", "youtube": "YouTube",
    "icloud": "iCloud", "linkedin": "LinkedIn", "paypal": "PayPal", "tiktok": "TikTok",
    "wechat": "WeChat", "qq": "QQ", "jd": "JD", "iqiyi": "iQIYI",
    "openai": "OpenAI", "chatgpt": "ChatGPT",
}


def name_from_url(url):
    """提取网址中间的主域名名称，如 www.Google.com -> Google, accounts.google.com -> Google"""
    s = (url or "").strip()
    if not s:
        return ""
    parsed = urlparse(s if "://" in s else "http://" + s)
    host = parsed.netloc.rsplit("@", 1)[-1].split(":", 1)[0].strip(".")
    if not host:
        return s
    # IP 地址或 localhost 原样保留
    if host.lower() == "localhost" or re.match(r"^\d+(\.\d+){3}$", host):
        return host
    parts = [p for p in host.split(".") if p]
    if parsed.scheme.lower() == "android" and len(parts) >= 2:
        core = parts[-1]
    else:
        if len(parts) >= 3 and (parts[-2].lower(), parts[-1].lower()) in _TWO_PART_TLDS:
            parts = parts[:-2]
        elif len(parts) >= 2:
            parts = parts[:-1]
        core = parts[-1] if parts else host
    low = core.lower()
    if low in _BRAND_NAMES:
        return _BRAND_NAMES[low]
    if core.islower() and core[0].isalpha():
        return core[0].upper() + core[1:]
    return core


def split_labeled(line):
    """返回 (标签前的文字, [(字段, 值), ...])"""
    ms = list(LABEL_RE.finditer(line))
    if not ms:
        m = LEAD_RE.match(line)
        if m and _field_of(m.group(1)):
            return "", [(_field_of(m.group(1)), m.group(2).strip())]
        return line, []
    prefix = line[:ms[0].start()].strip(" \t,，;；|-")
    pairs = []
    for i, m in enumerate(ms):
        end = ms[i + 1].start() if i + 1 < len(ms) else len(line)
        pairs.append((_field_of(m.group(1)), line[m.end():end].strip(" \t,，;；|")))
    return prefix, pairs


def split_delimited(line):
    parts = [p for p in DELIM_RE.split(line) if p.strip()]
    if len(parts) < 2:
        parts = line.split()
    return [p.strip() for p in parts] if 2 <= len(parts) <= 5 else []


def assign_parts(parts):
    rec = {}
    rest = []
    for p in parts:
        if "url" not in rec and looks_like_url(p):
            rec["url"] = p
        else:
            rest.append(p)
    if len(rest) == 1:
        rec["password"] = rest[0]
    elif len(rest) == 2:
        rec["username"], rec["password"] = rest
    elif len(rest) >= 3:
        rec["name"], rec["username"], rec["password"] = rest[:3]
        if rest[3:]:
            rec["notes"] = " ".join(rest[3:])
    return rec


def _finish(cur):
    e = {k: (cur.get(k) or "").strip() for k in ("name", "url", "username", "password", "notes", "codes", "category")}
    if not e["name"]:
        e["name"] = name_from_url(e["url"]) if e["url"] else (e["username"] or "未命名")
    elif looks_like_url(e["name"]):
        if not e["url"]:
            e["url"] = e["name"]
        e["name"] = name_from_url(e["name"])
    return e


def _try_csv(text):
    first = text.lstrip().split("\n", 1)[0]
    if not any(d in first for d in (",", "\t", ";")):
        return None
    try:
        dialect = csv.Sniffer().sniff(first, delimiters=",\t;")
    except csv.Error:
        return None
    rows = list(csv.reader(io.StringIO(text.strip()), dialect))
    if len(rows) < 2:
        return None
    header = [_field_of(h) for h in rows[0]]
    if "password" not in header or not ({"name", "url", "username"} & set(header)):
        return None
    out = []
    for row in rows[1:]:
        cur = {}
        for f, v in zip(header, row):
            if f and v.strip():
                cur[f] = (cur[f] + "\n" + v) if f in cur else v
        if cur.get("username") or cur.get("password"):
            out.append(_finish(cur))
    return out


def parse_text(text):
    """把一段文字解析成若干条记录 (dict 列表)"""
    text = text.replace("\ufeff", "").replace("\r\n", "\n").replace("\r", "\n")
    csv_entries = _try_csv(text)
    if csv_entries is not None:
        return csv_entries

    entries = []
    cur = {}
    codes_mode = False

    def flush():
        nonlocal cur, codes_mode
        if cur.get("username") or cur.get("password"):
            entries.append(_finish(cur))
        cur = {}
        codes_mode = False

    def has_secret():
        return bool(cur.get("username") or cur.get("password"))

    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            flush()
            continue
        if codes_mode and CODE_RE.match(line) and not LABEL_RE.search(line):
            cur["codes"] = (cur.get("codes", "") + "\n" + line).strip()
            continue
        codes_mode = False

        prefix, pairs = split_labeled(line)
        if pairs:
            if prefix:
                if cur.get("password"):
                    flush()
                if cur.get("name") and not has_secret():
                    cur["name"] = f"{cur['name']} {prefix}"
                else:
                    cur.setdefault("name", prefix)
            for field, val in pairs:
                if field in ("notes", "codes"):
                    cur[field] = (cur.get(field, "") + "\n" + val).strip()
                else:
                    if field in cur and (field != "name" or has_secret()):
                        flush()
                    cur[field] = val
                if field == "codes":
                    codes_mode = True
            continue

        if looks_like_url(line):
            if cur.get("url") or cur.get("password"):
                flush()
            cur["url"] = line
            continue

        parts = split_delimited(line)
        if parts:
            rec = assign_parts(parts)
            if has_secret():
                flush()
            heading = {k: v for k, v in cur.items() if k in ("name", "url")}
            cur = {**heading, **rec}
            flush()
            continue

        # 单独一行文字：通常是标题（网站名）
        if not cur or cur.get("password"):
            flush()
            cur["name"] = line
        elif "name" not in cur and not has_secret():
            cur["name"] = line
        else:
            cur["notes"] = (cur.get("notes", "") + "\n" + line).strip()
    flush()
    return entries


def read_text_file(path):
    with open(path, "rb") as f:
        data = f.read()
    for enc in ("utf-8-sig", "utf-16", "gb18030"):
        try:
            text = data.decode(enc)
            if enc == "utf-16" and "\x00" in text:
                continue
            return text
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- 截图 OCR
_engine = None


def ocr_available():
    try:
        import rapidocr_onnxruntime  # noqa: F401
        import PIL  # noqa: F401
        return True
    except ImportError:
        return False


def ocr_image(img):
    """img 可以是图片路径或 PIL.Image，返回按行整理好的文字"""
    global _engine
    import numpy as np
    from PIL import Image
    from rapidocr_onnxruntime import RapidOCR

    if _engine is None:
        _engine = RapidOCR()
    if isinstance(img, str):
        img = Image.open(img)
    img = img.convert("RGB")
    if max(img.size) < 1000:  # 小截图放大一些，识别更准
        img = img.resize((img.width * 2, img.height * 2), Image.LANCZOS)
    arr = np.array(img)[:, :, ::-1].copy()  # RGB -> BGR
    result, _ = _engine(arr)
    return boxes_to_text(result or [])


def boxes_to_text(result):
    items = []
    for box, text, _score in result:
        ys = [p[1] for p in box]
        xs = [p[0] for p in box]
        items.append({"t": text.strip(), "top": min(ys), "bottom": max(ys), "left": min(xs),
                      "right": max(xs), "yc": (min(ys) + max(ys)) / 2, "h": max(ys) - min(ys)})
    items = [i for i in items if i["t"]]
    if not items:
        return ""
    items.sort(key=lambda i: i["yc"])

    lines = []
    for it in items:
        if lines:
            line = lines[-1]
            yc = sum(i["yc"] for i in line) / len(line)
            if abs(it["yc"] - yc) < 0.5 * min(it["h"], min(i["h"] for i in line)):
                line.append(it)
                continue
        lines.append([it])

    avg_h = sum(i["h"] for i in items) / len(items)
    out = []
    prev_bottom = None
    for line in lines:
        line.sort(key=lambda i: i["left"])
        top = min(i["top"] for i in line)
        if prev_bottom is not None and top - prev_bottom > 1.2 * avg_h:
            out.append("")  # 间距很大，视为不同记录
        s = line[0]["t"]
        for a, b in zip(line, line[1:]):
            gap = b["left"] - a["right"]
            s += ("  " if gap > 0.8 * avg_h else " ") + b["t"]
        out.append(s)
        prev_bottom = max(i["bottom"] for i in line)
    return "\n".join(out)
