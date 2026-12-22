import os
import itertools
import re
import json
import time
import uuid
import base64
import random
import hashlib
import secrets
from datetime import datetime, date, timezone
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, HTTPException, Request, UploadFile, File, Depends
from fastapi.responses import HTMLResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "testtolli.db")
STATIC_DIR = os.path.join(BASE_DIR, "static")
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")

os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(UPLOADS_DIR, exist_ok=True)

app = FastAPI(title="TESTtolli Educational Platform", version="3.1.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.mount("/uploads", StaticFiles(directory=UPLOADS_DIR), name="uploads")

FAVICON_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)

ALLOWED_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "şçğöŞÇĞÖ"
    "1234567890"
    "+-×÷=_-.,@#:;!?"
)

EDITABLE_PROFILE_FIELDS = {
    "birth_date",
    "first_name",
    "last_name",
    "middle_name",
    "phone",
    "username", "gender",
    "password",
    "face_image",
}

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_secret(raw: str, salt: Optional[str] = None) -> str:
    if not salt:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"

def verify_secret(raw: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        check = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
        return secrets.compare_digest(check, digest)
    except Exception:
        return False

def validate_custom_chars(val: str, min_len: int, max_len: int, require_symbol: bool = False) -> tuple[bool, str]:
    if not val or len(val) < min_len or len(val) > max_len:
        return False, f"Uzunlik {min_len} dan {max_len} gacha bo'lishi kerak."
    for ch in val:
        if ch not in ALLOWED_CHARS:
            return False, f"Ruxsat etilmagan belgi ishlatildi: {ch}"
    has_upper = any(c.isupper() for c in val)
    has_lower = any(c.islower() for c in val)
    has_symbol = any((not c.isalnum()) for c in val)
    if not has_upper:
        return False, "Kamida 1 ta katta harf bo'lishi shart."
    if not has_lower:
        return False, "Kamida 1 ta kichik harf bo'lishi shart."
    if require_symbol and not has_symbol:
        return False, "Kamida 1 ta maxsus belgi bo'lishi shart."
    return True, "OK"

def validate_fio_field(val: str) -> tuple[bool, str]:
    if not val or len(val) < 4 or len(val) > 24:
        return False, "Kamida 4 ta, ko'pi bilan 24 ta belgi bo'lishi kerak."
    for ch in val:
        if ch not in ALLOWED_CHARS:
            return False, f"Ruxsat etilmagan belgi: {ch}"
    upper_count = sum(1 for c in val if c.isupper())
    lower_count = sum(1 for c in val if c.islower())
    if upper_count < 1 or lower_count < 3:
        return False, "Kamida 1 ta katta harf va 3 ta kichik harf kerak."
    return True, "OK"

def validate_birth_date(dob_str: str) -> tuple[bool, str]:
    try:
        parts = dob_str.split("-")
        if len(parts) != 3:
            return False, "Sana formati YYYY-MM-DD bo'lishi kerak."
        y, m, d = int(parts[0]), int(parts[1]), int(parts[2])
        dob = date(y, m, d)
    except ValueError:
        return False, "Noto'g'ri sana (kabisa yili va 28/29 fevralni tekshiring)."

    today = date.today()
    if dob > today:
        return False, "Kelajakdagi sana kiritilmaydi."
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    if age < 6 or age > 126:
        return False, "Yosh 6 yoshdan 126 yoshgacha bo'lishi kerak."
    return True, "OK"

def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student',
        last_name TEXT NOT NULL,
        first_name TEXT NOT NULL,
        middle_name TEXT NOT NULL,
        birth_date TEXT NOT NULL,
        phone TEXT NOT NULL,
        face_hash TEXT DEFAULT '',
        face_image TEXT DEFAULT '',
        cipher_code TEXT DEFAULT '',
        gender TEXT DEFAULT 'Belgilanmagan',
        status TEXT DEFAULT 'active',
        created_at TEXT NOT NULL
    )
    """)
    try:
        pass
    except Exception:
        pass


    cur.execute("""
    CREATE TABLE IF NOT EXISTS sms_verifications (
        phone TEXT PRIMARY KEY,
        code TEXT NOT NULL,
        attempts_left INTEGER DEFAULT 3,
        send_count INTEGER DEFAULT 1,
        first_sent_ts REAL NOT NULL,
        blocked_until_ts REAL DEFAULT 0
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        role TEXT NOT NULL,
        created_ts REAL NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS subjects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        image_url TEXT NOT NULL,
        teacher_id INTEGER NOT NULL,
        teacher_name TEXT NOT NULL,
        teacher_bio TEXT DEFAULT '',
        teacher_avatar TEXT DEFAULT '',
        ranks_json TEXT NOT NULL,
        questions_json TEXT NOT NULL,
        questions_per_test INTEGER DEFAULT 5,
        pass_score INTEGER DEFAULT 70,
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("PRAGMA table_info(subjects)")
    sub_cols = {r["name"] for r in cur.fetchall()}
    if "questions_per_test" not in sub_cols:
        cur.execute("ALTER TABLE subjects ADD COLUMN time_limit_minutes INTEGER DEFAULT 15")
        cur.execute("ALTER TABLE subjects ADD COLUMN rank_time_limits_json TEXT DEFAULT '{}'")
        cur.execute("ALTER TABLE subjects ADD COLUMN questions_per_test INTEGER DEFAULT 5")
    if "pass_score" not in sub_cols:
        cur.execute("ALTER TABLE subjects ADD COLUMN pass_score INTEGER DEFAULT 70")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS enrollments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        subject_id INTEGER NOT NULL,
        current_rank_idx INTEGER DEFAULT 0,
        current_rank TEXT DEFAULT 'Boshlang‘ich',
        total_score INTEGER DEFAULT 0,
        must_watch_ad INTEGER DEFAULT 0,
        mandatory_ad_seq_idx INTEGER DEFAULT 0,
        attempts_json TEXT DEFAULT '[]',
        UNIQUE(student_id, subject_id)
    )
    """)

    cur.execute("PRAGMA table_info(enrollments)")
    enr_cols = {r["name"] for r in cur.fetchall()}
    if "current_rank_idx" not in enr_cols:
        cur.execute("ALTER TABLE enrollments ADD COLUMN current_rank_idx INTEGER DEFAULT 0")
    if "must_watch_ad" not in enr_cols:
        cur.execute("ALTER TABLE enrollments ADD COLUMN must_watch_ad INTEGER DEFAULT 0")
    if "mandatory_ad_seq_idx" not in enr_cols:
        cur.execute("ALTER TABLE enrollments ADD COLUMN mandatory_ad_seq_idx INTEGER DEFAULT 0")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS mandatory_ad_views (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ad_id INTEGER NOT NULL,
        ad_title TEXT NOT NULL,
        student_id INTEGER NOT NULL,
        student_name TEXT NOT NULL,
        student_username TEXT NOT NULL,
        subject_id INTEGER,
        error_count INTEGER DEFAULT 1,
        sequence_position INTEGER DEFAULT 1,
        viewed_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS ad_view_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ad_id INTEGER NOT NULL,
        ad_title TEXT NOT NULL,
        ad_type TEXT DEFAULT 'regular',
        viewer_id INTEGER NOT NULL,
        viewer_role TEXT DEFAULT 'student',
        cipher_code TEXT DEFAULT '',
        source_mode TEXT DEFAULT 'voluntary_reel',
        subject_id INTEGER,
        watched_seconds INTEGER DEFAULT 0,
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS ads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        media_url TEXT NOT NULL,
        media_type TEXT DEFAULT 'video',
        ad_type TEXT DEFAULT 'regular',
        slot TEXT DEFAULT 'reel',
        created_by_role TEXT DEFAULT 'manager',
        created_at TEXT NOT NULL
    )
    """)
    cur.execute("PRAGMA table_info(ads)")
    ad_cols = {r["name"] for r in cur.fetchall()}
    if "ad_type" not in ad_cols:
        cur.execute("ALTER TABLE ads ADD COLUMN ad_type TEXT DEFAULT 'regular'")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS governance_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        req_type TEXT NOT NULL,
        target_user_id INTEGER,
        requester_id INTEGER,
        payload_json TEXT NOT NULL,
        votes_json TEXT DEFAULT '{}',
        status TEXT DEFAULT 'pending',
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        audience TEXT NOT NULL,
        category TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS ai_memories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        content TEXT NOT NULL,
        tag TEXT DEFAULT 'suhbat',
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS ui_overrides (
        role TEXT PRIMARY KEY,
        accent_color TEXT NOT NULL,
        card_bg TEXT NOT NULL
    )
    """)

    default_themes = [
        ("student", "#0ea5e9", "#0f172a"),
        ("teacher", "#10b981", "#064e3b"),
        ("manager", "#f59e0b", "#451a03"),
        ("chief", "#a855f7", "#2e1065"),
    ]
    for r, ac, bg in default_themes:
        cur.execute("INSERT OR IGNORE INTO ui_overrides (role, accent_color, card_bg) VALUES (?, ?, ?)", (r, ac, bg))

    cur.execute("PRAGMA table_info(users)")
    u_cols = {r["name"] for r in cur.fetchall()}
    if "cipher_code" not in u_cols:
        cur.execute("ALTER TABLE users ADD COLUMN cipher_code TEXT DEFAULT ''")
    if "gender" not in u_cols:
        cur.execute("ALTER TABLE users ADD COLUMN gender TEXT DEFAULT 'Belgilanmagan'")

    cur.execute("SELECT id FROM users WHERE role = 'chief'")
    if not cur.fetchone():
        cur.execute("""
            INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, status, created_at)
            VALUES (?, ?, 'chief', 'Tizim', 'Asosiy', 'Boshqaruv', '2009-09-08', '+998900000000', 'active', ?)
        """, ("Chief@2027", hash_secret("Chief#2027!"), datetime.now(timezone.utc).isoformat()))

    cur.execute("SELECT id FROM users WHERE role = 'manager'")
    if not cur.fetchone():
        cur.execute("""
            INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, status, created_at)
            VALUES (?, ?, 'manager', 'Karimov', 'Azizbek', 'Olimovich', '1995-05-12', '+998901111111', 'active', ?)
        """, ("Admin@1", hash_secret("Admin#1234"), datetime.now(timezone.utc).isoformat()))

    cur.execute("SELECT id FROM users WHERE role = 'teacher'")
    if not cur.fetchone():
        cur.execute("""
            INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, status, created_at)
            VALUES (?, ?, 'teacher', 'Toshmatov', 'Javohir', 'Anvarovich', '1992-03-20', '+998902222222', 'active', ?)
        """, ("Ustoz@1", hash_secret("Ustoz#1234"), datetime.now(timezone.utc).isoformat()))

    cur.execute("SELECT COUNT(*) as c FROM subjects")
    if cur.fetchone()["c"] == 0:
        cur.execute("SELECT id FROM users WHERE role = 'teacher' LIMIT 1")
        t_row = cur.fetchone()
        t_id = t_row["id"] if t_row else 1
        sample_subjects = [
            (
                "",
                "Nikola Tesla tajribalari, Nyuton qonunlari va elektrodinamika bo'yicha darajali testlar.",
                "https://images.unsplash.com/photo-1636466497217-26a8cbeaf0aa?auto=format&fit=crop&w=800&q=80",
                t_id,
                "Javohir Toshmatov",
                "10 yillik tajribaga ega oliy toifali fizika o'qituvchisi.",
                "",
                json.dumps(["Boshlang‘ich", "Master", "Grandmaster", "Epic", "Afsona"], ensure_ascii=False),
                json.dumps([
                    {
                        "id": 1,
                        "rank_level": 0,
                        "type": "closed",
                        "text": "Nyutonning ikkinchi qonuni formulasi qaysi?",
                        "image": "",
                        "options": ["F = m · a", "E = m · c²", "U = I · R", "P = F / S"],
                        "correct": [0]
                    },
                    {
                        "id": 2,
                        "rank_level": 0,
                        "type": "closed",
                        "text": "Elektr tokining o'lchov birligi nima?",
                        "image": "",
                        "options": ["Volt", "Amper", "Om", "Vatt"],
                        "correct": [1]
                    },
                    {
                        "id": 3,
                        "rank_level": 0,
                        "type": "open",
                        "text": "Yorug'likning vakuumdagi tezligi necha km/s ga teng? (raqam yozing)",
                        "image": "",
                        "options": [],
                        "correct_text": "300000"
                    },
                    {
                        "id": 4,
                        "rank_level": 1,
                        "type": "closed",
                        "text": "Zanjirning bir qismi uchun Om qonuni qaysi?",
                        "image": "",
                        "options": ["I = U / R", "I = U · R", "R = U · I", "P = I / U"],
                        "correct": [0]
                    },
                    {
                        "id": 5,
                        "rank_level": 1,
                        "type": "closed",
                        "text": "Erkin tushish tezlanishi g taxminan nechaga teng?",
                        "image": "",
                        "options": ["9.8 m/s²", "3.14 m/s²", "1.6 m/s²", "12.5 m/s²"],
                        "correct": [0]
                    }
                ], ensure_ascii=False),
                2,
                70,
                datetime.now(timezone.utc).isoformat()
            ),
            (
                "",
                "Mantiqiy masalalar, funksiyalar va geometrik shakllar yuzasini hisoblash bo'yicha interaktiv sinov.",
                "https://images.unsplash.com/photo-1635070041078-e363dbe005cb?auto=format&fit=crop&w=800&q=80",
                t_id,
                "Javohir Toshmatov",
                "Olimpiada g'oliblari ustozi.",
                "",
                json.dumps(["Boshlang‘ich", "Bilimdon", "Master", "Grandmaster"], ensure_ascii=False),
                json.dumps([
                    {
                        "id": 1,
                        "rank_level": 0,
                        "type": "closed",
                        "text": "2x + 6 = 14 tenglamaning ildizi nechaga teng?",
                        "image": "",
                        "options": ["3", "4", "5", "7"],
                        "correct": [1]
                    },
                    {
                        "id": 2,
                        "rank_level": 0,
                        "type": "closed",
                        "text": "Uchburchak ichki burchaklari yig'indisi nechaga teng?",
                        "image": "",
                        "options": ["90°", "180°", "270°", "360°"],
                        "correct": [1]
                    },
                    {
                        "id": 3,
                        "rank_level": 1,
                        "type": "closed",
                        "text": "Kvadratning tomoni 5 sm bo'lsa, yuzasi nechaga teng?",
                        "image": "",
                        "options": ["10 sm²", "20 sm²", "25 sm²", "30 sm²"],
                        "correct": [2]
                    }
                ], ensure_ascii=False),
                2,
                75,
                datetime.now(timezone.utc).isoformat()
            ),
            (
                "",
                "Algoritmlar, ma'lumotlar tuzilmasi va sun'iy intellekt asoslari bo'yicha amaliy test.",
                "https://images.unsplash.com/photo-1555066931-4365d14bab8c?auto=format&fit=crop&w=800&q=80",
                t_id,
                "Javohir Toshmatov",
                "Full-stack dasturchi va mentor.",
                "",
                json.dumps(["Junior", "Middle", "Senior", "Architect"], ensure_ascii=False),
                json.dumps([
                    {
                        "id": 1,
                        "rank_level": 0,
                        "type": "closed",
                        "text": "Python'da ro'yxat (list) yaratish uchun qaysi qavslar ishlatiladi?",
                        "image": "",
                        "options": ["( )", "{ }", "[ ]", "< >"],
                        "correct": [2]
                    },
                    {
                        "id": 2,
                        "rank_level": 1,
                        "type": "closed",
                        "text": "Lug'at (dictionary) yaratishda qaysi qavslar ishlatiladi?",
                        "image": "",
                        "options": ["[ ]", "{ }", "( )", "< >"],
                        "correct": [1]
                    }
                ], ensure_ascii=False),
                1,
                80,
                datetime.now(timezone.utc).isoformat()
            )
        ]
        cur.executemany("""
            INSERT INTO subjects (title, description, image_url, teacher_id, teacher_name, teacher_bio, teacher_avatar, ranks_json, questions_json, questions_per_test, pass_score, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, sample_subjects)

    cur.execute("SELECT COUNT(*) as c FROM ads")
    if cur.fetchone()["c"] == 0:
        sample_ads = [
            ("Oddiy Reklama: TESTtolli Olimpiada 2027", "/static/sample_ad.webm", "video", "regular", "banner1", "manager", datetime.now(timezone.utc).isoformat()),
            ("Majburiy Reklama: Yangi Fizika Kurslari", "/static/sample_ad.webm", "video", "mandatory", "banner2", "manager", datetime.now(timezone.utc).isoformat()),
            ("1-Oddiy Reklama: Matematika Marafoni", "/static/sample_ad.webm", "video", "regular", "reel", "manager", datetime.now(timezone.utc).isoformat()),
            ("2-Majburiy Reklama: Python Dasturlash", "/static/sample_ad.webm", "video", "mandatory", "reel", "manager", datetime.now(timezone.utc).isoformat()),
            ("3-Oddiy Reklama: Grantlar va Sovrinlar", "/static/sample_ad.webm", "video", "regular", "reel", "manager", datetime.now(timezone.utc).isoformat()),
        ]
        cur.executemany("""
            INSERT INTO ads (title, media_url, media_type, ad_type, slot, created_by_role, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, sample_ads)

    # Update old broken external sample links in existing DB to local playable video
    cur.execute("""
        UPDATE ads
        SET media_url = '/static/sample_ad.webm'
        WHERE media_url LIKE '%flower.mp4%' OR media_url IS NULL OR TRIM(media_url) = ''
    """)

    cur.execute("SELECT COUNT(*) as c FROM ai_memories")
    if cur.fetchone()["c"] == 0:
        cur.execute(
            "INSERT INTO ai_memories (content, tag, created_at) VALUES (?, ?, ?)",
            ("TESTtolli tizimi ishga tushirildi. Barcha xavfsizlik protokollari faol.", "tizim", datetime.now(timezone.utc).isoformat())
        )

    conn.commit()
    try:
        conn.execute("DELETE FROM subjects WHERE title IN ('Fizika: Mexanika va Elektr', 'Matematika: Algebra va Geometriya', 'Dasturlash: Python va AI Asoslari', '')")
        conn.commit()
    except Exception:
        pass
    conn.close()

init_db()

def get_current_user(request: Request) -> Optional[dict]:
    auth = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "").strip() if auth.startswith("Bearer ") else request.cookies.get("session_token", "")
    if not token:
        return None
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT user_id, role FROM sessions WHERE token = ?", (token,))
    sess = cur.fetchone()
    if not sess:
        conn.close()
        return None
    cur.execute("SELECT * FROM users WHERE id = ? AND status = 'active'", (sess["user_id"],))
    user = cur.fetchone()
    conn.close()
    if not user:
        return None
    u = dict(user)
    u["session_role"] = sess["role"]
    return u

@app.get("/favicon.ico")
def favicon():
    return Response(content=FAVICON_BYTES, media_type="image/png")

@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>TESTtolli</h1><p>index.html topilmadi.</p>", status_code=404)

import urllib.request
import urllib.parse

@app.get("/api/media/proxy")
def api_media_proxy(url: str, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Avtorizatsiya talab qilinadi.")
    import socket, ipaddress
    cleaned_chk = (url or "").strip()
    parsed_chk = urllib.parse.urlparse(cleaned_chk)
    if parsed_chk.scheme and parsed_chk.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Faqat http/https ruxsat etiladi.")
    if parsed_chk.hostname:
        try:
            infos = socket.getaddrinfo(parsed_chk.hostname, parsed_chk.port or (443 if parsed_chk.scheme == "https" else 80))
        except Exception:
            raise HTTPException(status_code=400, detail="Domen manzilini aniqlab bo'lmadi.")
        for info in infos:
            ip_str = info[4][0]
            addr = ipaddress.ip_address(ip_str)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
                raise HTTPException(status_code=403, detail="Ichki manzillarga kirish taqiqlangan.")

    cleaned = (url or "").strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Media URL bo'sh.")
    if cleaned.startswith("/"):
        from fastapi.responses import RedirectResponse
        return RedirectResponse(url=cleaned)
    tg_match = re.match(r"^https?://(?:t\.me|telegram\.me)/([A-Za-z0-9_]+)/(\d+)/?$", cleaned)
    if tg_match:
        cleaned = f"https://t.me/{tg_match.group(1)}/{tg_match.group(2)}?embed=1"
    if not cleaned.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Faqat http/https manzillar qo'llab-quvvatlanadi.")
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Referer": "https://t.me/"
        }
        range_hdr = request.headers.get("range")
        if range_hdr:
            headers["Range"] = range_hdr
        req = urllib.request.Request(cleaned, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            ctype = (resp.headers.get("Content-Type") or "video/mp4").split(";")[0].strip()
            data = resp.read(30 * 1024 * 1024)
            if "text/html" in ctype:
                html_txt = data.decode("utf-8", errors="ignore")
                vid_m = re.search(r'<video[^>]+src=["\']([^"\']+)["\']', html_txt)
                if vid_m:
                    vid_url = vid_m.group(1).replace("&amp;", "&")
                    v_req = urllib.request.Request(vid_url, headers=headers)
                    with urllib.request.urlopen(v_req, timeout=15) as v_resp:
                        v_ctype = (v_resp.headers.get("Content-Type") or "video/mp4").split(";")[0].strip()
                        v_data = v_resp.read(30 * 1024 * 1024)
                        return Response(content=v_data, media_type=v_ctype)
            return Response(content=data, media_type=ctype)
    except Exception:
        # Fallback to built-in playable local ad video so player is never black
        local_fallback = os.path.join(STATIC_DIR, "sample_ad.webm")
        if os.path.exists(local_fallback):
            with open(local_fallback, "rb") as lf:
                return Response(content=lf.read(), media_type="video/webm")
        raise HTTPException(status_code=502, detail="Video yuklanmadi.")

# --- VALIDATION & REGISTRATION ---

class CheckUsernameReq(BaseModel):
    username: str

@app.post("/api/check-username")
def api_check_username(req: CheckUsernameReq):
    ok, msg = validate_custom_chars(req.username, 4, 24, require_symbol=True)
    if not ok:
        return {"valid": False, "available": False, "message": msg}
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (req.username,))
    exists = cur.fetchone() is not None
    conn.close()
    if exists:
        return {"valid": False, "available": False, "message": "Bu nom tizimda band!"}
    return {"valid": True, "available": True, "message": "Nom bo'sh va qoidalarga mos!"}

class SendSmsReq(BaseModel):
    last_name: str
    first_name: str
    middle_name: str
    birth_date: str
    phone: str

@app.post("/api/register/send-sms")
def api_send_sms(req: SendSmsReq):
    for label, val in [("Familiya", req.last_name), ("Ism", req.first_name), ("Sharif", req.middle_name)]:
        ok, msg = validate_fio_field(val)
        if not ok:
            raise HTTPException(status_code=400, detail=f"{label}: {msg}")

    ok_dob, msg_dob = validate_birth_date(req.birth_date)
    if not ok_dob:
        raise HTTPException(status_code=400, detail=msg_dob)

    phone = re.sub(r"\s+", "", req.phone)
    if not re.match(r"^\+?[0-9]{9,15}$", phone):
        raise HTTPException(status_code=400, detail="Telefon raqam noto'g'ri formatda.")

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as c FROM users WHERE phone = ?", (phone,))
    if cur.fetchone()["c"] >= 2:
        conn.close()
        raise HTTPException(status_code=400, detail="Bu telefon raqamga maksimal 2 ta akkaunt ochilgan.")

    now = time.time()
    cur.execute("SELECT * FROM sms_verifications WHERE phone = ?", (phone,))
    row = cur.fetchone()
    if row:
        if row["blocked_until_ts"] > now:
            rem_hours = round((row["blocked_until_ts"] - now) / 3600, 1)
            conn.close()
            raise HTTPException(status_code=429, detail=f"Ushbu raqam 24 soatga bloklangan. Qolgan vaqt: {rem_hours} soat.")
        if row["send_count"] >= 2 and (now - row["first_sent_ts"]) < 86400:
            blocked_until = now + 86400
            cur.execute("UPDATE sms_verifications SET blocked_until_ts = ? WHERE phone = ?", (blocked_until, phone))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=429, detail="2 marta kod yuborildi. 24 soat ichida qayta kod yuborilmaydi.")

    code = f"{secrets.randbelow(900000) + 100000}"
    send_count = (row["send_count"] + 1) if (row and (now - row["first_sent_ts"]) < 86400) else 1
    first_ts = row["first_sent_ts"] if (row and (now - row["first_sent_ts"]) < 86400) else now

    cur.execute("""
        INSERT INTO sms_verifications (phone, code, attempts_left, send_count, first_sent_ts, blocked_until_ts)
        VALUES (?, ?, 3, ?, ?, 0)
        ON CONFLICT(phone) DO UPDATE SET
            code = excluded.code,
            attempts_left = 3,
            send_count = excluded.send_count,
            first_sent_ts = excluded.first_sent_ts,
            blocked_until_ts = 0
    """, (phone, code, send_count, first_ts))
    conn.commit()
    conn.close()

    sms_mode = "demo"
    gateway_note = ""
    eskiz_email = os.environ.get("ESKIZ_EMAIL", "").strip()
    eskiz_password = os.environ.get("ESKIZ_PASSWORD", "").strip()
    eskiz_from = os.environ.get("ESKIZ_FROM", "4546").strip()
    custom_sms_url = os.environ.get("SMS_WEBHOOK_URL", "").strip()
    tg_bot_token = os.environ.get("TG_SMS_BOT_TOKEN", "").strip()
    tg_chat_id = os.environ.get("TG_SMS_CHAT_ID", "").strip()

    try:
        if custom_sms_url:
            payload_bytes = json.dumps({"phone": phone, "code": code, "app": "TESTtolli"}).encode("utf-8")
            wh_req = urllib.request.Request(custom_sms_url, data=payload_bytes, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(wh_req, timeout=8) as r3:
                if r3.status in (200, 201, 202):
                    sms_mode = "webhook"
                    gateway_note = " (Bepul webhook/gateway orqali yuborildi)"
        elif tg_bot_token and tg_chat_id:
            tg_msg = f"🔐 TESTtolli SMS kodi\n📱 Raqam: {phone}\n🔢 Kod: {code} (10 daqiqa amal qiladi)"
            tg_url = f"https://api.telegram.org/bot{tg_bot_token}/sendMessage"
            tg_data = urllib.parse.urlencode({"chat_id": tg_chat_id, "text": tg_msg}).encode("utf-8")
            tg_req = urllib.request.Request(tg_url, data=tg_data)
            with urllib.request.urlopen(tg_req, timeout=8) as r_tg:
                if r_tg.status in (200, 201):
                    sms_mode = "telegram_bot"
                    gateway_note = " (Telegram bildirishnoma boti orqali yuborildi)"
        elif eskiz_email and eskiz_password:
            auth_data = urllib.parse.urlencode({"email": eskiz_email, "password": eskiz_password}).encode("utf-8")
            auth_req = urllib.request.Request("https://notify.eskiz.uz/api/auth/login", data=auth_data)
            with urllib.request.urlopen(auth_req, timeout=8) as r1:
                tok_json = json.loads(r1.read().decode("utf-8"))
                bearer = tok_json.get("data", {}).get("token", "")
            if bearer:
                msg_text = f"TESTtolli tasdiqlash kodi: {code} (10 daqiqa amal qiladi)."
                send_data = urllib.parse.urlencode({
                    "mobile_phone": phone.lstrip("+"),
                    "message": msg_text,
                    "from": eskiz_from
                }).encode("utf-8")
                send_req = urllib.request.Request(
                    "https://notify.eskiz.uz/api/message/sms/send",
                    data=send_data,
                    headers={"Authorization": f"Bearer {bearer}"}
                )
                with urllib.request.urlopen(send_req, timeout=8) as r2:
                    if r2.status in (200, 201):
                        sms_mode = "eskiz"
                        gateway_note = " (Haqiqiy SMS shlyuz orqali yuborildi)"
    except Exception as sms_err:
        gateway_note = f" (SMS shlyuz sozlanmagan yoki vaqtinchalik xato: {sms_err}; demo kod ko'rsatildi)"

    return {
        "status": "sent",
        "sms_mode": sms_mode,
        "expires_in_seconds": 600,
        "send_count": send_count,
                "message": f"6 xonali tasdiqlash kodi yuborildi (10 daqiqa amal qiladi){gateway_note}."
    }

class VerifySmsReq(BaseModel):
    phone: str
    code: str

@app.post("/api/register/verify-sms")
def api_verify_sms(req: VerifySmsReq):
    phone = re.sub(r"\s+", "", req.phone)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM sms_verifications WHERE phone = ?", (phone,))
    row = cur.fetchone()
    now = time.time()
    if not row:
        conn.close()
        raise HTTPException(status_code=400, detail="Avval SMS kod yuboring.")
    if row["blocked_until_ts"] > now:
        conn.close()
        raise HTTPException(status_code=429, detail="Raqam 24 soatga bloklangan.")
    if (now - row["first_sent_ts"]) > 600:
        conn.close()
        raise HTTPException(status_code=400, detail="10 daqiqa vaqt tugadi. Qayta kod so'rang (2-urinish).")

    if row["code"] != req.code.strip():
        left = row["attempts_left"] - 1
        if left <= 0 and row["send_count"] >= 2:
            cur.execute("UPDATE sms_verifications SET attempts_left = 0, blocked_until_ts = ? WHERE phone = ?", (now + 86400, phone))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=429, detail="Kod noto'g'ri kiritildi. 24 soatlik bloklash faollashdi.")
        cur.execute("UPDATE sms_verifications SET attempts_left = ? WHERE phone = ?", (max(0, left), phone))
        conn.commit()
        conn.close()
        raise HTTPException(status_code=400, detail=f"Kod xato! Qolgan urinishlar: {max(0, left)}")

    conn.close()
    return {"status": "verified", "message": "Telefon raqam tasdiqlandi!"}

class CompleteRegisterReq(BaseModel):
    last_name: str
    first_name: str
    middle_name: str
    birth_date: str
    phone: str
    username: str
    password: str
    face_snapshot: str
    gender: str = "Belgilanmagan"

UZ_ALPHABET = [
    "A", "B", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
    "N", "O", "P", "Q", "R", "S", "T", "U", "V", "X", "Y", "Z",
    "Ö", "Ğ", "Ş", "Ç"
]

def calculate_age_from_dob(birth_date_str: str) -> int:
    try:
        dob = datetime.strptime(str(birth_date_str).strip(), "%Y-%m-%d").date()
        today = datetime.now(timezone.utc).date()
        age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
        return max(0, age)
    except Exception:
        return 0

def generate_student_cipher(order_num: int) -> str:
    """
    Rasmiy o'zbek alifbosi tartibida (oxirida Ö, Ğ, Ş, Ç) va shifr qoidasi bo'yicha:
    - 1..9: 1, 2, ..., 9
    - Keyin harflardan raqamlar bittaga ko'p bo'lgan tartibda:
      2 raqam (10..99) + 1 harf -> 10A..99A, ..., 10Z..99Z, 10Ö..99Ö, 10Ğ..99Ğ, 10Ş..99Ş, 10Ç..99Ç
      3 raqam (100..999) + 2 harf -> 100AA..999AA, ...
      va hokazo ((k+1) raqam + k harf).
    """
    if order_num < 1:
        order_num = 1
    if order_num <= 9:
        return str(order_num)

    rem = order_num - 9
    letter_len = 1
    while True:
        digit_len = letter_len + 1
        start_num = 10 ** (digit_len - 1)
        end_num = (10 ** digit_len) - 1
        nums_count = end_num - start_num + 1
        combos_count = len(UZ_ALPHABET) ** letter_len
        stage_total = nums_count * combos_count

        if rem <= stage_total:
            zero_idx = rem - 1
            combo_idx = zero_idx // nums_count
            num_offset = zero_idx % nums_count
            num_val = start_num + num_offset
            letter_part = "".join(
                itertools.islice(
                    ("".join(p) for p in itertools.product(UZ_ALPHABET, repeat=letter_len)),
                    combo_idx, combo_idx + 1
                )
            )
            return f"{num_val}{letter_part}"

        rem -= stage_total
        letter_len += 1

@app.post("/api/register/complete")
def api_register_complete(req: CompleteRegisterReq):
    ok_u, msg_u = validate_custom_chars(req.username, 4, 24, require_symbol=True)
    if not ok_u:
        raise HTTPException(status_code=400, detail=f"Nom xatosi: {msg_u}")
    ok_p, msg_p = validate_custom_chars(req.password, 8, 24, require_symbol=True)
    if not ok_p:
        raise HTTPException(status_code=400, detail=f"Himoya kodi xatosi: {msg_p}")

    if not req.face_snapshot or len(req.face_snapshot) < 100:
        raise HTTPException(status_code=400, detail="Face ID jonli tekshiruvidan o'tilmagan.")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (req.username,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Bu nom allaqachon mavjud.")

    face_digest = hashlib.sha256(req.face_snapshot.encode("utf-8")).hexdigest()[:24]
    face_filename = f"face_{uuid.uuid4().hex[:12]}.jpg"
    face_path = os.path.join(UPLOADS_DIR, face_filename)
    try:
        b64_data = req.face_snapshot.split(",")[-1]
        with open(face_path, "wb") as f:
            f.write(base64.b64decode(b64_data))
        face_url = f"/uploads/{face_filename}"
    except Exception:
        face_url = ""

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'student'")
    order_num = int(cur.fetchone()["c"]) + 1
    cipher_code = generate_student_cipher(order_num)
    now_iso = datetime.now(timezone.utc).isoformat()

    cur.execute("""
        INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, face_hash, face_image, cipher_code, gender, status, created_at)
        VALUES (?, ?, 'student', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
    """, (
        req.username,
        hash_secret(req.password),
        req.last_name,
        req.first_name,
        req.middle_name,
        req.birth_date,
        re.sub(r"\s+", "", req.phone),
        face_digest,
        face_url,
        cipher_code,
        req.gender if req.gender in ("Erkak", "Ayol") else "Belgilanmagan",
        now_iso
    ))
    new_user_id = cur.lastrowid
    token = secrets.token_urlsafe(32)
    cur.execute(
        "INSERT INTO sessions (token, user_id, role, created_ts) VALUES (?, ?, 'student', ?)",
        (token, new_user_id, time.time())
    )
    cur.execute(
        "INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
        (f"🎓 Yangi o'quvchi qo'shildi: {req.first_name} {req.last_name} (@{req.username}) — Shifr: {cipher_code}.", now_iso)
    )
    conn.commit()
    conn.close()
    resp = JSONResponse({
        "status": "created",
        "token": token,
        "role": "student",
        "username": req.username,
        "cipher_code": cipher_code,
        "message": f"Akkaunt yaratildi! Shifr raqamingiz: {cipher_code}"
    })
    resp.set_cookie(
        key="session_token",
        value=token,
        max_age=365 * 24 * 3600,
        httponly=True,
        samesite="lax",
        path="/"
    )
    return resp

# --- LOGIN & SECRET CHIEF SEQUENCE ---

class LoginReq(BaseModel):
    username: str
    password: str

@app.post("/api/login")
def api_login(req: LoginReq):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ? AND status = 'active'", (req.username,))
    user = cur.fetchone()
    if not user or not verify_secret(req.password, user["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Nom yoki himoya kodi noto'g'ri.")

    if user["role"] == "chief":
        conn.close()
        raise HTTPException(status_code=401, detail="Nom yoki himoya kodi noto'g'ri.")

    token = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO sessions (token, user_id, role, created_ts) VALUES (?, ?, ?, ?)",
                (token, user["id"], user["role"], time.time()))
    conn.commit()
    conn.close()
    resp = JSONResponse({"token": token, "role": user["role"], "username": user["username"]})
    resp.set_cookie(
        key="session_token",
        value=token,
        max_age=365 * 24 * 3600,
        httponly=True,
        samesite="lax",
        path="/"
    )
    return resp

@app.post("/api/logout")
def api_logout(request: Request):
    auth = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "").strip() if auth.startswith("Bearer ") else request.cookies.get("session_token", "")
    if token:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        conn.close()
    resp = JSONResponse({"status": "logged_out"})
    resp.delete_cookie("session_token", path="/")
    return resp

class ChiefStepReq(BaseModel):
    step_index: int
    date_value: str

CHIEF_SECRET_DATES = [
    os.getenv("CHIEF_STAGE_DATE_1", "2009-09-08"),
    os.getenv("CHIEF_STAGE_DATE_2", "2026-10-15"),
    os.getenv("CHIEF_STAGE_DATE_3", "2027-01-01"),
]

def get_chief_secret_dates(conn=None):
    own = conn is None
    if own:
        conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        defaults = [
            ("chief_stage_date_1", CHIEF_SECRET_DATES[0]),
            ("chief_stage_date_2", CHIEF_SECRET_DATES[1]),
            ("chief_stage_date_3", CHIEF_SECRET_DATES[2]),
        ]
        out = []
        for k, d in defaults:
            cur.execute("SELECT value FROM system_settings WHERE key = ?", (k,))
            row = cur.fetchone()
            if row and row["value"]:
                out.append(row["value"])
            else:
                cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (k, d))
                out.append(d)
        if own:
            conn.commit()
        return out
    finally:
        if own:
            conn.close()

class ChiefDatesUpdateReq(BaseModel):
    step: int
    date_value: str

@app.post("/api/chief/update-secret-date")
def api_chief_update_secret_date(req: ChiefDatesUpdateReq, request: Request):
    user = get_current_user(request)
    if not user or user["role"] != "chief":
        raise HTTPException(status_code=403, detail="Faqat bosh boshqaruvchi ruxsat etiladi.")
    if req.step not in (1, 2, 3):
        raise HTTPException(status_code=400, detail="Bosqich 1, 2 yoki 3 bo'lishi kerak.")
    val = (req.date_value or "").strip()
    if len(val) != 10 or val[4] != "-" or val[7] != "-":
        raise HTTPException(status_code=400, detail="Sana YYYY-MM-DD formatida bo'lishi kerak.")
    conn = get_db()
    cur = conn.cursor()
    get_chief_secret_dates(conn)
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (f"chief_stage_date_{req.step}", val))
    conn.commit()
    dates = get_chief_secret_dates(conn)
    conn.close()
    return {"status": "ok", "stage_date_1": dates[0], "stage_date_2": dates[1], "stage_date_3": dates[2]}



_CHIEF_MAX_FAILS = 5
_CHIEF_LOCK_SECONDS = 300

def _chief_check_and_reset(user_id: int, step_index: int, date_value: str, secret_dates: List[str]):
    now = time.time()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS chief_login_state (
                user_id INTEGER PRIMARY KEY,
                expected_step INTEGER NOT NULL DEFAULT 0,
                fails INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0.0
            )
        """)
        cur.execute("SELECT expected_step, fails, locked_until FROM chief_login_state WHERE user_id = ?", (user_id,))
        row = cur.fetchone()
        if row:
            expected_step, fails, locked_until = int(row["expected_step"]), int(row["fails"]), float(row["locked_until"])
        else:
            expected_step, fails, locked_until = 0, 0, 0.0
            cur.execute(
                "INSERT INTO chief_login_state (user_id, expected_step, fails, locked_until) VALUES (?, 0, 0, 0.0)",
                (user_id,),
            )

        if locked_until > now:
            conn.commit()
            wait_s = int(locked_until - now)
            raise HTTPException(status_code=429, detail=f"Juda ko'p urinish. {wait_s} soniyadan keyin qayta urining.")

        if step_index != expected_step:
            fails += 1
            if fails >= _CHIEF_MAX_FAILS:
                locked_until = now + _CHIEF_LOCK_SECONDS
                fails = 0
            cur.execute(
                "UPDATE chief_login_state SET expected_step = 0, fails = ?, locked_until = ? WHERE user_id = ?",
                (fails, locked_until, user_id),
            )
            conn.commit()
            raise HTTPException(status_code=400, detail="Bosqich tartibi noto'g'ri. 1-sanadan qaytadan boshlang.")

        if not secrets.compare_digest(date_value, secret_dates[step_index]):
            fails += 1
            if fails >= _CHIEF_MAX_FAILS:
                locked_until = now + _CHIEF_LOCK_SECONDS
                fails = 0
            cur.execute(
                "UPDATE chief_login_state SET expected_step = 0, fails = ?, locked_until = ? WHERE user_id = ?",
                (fails, locked_until, user_id),
            )
            conn.commit()
            raise HTTPException(status_code=401, detail="Sana noto'g'ri. 1-sanadan qaytadan boshlang.")

        if step_index < len(secret_dates) - 1:
            next_step = step_index + 1
            cur.execute(
                "UPDATE chief_login_state SET expected_step = ?, fails = 0, locked_until = 0.0 WHERE user_id = ?",
                (next_step, user_id),
            )
            conn.commit()
            return "step_ok", next_step

        cur.execute(
            "UPDATE chief_login_state SET expected_step = 0, fails = 0, locked_until = 0.0 WHERE user_id = ?",
            (user_id,),
        )
        conn.commit()
        return "chief_unlocked", 0
    finally:
        conn.close()

@app.post("/api/chief-login-step")
def api_chief_step(req: ChiefStepReq, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Avtorizatsiya talab qilinadi.")

    idx = req.step_index
    secret_dates = get_chief_secret_dates()
    if not (0 <= idx < len(secret_dates)):
        raise HTTPException(status_code=400, detail="Bosqich raqami noto'g'ri.")

    status, next_step = _chief_check_and_reset(int(user["id"]), idx, (req.date_value or "").strip(), secret_dates)
    if status == "chief_unlocked":
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE role = 'chief' LIMIT 1")
        chief = cur.fetchone()
        token = secrets.token_urlsafe(32)
        cur.execute("INSERT INTO sessions (token, user_id, role, created_ts) VALUES (?, ?, 'chief', ?)",
                    (token, chief["id"], time.time()))
        conn.commit()
        conn.close()
        return {"status": "chief_unlocked", "token": token, "role": "chief"}
    return {"status": "step_ok", "next_step": next_step}

# --- PLATFORM STATE & ACTIONS ---

@app.get("/api/platform-state")
def api_platform_state(request: Request):
    user = get_current_user(request)
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM ui_overrides")
    themes = {r["role"]: {"accent": r["accent_color"], "bg": r["card_bg"]} for r in cur.fetchall()}

    if not user:
        conn.close()
        return {"authenticated": False, "themes": themes}

    role = user["session_role"]

    cur.execute("SELECT * FROM subjects")
    all_subjects = []
    for s in cur.fetchall():
        sd = dict(s)
        sd["ranks"] = json.loads(sd["ranks_json"])
        sd["questions"] = json.loads(sd["questions_json"])
        cur.execute("SELECT current_rank_idx, current_rank, total_score, student_id FROM enrollments WHERE subject_id = ?", (sd["id"],))
        enrolls = cur.fetchall()
        sd["student_count"] = len(enrolls)
        leaderboard = []
        for e in enrolls:
            cur.execute("SELECT id, cipher_code FROM users WHERE id = ?", (e["student_id"],))
            st = cur.fetchone()
            if st:
                c_code = st["cipher_code"] if "cipher_code" in st.keys() and st["cipher_code"] else ""
                if not c_code:
                    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'student' AND id <= ?", (st["id"],))
                    c_code = generate_student_cipher(max(1, int(cur.fetchone()["c"])))
                    cur.execute("UPDATE users SET cipher_code = ? WHERE id = ?", (c_code, st["id"]))
                leaderboard.append({
                    "cipher_code": c_code,
                    "rank_idx": e["current_rank_idx"],
                    "rank": e["current_rank"],
                    "score": e["total_score"]
                })
        leaderboard.sort(key=lambda x: (x["rank_idx"], x["score"]), reverse=True)
        sd["leaderboard"] = leaderboard
        all_subjects.append(sd)

    cur.execute("SELECT * FROM enrollments WHERE student_id = ?", (user["id"],))
    my_enrollments = []
    enrolled_ids = set()
    for e in cur.fetchall():
        ed = dict(e)
        ed["attempts"] = json.loads(ed["attempts_json"])
        enrolled_ids.add(ed["subject_id"])
        my_enrollments.append(ed)

    cur.execute("SELECT id, title, media_url, media_type, COALESCE(ad_type, 'regular') AS ad_type, slot, created_at FROM ads ORDER BY id DESC")
    ads = [dict(a) for a in cur.fetchall()]

    gov_requests = []
    notifications = []
    ai_memories = []
    users_list = []
    ad_analytics = {"total_views": 0, "mandatory_views": 0, "voluntary_views": 0, "per_ad": [], "interest_by_subject": []}
    mandatory_ad_stats = {
        "total_system_views": 0,
        "total_mandatory_ads": 0,
        "per_ad": [],
        "per_student": [],
        "recent_logs": []
    }

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    active_mgr_count = max(1, cur.fetchone()["c"])
    vote_weight_pct = round(100.0 / active_mgr_count, 2)

    if role in ("manager", "chief"):
        cur.execute("SELECT id, title FROM ads WHERE COALESCE(ad_type, 'regular') = 'mandatory' ORDER BY id ASC")
        m_ads_all = [dict(a) for a in cur.fetchall()]
        cur.execute("SELECT * FROM mandatory_ad_views ORDER BY id DESC")
        all_views = [dict(v) for v in cur.fetchall()]

        per_ad_map = {
            int(a["id"]): {
                "ad_id": int(a["id"]),
                "ad_title": a["title"],
                "total_views": 0,
                "total_errors": 0,
                "students": {}
            }
            for a in m_ads_all
        }
        per_student_map = {}

        for v in all_views:
            aid = int(v["ad_id"])
            sid = int(v["student_id"])
            errs = int(v.get("error_count") or 1)
            if aid not in per_ad_map:
                per_ad_map[aid] = {
                    "ad_id": aid,
                    "ad_title": v.get("ad_title") or f"Reklama #{aid}",
                    "total_views": 0,
                    "total_errors": 0,
                    "students": {}
                }
            ad_entry = per_ad_map[aid]
            ad_entry["total_views"] += 1
            ad_entry["total_errors"] = max(ad_entry["total_errors"], errs)
            st_key = str(sid)
            if st_key not in ad_entry["students"]:
                ad_entry["students"][st_key] = {
                    "student_id": sid,
                    "student_name": v.get("student_name") or v.get("student_username") or f"O'quvchi #{sid}",
                    "username": v.get("student_username") or "",
                    "views_count": 0,
                    "error_count": 0
                }
            ad_entry["students"][st_key]["views_count"] += 1
            ad_entry["students"][st_key]["error_count"] = max(ad_entry["students"][st_key]["error_count"], errs)

            if sid not in per_student_map:
                per_student_map[sid] = {
                    "student_id": sid,
                    "student_name": v.get("student_name") or v.get("student_username") or f"O'quvchi #{sid}",
                    "username": v.get("student_username") or "",
                    "total_views": 0,
                    "error_count": 0,
                    "ads_seen": []
                }
            s_entry = per_student_map[sid]
            s_entry["total_views"] += 1
            s_entry["error_count"] = max(s_entry["error_count"], errs)
            if v.get("ad_title") and v.get("ad_title") not in s_entry["ads_seen"]:
                s_entry["ads_seen"].append(v.get("ad_title"))

        per_ad_list = []
        for item in per_ad_map.values():
            st_list = sorted(item["students"].values(), key=lambda x: x["views_count"], reverse=True)
            per_ad_list.append({
                "ad_id": item["ad_id"],
                "ad_title": item["ad_title"],
                "student_count": len(st_list),
                "total_views": item["total_views"],
                "error_count": item["total_errors"],
                "students": st_list
            })

        mandatory_ad_stats = {
            "total_system_views": len(all_views),
            "total_mandatory_ads": len(m_ads_all),
            "per_ad": per_ad_list,
            "per_student": sorted(per_student_map.values(), key=lambda x: x["total_views"], reverse=True),
            "recent_logs": all_views[:30]
        }
        cur.execute("SELECT * FROM governance_requests ORDER BY id DESC LIMIT 50")
        for g in cur.fetchall():
            gd = dict(g)
            gd["payload"] = json.loads(gd["payload_json"])
            gd["votes"] = json.loads(gd["votes_json"])
            approves = sum(1 for k, v in gd["votes"].items() if k != "_comments" and v == "approve")
            rejects = sum(1 for k, v in gd["votes"].items() if k != "_comments" and v == "reject")
            gd["manager_count"] = active_mgr_count
            gd["vote_weight_pct"] = vote_weight_pct
            gd["approve_pct"] = round(approves * vote_weight_pct, 2)
            gd["reject_pct"] = round(rejects * vote_weight_pct, 2)
            gov_requests.append(gd)

        cur.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 40")
        notifications = [dict(n) for n in cur.fetchall()]


        cur.execute("SELECT * FROM ad_view_logs ORDER BY id DESC LIMIT 300")
        view_rows = [dict(r) for r in cur.fetchall()]
        by_ad = {}
        viewer_subjects = {}
        for r in view_rows:
            aid = int(r["ad_id"])
            if aid not in by_ad:
                by_ad[aid] = {
                    "ad_id": aid,
                    "ad_title": r["ad_title"],
                    "ad_type": r.get("ad_type") or "regular",
                    "total_views": 0,
                    "mandatory_views": 0,
                    "voluntary_views": 0,
                    "last_viewed_at": r["created_at"],
                    "ciphers": set(),
                    "logs": []
                }
            entry = by_ad[aid]
            entry["total_views"] += 1
            if r.get("source_mode") == "mandatory_penalty":
                entry["mandatory_views"] += 1
            else:
                entry["voluntary_views"] += 1
            if r["created_at"] > entry["last_viewed_at"]:
                entry["last_viewed_at"] = r["created_at"]
            cipher = r.get("cipher_code") or f"ID-{r['viewer_id']}"
            entry["ciphers"].add(cipher)
            if len(entry["logs"]) < 15:
                entry["logs"].append({
                    "cipher_code": cipher,
                    "role": r.get("viewer_role") or "student",
                    "source_mode": r.get("source_mode") or "voluntary_reel",
                    "subject_id": r.get("subject_id"),
                    "watched_seconds": r.get("watched_seconds") or 0,
                    "created_at": r["created_at"]
                })
            if r.get("subject_id"):
                viewer_subjects.setdefault(int(r["subject_id"]), set()).add(cipher)

        cur.execute("SELECT id, title FROM subjects")
        sub_titles = {int(s["id"]): s["title"] for s in cur.fetchall()}
        interest_summary = [
            {
                "subject_id": sid,
                "subject_title": sub_titles.get(sid, f"Fan #{sid}"),
                "unique_viewers": len(cset),
                "ciphers": sorted(list(cset))[:10]
            }
            for sid, cset in viewer_subjects.items()
        ]
        interest_summary.sort(key=lambda x: x["unique_viewers"], reverse=True)

        ad_analytics = {
            "total_views": len(view_rows),
            "mandatory_views": sum(1 for r in view_rows if r.get("source_mode") == "mandatory_penalty"),
            "voluntary_views": sum(1 for r in view_rows if r.get("source_mode") != "mandatory_penalty"),
            "per_ad": [
                {
                    "ad_id": v["ad_id"],
                    "ad_title": v["ad_title"],
                    "ad_type": v["ad_type"],
                    "total_views": v["total_views"],
                    "mandatory_views": v["mandatory_views"],
                    "voluntary_views": v["voluntary_views"],
                    "unique_ciphers_count": len(v["ciphers"]),
                    "ciphers": sorted(list(v["ciphers"]))[:12],
                    "last_viewed_at": v["last_viewed_at"],
                    "logs": v["logs"]
                }
                for v in by_ad.values()
            ],
            "interest_by_subject": interest_summary[:8]
        }

        if role == "chief":
            cur.execute("SELECT id, username, role, last_name, first_name, middle_name, birth_date, phone, face_image, status FROM users WHERE role != 'chief'")
            users_list = [dict(u) for u in cur.fetchall()]
            cur.execute("SELECT * FROM ai_memories ORDER BY id DESC")
            ai_memories = [dict(m) for m in cur.fetchall()]
        else:
            cur.execute("SELECT id, username, role, last_name, first_name, middle_name, birth_date, phone, status FROM users WHERE role IN ('student', 'teacher', 'manager') AND status = 'active'")
            users_list = [dict(u) for u in cur.fetchall()]
    else:
        cur.execute("SELECT * FROM notifications WHERE audience IN ('all', ?) ORDER BY id DESC LIMIT 20", (f"student:{user['id']}",))
        notifications = [dict(n) for n in cur.fetchall()]

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'student' AND status = 'active'")
    students_count = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'teacher' AND status = 'active'")
    teachers_count = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    managers_count = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'chief' AND status = 'active'")
    chiefs_count = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM subjects")
    subjects_count = cur.fetchone()["c"]

    platform_news_stats = {
        "students_count": students_count,
        "teachers_count": teachers_count,
        "managers_count": managers_count,
        "chiefs_count": chiefs_count,
        "subjects_count": subjects_count,
    }

    conn.close()

    student_cipher = user["cipher_code"] if "cipher_code" in user.keys() and user["cipher_code"] else ""
    if role == "student" and not student_cipher:
        cur2 = get_db().cursor()
        cur2.execute("SELECT COUNT(*) as c FROM users WHERE role = 'student' AND id <= ?", (user["id"],))
        student_cipher = generate_student_cipher(max(1, int(cur2.fetchone()["c"])))
        cur2.connection.close()

    safe_user = {
        "id": user["id"],
        "username": user["username"],
        "role": role,
        "cipher_code": student_cipher,
        "last_name": user["last_name"],
        "first_name": user["first_name"],
        "middle_name": user["middle_name"],
        "birth_date": user["birth_date"],
        "age": calculate_age_from_dob(user["birth_date"]),
        "gender": user["gender"] if "gender" in user.keys() and user["gender"] else "Belgilanmagan",
        "phone": user["phone"],
        "face_image": user["face_image"] if "face_image" in user.keys() and user["face_image"] else "",
        "created_at": user["created_at"] if "created_at" in user.keys() and user["created_at"] else "",
        "rank_level": user["rank_level"] if "rank_level" in user.keys() and user["rank_level"] else "Boshlang'ich",
    }

    return {
        "authenticated": True,
        "user": safe_user,
        "platform_news_stats": platform_news_stats,
        "themes": themes,
        "manager_count": active_mgr_count,
        "vote_weight_pct": vote_weight_pct,
        "subjects": all_subjects,
        "enrolled_ids": list(enrolled_ids),
        "my_enrollments": my_enrollments,
        "ads": ads,
        "governance_requests": gov_requests,
        "notifications": notifications,
        "users_list": users_list,
        "ai_memories": ai_memories,
        "mandatory_ad_stats": mandatory_ad_stats,
        "ad_analytics": ad_analytics
    }

# --- STUDENT ENROLLMENT, LEVEL-BASED TEST GENERATION & MANDATORY AD ---

@app.post("/api/student/enroll/{subject_id}")
def api_student_enroll(subject_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT ranks_json FROM subjects WHERE id = ?", (subject_id,))
    sub = cur.fetchone()
    if not sub:
        conn.close()
        raise HTTPException(status_code=404, detail="Fan topilmadi.")
    ranks = json.loads(sub["ranks_json"])
    first_rank = ranks[0] if ranks else "Boshlang‘ich"
    cur.execute("""
        INSERT OR IGNORE INTO enrollments (student_id, subject_id, current_rank_idx, current_rank, total_score, must_watch_ad, attempts_json)
        VALUES (?, ?, 0, ?, 0, 0, '[]')
    """, (user["id"], subject_id, first_rank))
    conn.commit()
    conn.close()
    return {"status": "enrolled"}

@app.post("/api/student/clear-ad/{subject_id}")
def api_clear_mandatory_ad(subject_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM ads WHERE COALESCE(ad_type, 'regular') = 'mandatory' ORDER BY id ASC")
    mand_ads = [dict(a) for a in cur.fetchall()]

    cur.execute("SELECT * FROM enrollments WHERE student_id = ? AND subject_id = ?", (user["id"], subject_id))
    enr = cur.fetchone()
    prev_seq = int(enr["mandatory_ad_seq_idx"] or 0) if enr else 0
    seq_pos = prev_seq + 1

    # Count total failed attempts (errors) for this student across enrollments or in this subject
    failed_count = 1
    if enr:
        try:
            atts = json.loads(enr["attempts_json"] or "[]")
            errs = sum(1 for a in atts if isinstance(a, dict) and ("passed" in a) and (not a.get("passed")))
            failed_count = max(1, errs)
        except Exception:
            failed_count = 1

    ad_id = 0
    ad_title = "Majburiy Reklama"
    if mand_ads:
        # 1st failure -> index 0 (1st ad), 2nd -> index 1 (2nd ad), 3rd -> index 2 (3rd ad), 4th -> index 0 (1st ad)...
        picked_idx = (failed_count - 1) % len(mand_ads)
        picked = mand_ads[picked_idx]
        ad_id = int(picked["id"])
        ad_title = picked["title"]

    student_full = f"{user['first_name']} {user['last_name']}".strip() or user["username"]
    cur.execute("""
        INSERT INTO mandatory_ad_views (ad_id, ad_title, student_id, student_name, student_username, subject_id, error_count, sequence_position, viewed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ad_id,
        ad_title,
        user["id"],
        student_full,
        user["username"],
        subject_id,
        failed_count,
        seq_pos,
        datetime.now(timezone.utc).isoformat()
    ))

    cur.execute("""
        UPDATE enrollments
        SET must_watch_ad = 0, mandatory_ad_seq_idx = ?
        WHERE student_id = ? AND subject_id = ?
    """, (seq_pos, user["id"], subject_id))
    conn.commit()
    conn.close()
    return {
        "status": "ad_cleared",
        "ad_id": ad_id,
        "ad_title": ad_title,
        "error_count": failed_count,
        "sequence_position": seq_pos
    }

@app.get("/api/student/start-test/{subject_id}")
def api_start_test_session(subject_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM subjects WHERE id = ?", (subject_id,))
    sub = cur.fetchone()
    if not sub:
        conn.close()
        raise HTTPException(status_code=404, detail="Fan topilmadi.")

    cur.execute("SELECT * FROM enrollments WHERE student_id = ? AND subject_id = ?", (user["id"], subject_id))
    enr = cur.fetchone()
    ranks = json.loads(sub["ranks_json"])
    rank_idx = enr["current_rank_idx"] if enr else 0
    rank_name = ranks[min(rank_idx, len(ranks) - 1)] if ranks else "Boshlang‘ich"
    must_watch_ad = bool(enr["must_watch_ad"]) if enr else False

    all_questions = json.loads(sub["questions_json"])
    level_questions = [q for q in all_questions if int(q.get("rank_level", 0)) == rank_idx]
    pool = level_questions if level_questions else all_questions

    limit = max(1, min(len(pool), int(sub["questions_per_test"] or len(pool))))
    selected = random.sample(pool, limit)

    sanitized = []
    for q in selected:
        opts = list(q.get("options", []))
        if q.get("type") == "closed" and len(opts) > 1:
            correct_indices = set(q.get("correct", []))
            correct_texts = {opts[i] for i in correct_indices if 0 <= i < len(opts)}
            random.shuffle(opts)
            new_correct = [idx for idx, txt in enumerate(opts) if txt in correct_texts]
            q["correct"] = new_correct
        sanitized.append({
            "id": q["id"],
            "type": q["type"],
            "text": q["text"],
            "image": q.get("image", ""),
            "options": opts
        })

    if enr:
        try:
            att_list = json.loads(enr["attempts_json"] or "[]")
            att_list.append({
                "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "pending_session": True,
                "served_questions": [
                    {
                        "id": q["id"],
                        "type": q["type"],
                        "text": q["text"],
                        "options": q["options"],
                        "correct": next((orig["correct"] for orig in json.loads(sub["questions_json"]) if int(orig["id"]) == int(q["id"])), [0]),
                        "correct_text": next((orig.get("correct_text", "") for orig in json.loads(sub["questions_json"]) if int(orig["id"]) == int(q["id"])), "")
                    }
                    for q in selected
                ]
            })
            cur.execute("UPDATE enrollments SET attempts_json = ? WHERE id = ?", (json.dumps(att_list[-20:], ensure_ascii=False), enr["id"]))
            conn.commit()
        except Exception:
            pass
    cur.execute("SELECT id, title, media_url FROM ads WHERE COALESCE(ad_type, 'regular') = 'mandatory' ORDER BY id ASC")
    m_ads = [dict(a) for a in cur.fetchall()]
    conn.close()
    next_mand_ad = None
    if m_ads:
        err_total = 0
        if enr:
            try:
                atts = json.loads(enr["attempts_json"] or "[]")
                err_total = sum(1 for a in atts if isinstance(a, dict) and ("passed" in a) and (not a.get("passed")))
            except Exception:
                err_total = 0
        p_idx = max(0, err_total - 1) % len(m_ads) if err_total > 0 else 0
        next_mand_ad = {
            "id": m_ads[p_idx]["id"],
            "title": m_ads[p_idx]["title"],
            "media_url": m_ads[p_idx]["media_url"],
            "sequence_number": p_idx + 1,
            "total_mandatory_ads": len(m_ads),
            "student_errors": err_total
        }

    return {
        "subject_id": subject_id,
        "title": sub["title"],
        "rank_idx": rank_idx,
        "rank_name": rank_name,
        "pass_score": int(sub["pass_score"] or 70),
        "must_watch_ad": must_watch_ad,
        "next_mandatory_ad": next_mand_ad,
        "total_pool": len(pool),
        "served_count": len(sanitized),
        "time_limit_minutes": int(sub["time_limit_minutes"] if "time_limit_minutes" in sub.keys() and sub["time_limit_minutes"] else 15),
        "questions": sanitized
    }

class SubmitTestReq(BaseModel):
    subject_id: int
    question_ids: List[int]
    answers: Dict[str, Any]

@app.post("/api/student/submit-test")
def api_submit_test(req: SubmitTestReq, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM subjects WHERE id = ?", (req.subject_id,))
    sub = cur.fetchone()
    if not sub:
        conn.close()
        raise HTTPException(status_code=404, detail="Fan topilmadi.")

    all_questions = {int(q["id"]): q for q in json.loads(sub["questions_json"])}
    cur.execute("SELECT * FROM enrollments WHERE student_id = ? AND subject_id = ?", (user["id"], req.subject_id))
    enr_check = cur.fetchone()
    if enr_check:
        try:
            att_list = json.loads(enr_check["attempts_json"] or "[]")
            for att in reversed(att_list):
                if isinstance(att, dict) and att.get("served_questions"):
                    for sq in att["served_questions"]:
                        if int(sq["id"]) in all_questions:
                            all_questions[int(sq["id"])] = sq
                    break
        except Exception:
            pass
    ranks = json.loads(sub["ranks_json"])
    pass_score = int(sub["pass_score"] or 70)

    evaluated_ids = req.question_ids if req.question_ids else list(all_questions.keys())
    correct_count = 0
    for qid in evaluated_ids:
        q = all_questions.get(int(qid))
        if not q:
            continue
        ans = req.answers.get(str(qid))
        if q["type"] == "closed":
            if ans is not None and int(ans) in q.get("correct", []):
                correct_count += 1
        else:
            if ans and str(ans).strip().lower() == str(q.get("correct_text", "")).strip().lower():
                correct_count += 1

    total_q = max(1, len(evaluated_ids))
    score_pct = round((correct_count / total_q) * 100)

    cur.execute("SELECT * FROM enrollments WHERE student_id = ? AND subject_id = ?", (user["id"], req.subject_id))
    enr = cur.fetchone()
    curr_idx = enr["current_rank_idx"] if enr else 0
    passed = score_pct >= pass_score

    if passed:
        next_idx = min(len(ranks) - 1, curr_idx + 1) if ranks else 0
        must_ad = 0
    else:
        next_idx = curr_idx
        must_ad = 1

    new_rank = ranks[next_idx] if ranks else "Boshlang‘ich"
    attempts = json.loads(enr["attempts_json"]) if enr else []
    attempts.append({
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "correct": correct_count,
        "total": total_q,
        "score": score_pct,
        "passed": passed,
        "rank": new_rank
    })

    if enr:
        best_score = max(enr["total_score"], score_pct)
        cur.execute("""
            UPDATE enrollments
            SET current_rank_idx = ?, current_rank = ?, total_score = ?, must_watch_ad = ?, attempts_json = ?
            WHERE id = ?
        """, (next_idx, new_rank, best_score, must_ad, json.dumps(attempts, ensure_ascii=False), enr["id"]))
    else:
        cur.execute("""
            INSERT INTO enrollments (student_id, subject_id, current_rank_idx, current_rank, total_score, must_watch_ad, attempts_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (user["id"], req.subject_id, next_idx, new_rank, score_pct, must_ad, json.dumps(attempts, ensure_ascii=False)))

    conn.commit()
    conn.close()
    return {
        "correct": correct_count,
        "total": total_q,
        "score": score_pct,
        "pass_score": pass_score,
        "passed": passed,
        "must_watch_ad": bool(must_ad),
        "rank": new_rank
    }

class ProfileUpdateReq(BaseModel):
    field: str
    new_value: str

@app.post("/api/profile/request-update")
def api_request_profile_update(req: ProfileUpdateReq, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")

    if req.field not in EDITABLE_PROFILE_FIELDS:
        raise HTTPException(status_code=400, detail="Ruxsat etilmagan maydon.")

    val = req.new_value.strip()
    if req.field == "birth_date":
        ok, msg = validate_birth_date(val)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
    elif req.field in ("first_name", "last_name", "middle_name"):
        ok, msg = validate_fio_field(val)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
    elif req.field == "phone":
        val = re.sub(r"\s+", "", val)
        if not re.match(r"^\+?[0-9]{9,15}$", val):
            raise HTTPException(status_code=400, detail="Telefon raqam noto'g'ri formatda.")
    elif req.field == "username":
        ok, msg = validate_custom_chars(val, 4, 24, require_symbol=True)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
    elif req.field == "password":
        ok, msg = validate_custom_chars(val, 8, 24, require_symbol=True)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
    elif req.field == "face_image":
        if not val or not (val.startswith("/uploads/") or val.startswith("data:image/") or val.startswith("http")):
            raise HTTPException(status_code=400, detail="Noto'g'ri rasm formati.")
        if val.startswith("data:image/"):
            try:
                import base64, uuid
                b64_data = val.split(",")[-1]
                fname = f"avatar_{uuid.uuid4().hex[:12]}.jpg"
                fpath = os.path.join(UPLOADS_DIR, fname)
                with open(fpath, "wb") as f:
                    f.write(base64.b64decode(b64_data))
                val = f"/uploads/{fname}"
            except Exception:
                raise HTTPException(status_code=400, detail="Rasmni saqlashda xatolik.")
    elif req.field == "gender":
        if val not in ("Erkak", "Ayol"):
            raise HTTPException(status_code=400, detail="Jins faqat 'Erkak' yoki 'Ayol' bo'lishi mumkin.")

    conn = get_db()
    cur = conn.cursor()

    if req.field == "username":
        cur.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ?", (val, user["id"]))
        if cur.fetchone():
            conn.close()
            raise HTTPException(status_code=400, detail="Bu kirish nomi allaqachon band.")

    stored_value = hash_secret(val) if req.field == "password" else val
    display_value = "********" if req.field == "password" else val
    old_display = "********" if req.field == "password" else user.get(req.field, "")

    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "field": req.field,
        "old_value": old_display,
        "new_value": display_value,
        "stored_value": stored_value
    }
    cur.execute("""
        INSERT INTO governance_requests (req_type, target_user_id, requester_id, payload_json, votes_json, status, created_at)
        VALUES ('profile_update', ?, ?, ?, '{}', 'pending', ?)
    """, (user["id"], user["id"], json.dumps(payload, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))

    cur.execute("""
        INSERT INTO notifications (audience, category, message, created_at)
        VALUES ('all_staff', 'profile_update', ?, ?)
    """, (f"📝 {user['username']} ({req.field}) ma'lumotini '{display_value}' ga o'zgartirishga ruxsat so'radi.", datetime.now(timezone.utc).isoformat()))

    conn.commit()
    conn.close()
    return {"status": "submitted", "message": "Yangilanish so'rovi yuborildi. Ruxsat berilsa avtomatik yangilanadi."}

# --- TEACHER ACTIONS ---

class CreateSubjectReq(BaseModel):
    title: str
    description: str
    image_url: str
    teacher_bio: str
    ranks: List[str]
    questions_per_test: int = 5
    pass_score: int = 70
    questions: List[Dict[str, Any]]

    rank_time_limits: Optional[Dict[str, int]] = None
@app.post("/api/teacher/subject")
def api_teacher_create_subject(req: CreateSubjectReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("teacher", "manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO subjects (title, description, image_url, teacher_id, teacher_name, teacher_bio, teacher_avatar, ranks_json, questions_json, questions_per_test, pass_score, created_at)
        VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?)
    """, (
        req.title,
        req.description,
        req.image_url or "https://images.unsplash.com/photo-1503676260728-1c00da094a0b?auto=format&fit=crop&w=800&q=80",
        user["id"],
        f"{user['first_name']} {user['last_name']}",
        req.teacher_bio,
        json.dumps(req.ranks or ["Boshlang‘ich", "Master", "Grandmaster"], ensure_ascii=False),
        json.dumps(req.questions, ensure_ascii=False),
        max(1, req.questions_per_test),
        max(1, min(100, req.pass_score)),
        datetime.now(timezone.utc).isoformat()
    ))
    cur.execute(
        "INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
        (f"📚 Yangilik: @{user['username']} yangi fan va test qo'shdi — '{req.title}' ({len(req.questions)} ta savol).", datetime.now(timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()
    return {"status": "created"}

    time_limit_minutes: Optional[int] = 15
class AddQuestionsReq(BaseModel):
    questions_per_test: int
    pass_score: int
    new_questions: List[Dict[str, Any]]

@app.post("/api/teacher/subject/{subject_id}/update-pool")
def api_teacher_update_pool(subject_id: int, req: AddQuestionsReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("teacher", "manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT questions_json FROM subjects WHERE id = ?", (subject_id,))
    sub = cur.fetchone()
    if not sub:
        conn.close()
        raise HTTPException(status_code=404, detail="Fan topilmadi.")
    existing = json.loads(sub["questions_json"])
    next_id = max([int(q["id"]) for q in existing], default=0) + 1
    for q in req.new_questions:
        q["id"] = next_id
        next_id += 1
        existing.append(q)
    cur.execute("""
        UPDATE subjects SET questions_json = ?, questions_per_test = ?, pass_score = ? WHERE id = ?
    """, (json.dumps(existing, ensure_ascii=False), max(1, req.questions_per_test), max(1, min(100, req.pass_score)), subject_id))
    cur.execute(
        "INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
        (f"📝 Yangilik: @{user['username']} #{subject_id} fanga {len(req.new_questions)} ta yangi test savoli qo'shdi (jami: {len(existing)} ta).", datetime.now(timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()
    return {"status": "updated", "total_questions": len(existing)}

@app.delete("/api/teacher/subject/{subject_id}")
def api_teacher_delete_subject(subject_id: int, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("teacher", "manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM subjects WHERE id = ?", (subject_id,))
    cur.execute("DELETE FROM enrollments WHERE subject_id = ?", (subject_id,))
    conn.commit()
    conn.close()
    return {"status": "deleted"}

# --- MANAGER & CHIEF GOVERNANCE ---

    time_limit_minutes: Optional[int] = 15
class CreateStaffReq(BaseModel):
    role: str
    last_name: str
    first_name: str
    middle_name: str
    birth_date: str
    phone: str
    username: str
    password: str

@app.post("/api/admin/create-staff")
def api_create_staff(req: CreateStaffReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    if req.role not in ("teacher", "manager"):
        raise HTTPException(status_code=400, detail="Faqat o'qituvchi yoki boshqaruvchi qo'shish mumkin.")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (req.username,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Bu nom band.")

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    mgr_count = cur.fetchone()["c"]

    if user["session_role"] == "chief" or mgr_count <= 1:
        cur.execute("""
            INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
        """, (req.username, hash_secret(req.password), req.role, req.last_name, req.first_name, req.middle_name, req.birth_date, req.phone, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()
        return {"status": "created", "message": f"{req.role} akkaunti yaratildi!"}

    payload = req.dict()
    payload["password_hash"] = hash_secret(req.password)
    del payload["password"]
    votes = {str(user["id"]): "approve"}
    cur.execute("""
        INSERT INTO governance_requests (req_type, requester_id, payload_json, votes_json, status, created_at)
        VALUES ('create_staff', ?, ?, ?, 'pending', ?)
    """, (user["id"], json.dumps(payload, ensure_ascii=False), json.dumps(votes), datetime.now(timezone.utc).isoformat()))
    conn.commit()
    conn.close()
    return {"status": "pending_vote", "message": "Boshqaruvchilar ovoziga yuborildi (>50% rozilik kerak)."}

class VoteReq(BaseModel):
    decision: str
    comment: str = ""

@app.post("/api/admin/vote/{req_id}")
def api_vote_request(req_id: int, req: VoteReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM governance_requests WHERE id = ?", (req_id,))
    g = cur.fetchone()
    if not g or g["status"] != "pending":
        conn.close()
        raise HTTPException(status_code=400, detail="So'rov topilmadi yoki yakunlangan.")

    payload = json.loads(g["payload_json"])
    votes = json.loads(g["votes_json"])
    comments = votes.get("_comments", []) if isinstance(votes.get("_comments"), list) else []
    now_iso = datetime.now(timezone.utc).isoformat()

    if req.comment and req.comment.strip():
        comments.append({
            "by": user["username"],
            "role": user["session_role"],
            "text": req.comment.strip(),
            "at": now_iso
        })
        votes["_comments"] = comments
        cur.execute(
            "INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
            (f"💬 Izoh: {req.comment.strip()}", now_iso) if user["session_role"] == "chief" else (f"💬 Izoh ({user['session_role']} @{user['username']}): {req.comment.strip()}", now_iso)
        )

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    total_managers = max(1, cur.fetchone()["c"])
    weight_pct = 100.0 / total_managers

    if user["session_role"] == "chief":
        if req.decision not in ("approve", "reject"):
            cur.execute("UPDATE governance_requests SET votes_json = ? WHERE id = ?", (json.dumps(votes, ensure_ascii=False), req_id))
            conn.commit()
            conn.close()
            return {"status": "commented_or_neutral", "message": "Bosh boshqaruvchi aralashmadi (izoh saqlandi)."}
        votes["chief"] = req.decision
        final_decision = "approved" if req.decision == "approve" else "rejected"
        sys_msg = "✅ Tizim ruxsat berdi." if final_decision == "approved" else "❌ Tizim so'rovni rad etdi."
        cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
                    (sys_msg, now_iso))
    else:
        if req.decision in ("approve", "reject"):
            votes[str(user["id"])] = req.decision
        elif req.decision == "neutral":
            votes.pop(str(user["id"]), None)

        approves = sum(1 for k, v in votes.items() if k != "_comments" and k != "chief" and v == "approve")
        rejects = sum(1 for k, v in votes.items() if k != "_comments" and k != "chief" and v == "reject")
        approve_pct = approves * weight_pct
        reject_pct = rejects * weight_pct

        # Tasdiqlanishi uchun rozilar 50% dan qat'iy yuqori va qarshilardan ko'proq bo'lishi shart; teng bo'lsa qarshilar yutadi
        if approve_pct > 50.0 and approve_pct > reject_pct:
            final_decision = "approved"
        elif reject_pct >= 50.0 or (len([k for k in votes if k not in ("_comments", "chief")]) >= total_managers and approve_pct <= reject_pct):
            final_decision = "rejected"
        else:
            cur.execute("UPDATE governance_requests SET votes_json = ? WHERE id = ?", (json.dumps(votes, ensure_ascii=False), req_id))
            conn.commit()
            conn.close()
            return {
                "status": "voted",
                "approves": approves,
                "rejects": rejects,
                "total_managers": total_managers,
                "weight_pct": round(weight_pct, 2),
                "approve_pct": round(approve_pct, 2),
                "reject_pct": round(reject_pct, 2)
            }

    if final_decision == "approved":
        if g["req_type"] == "profile_update":
            field = payload["field"]
            val_to_save = payload.get("stored_value", payload["new_value"])
            if field in ("first_name", "last_name", "middle_name", "birth_date", "phone", "username", "gender", "face_image"):
                cur.execute(f"UPDATE users SET {field} = ? WHERE id = ?", (val_to_save, payload["user_id"]))
            elif field == "password":
                cur.execute("UPDATE users SET password_hash = ? WHERE id = ?", (val_to_save, payload["user_id"]))
            cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
                        (f"✅ @{payload.get('username','')} ma'lumot yangilash ruxsati tasdiqlandi.", now_iso))
        elif g["req_type"] == "create_staff":
            cur.execute("""
                INSERT INTO users (username, password_hash, role, last_name, first_name, middle_name, birth_date, phone, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
            """, (payload["username"], payload["password_hash"], payload["role"], payload["last_name"], payload["first_name"], payload["middle_name"], payload["birth_date"], payload["phone"], now_iso))
            role_uz = "o'qituvchi" if payload["role"] == "teacher" else "boshqaruvchi"
            cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
                        (f"🆕 Yangi {role_uz} qo'shildi: {payload['first_name']} {payload['last_name']} (@{payload['username']}).", now_iso))
        elif g["req_type"] == "add_ad":
            cur.execute("""
                INSERT INTO ads (title, media_url, media_type, ad_type, slot, created_by_role, created_at)
                VALUES (?, ?, 'video', ?, ?, 'manager', ?)
            """, (payload["title"], payload["media_url"], payload["ad_type"], payload["slot"], now_iso))
            ad_kind_uz = "Majburiy reklama" if payload["ad_type"] == "mandatory" else "Oddiy reklama"
            cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
                        (f"🎬 Reklama ruxsat bilan joylandi: '{payload['title']}' ({ad_kind_uz}).", now_iso))
        elif g["req_type"] == "delete_user":
            cur.execute("UPDATE users SET status = 'soft_deleted' WHERE id = ?", (payload["user_id"],))
            cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'delete_warning', ?, ?)",
                        (f"⚠️ Ogohlantirish: {payload['username']} ({payload['role']}) akkaunti o'chirildi.", now_iso))
    else:
        cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)",
                    (f"❌ Rad etildi: '{g['req_type']}' so'rovi bo'yicha qaror qabul qilindi.", now_iso))

    cur.execute("UPDATE governance_requests SET votes_json = ?, status = ? WHERE id = ?", (json.dumps(votes, ensure_ascii=False), final_decision, req_id))
    conn.commit()
    conn.close()
    return {"status": final_decision}

@app.post("/api/admin/request-delete-user/{target_id}")
def api_request_delete_user(target_id: int, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role FROM users WHERE id = ?", (target_id,))
    target = cur.fetchone()
    if not target or target["role"] == "chief":
        conn.close()
        raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi.")

    if user["session_role"] == "chief":
        cur.execute("DELETE FROM users WHERE id = ?", (target_id,))
        conn.commit()
        conn.close()
        return {"status": "permanently_deleted"}

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    mgr_count = cur.fetchone()["c"]
    payload = {"user_id": target["id"], "username": target["username"], "role": target["role"]}

    if mgr_count <= 1:
        cur.execute("UPDATE users SET status = 'soft_deleted' WHERE id = ?", (target_id,))
        cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'soft_delete', ?, ?)",
                    (f"⚠️ Boshqaruvchi {target['username']} ({target['role']}) akkauntini o'chirdi (tiklash mumkin).", datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()
        return {"status": "soft_deleted"}

    votes = {str(user["id"]): "approve"}
    cur.execute("""
        INSERT INTO governance_requests (req_type, target_user_id, requester_id, payload_json, votes_json, status, created_at)
        VALUES ('delete_user', ?, ?, ?, ?, 'pending', ?)
    """, (target_id, user["id"], json.dumps(payload, ensure_ascii=False), json.dumps(votes), datetime.now(timezone.utc).isoformat()))
    conn.commit()
    conn.close()
    return {"status": "pending_vote"}

@app.post("/api/chief/restore-user/{target_id}")
def api_chief_restore_user(target_id: int, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] != "chief":
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE users SET status = 'active' WHERE id = ?", (target_id,))
    conn.commit()
    conn.close()
    return {"status": "restored"}

# --- ADS MANAGEMENT ---

class AddAdReq(BaseModel):
    title: str
    media_url: str
    ad_type: str = "regular"
    slot: str = "reel"


class AdViewLogReq(BaseModel):
    ad_id: int
    source_mode: str = "voluntary_reel"
    subject_id: Optional[int] = None
    watched_seconds: int = 0

@app.post("/api/ads/log-view")
def api_log_ad_view(req: AdViewLogReq, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Kirish talab qilinadi.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, title, COALESCE(ad_type, 'regular') AS ad_type FROM ads WHERE id = ?", (req.ad_id,))
    ad = cur.fetchone()
    if not ad:
        conn.close()
        raise HTTPException(status_code=404, detail="Reklama topilmadi.")
    cur.execute("SELECT cipher_code, role FROM users WHERE id = ?", (user["id"],))
    urow = cur.fetchone()
    cipher_code = (urow["cipher_code"] if urow and urow["cipher_code"] else f"ID-{user['id']}")
    role = (urow["role"] if urow else user.get("session_role", "student"))
    mode = "mandatory_penalty" if req.source_mode == "mandatory_penalty" else "voluntary_reel"
    now_iso = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO ad_view_logs (
            ad_id, ad_title, ad_type, viewer_id, viewer_role, cipher_code,
            source_mode, subject_id, watched_seconds, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ad["id"], ad["title"], ad["ad_type"], user["id"], role, cipher_code,
        mode, req.subject_id, max(0, int(req.watched_seconds or 0)), now_iso
    ))
    conn.commit()
    conn.close()
    return {"status": "logged", "ad_id": ad["id"], "source_mode": mode, "cipher_code": cipher_code}

@app.post("/api/admin/upload-ad")
async def api_upload_ad_file(request: Request, file: UploadFile = File(...)):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    orig_name = file.filename or "reklama.mp4"
    ext = os.path.splitext(orig_name)[1].lower()
    if ext not in (".mp4", ".webm", ".ogg", ".mov", ".m4v", ".avi", ".mkv"):
        ext = ".mp4"
    safe_name = f"ad_{int(time.time())}_{secrets.token_hex(4)}{ext}"
    save_path = os.path.join(UPLOADS_DIR, safe_name)
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Bo'sh fayl yuklandi.")
    with open(save_path, "wb") as out_f:
        out_f.write(content)
    return {"url": f"/uploads/{safe_name}", "filename": orig_name}

@app.post("/api/admin/ads")
def api_add_ad(req: AddAdReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    ad_t = "mandatory" if req.ad_type == "mandatory" else "regular"
    conn = get_db()
    cur = conn.cursor()
    now_iso = datetime.now(timezone.utc).isoformat()
    ad_kind_uz = "Majburiy reklama" if ad_t == "mandatory" else "Oddiy reklama"

    cur.execute("SELECT COUNT(*) as c FROM users WHERE role = 'manager' AND status = 'active'")
    mgr_count = cur.fetchone()["c"]

    if user["session_role"] == "chief" or mgr_count <= 1:
        creator_label = "system" if user["session_role"] == "chief" else "manager"
        cur.execute("""
            INSERT INTO ads (title, media_url, media_type, ad_type, slot, created_by_role, created_at)
            VALUES (?, ?, 'video', ?, ?, ?, ?)
        """, (req.title, req.media_url, ad_t, req.slot, creator_label, now_iso))
        msg_txt = f"🎬 Reklama joylandi: @{user['username']} ({user['session_role']}) '{req.title}' ({ad_kind_uz}) reklamasini qo'shdi."
        cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'news', ?, ?)", (msg_txt, now_iso))
        conn.commit()
        conn.close()
        return {"status": "added"}

    payload = {
        "title": req.title,
        "media_url": req.media_url,
        "ad_type": ad_t,
        "slot": req.slot,
        "requested_by": user["username"]
    }
    votes = {str(user["id"]): "approve"}
    cur.execute("""
        INSERT INTO governance_requests (req_type, requester_id, payload_json, votes_json, status, created_at)
        VALUES ('add_ad', ?, ?, ?, 'pending', ?)
    """, (user["id"], json.dumps(payload, ensure_ascii=False), json.dumps(votes), now_iso))
    cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'ad_request', ?, ?)",
                (f"📢 Reklama qo'yish uchun ruxsat so'raldi: @{user['username']} '{req.title}' ({ad_kind_uz}).", now_iso))
    conn.commit()
    conn.close()
    return {"status": "pending_vote", "message": "Reklama qo'yish so'rovi boshqaruvchilar va bosh boshqaruvchi ruxsatiga yuborildi."}

@app.delete("/api/admin/ads/{ad_id}")
def api_delete_ad(ad_id: int, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT title, COALESCE(ad_type, 'regular') AS ad_type FROM ads WHERE id = ?", (ad_id,))
    ad_row = cur.fetchone()
    ad_title = ad_row["title"] if ad_row else f"#{ad_id}"
    ad_kind_uz = "Majburiy reklama" if (ad_row and ad_row["ad_type"] == "mandatory") else "Oddiy reklama"
    cur.execute("DELETE FROM ads WHERE id = ?", (ad_id,))
    now_iso = datetime.now(timezone.utc).isoformat()
    warn_msg = f"⚠️ Ogohlantirish / O'chirish: @{user['username']} ({user['session_role']}) '{ad_title}' ({ad_kind_uz}) reklamasini o'chirdi."
    cur.execute("INSERT INTO notifications (audience, category, message, created_at) VALUES ('all_staff', 'delete_warning', ?, ?)", (warn_msg, now_iso))
    conn.commit()
    conn.close()
    return {"status": "deleted"}

# --- CHIEF AI ASSISTANT & MEMORY ---

class AiChatReq(BaseModel):
    prompt: str
    image_data: Optional[str] = None

@app.post("/api/chief/ai/chat")
def api_chief_ai_chat(req: AiChatReq, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] != "chief":
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")

    conn = get_db()
    cur = conn.cursor()
    prompt_lower = req.prompt.lower()
    reply_parts = []

    cur.execute("INSERT INTO ai_memories (content, tag, created_at) VALUES (?, 'suhbat', ?)",
                (req.prompt[:250], datetime.now(timezone.utc).isoformat()))

    if req.image_data or "izla" in prompt_lower or "top" in prompt_lower or "yuz" in prompt_lower:
        cur.execute("SELECT id, username, role, last_name, first_name, middle_name, phone, birth_date, status FROM users WHERE role != 'chief'")
        found = [dict(u) for u in cur.fetchall()]
        if req.image_data:
            reply_parts.append(f"🔍 Yuklangan rasm/video tahlil qilindi. Tizimda Face ID ro'yxatidan o'tgan {len(found)} ta foydalanuvchi bazasi tekshirildi.")
        else:
            matches = [u for u in found if any(w in (u["username"] + u["first_name"] + u["last_name"] + u["phone"]).lower() for w in prompt_lower.split() if len(w) > 2)]
            target_list = matches if matches else found[:5]
            summary = ", ".join([f"{u['first_name']} {u['last_name']} (@{u['username']}, {u['role']})" for u in target_list])
            reply_parts.append(f"🔎 Tizimdan topilgan foydalanuvchilar: {summary}")

    if "rang" in prompt_lower or "ko'rinish" in prompt_lower or "dizayn" in prompt_lower:
        target_role = "teacher" if "o'qituvchi" in prompt_lower else ("manager" if "boshqaruvchi" in prompt_lower else "student")
        new_color = "#ec4899" if "pushti" in prompt_lower else ("#06b6d4" if "moviy" in prompt_lower else ("#eab308" if "oltin" in prompt_lower else "#8b5cf6"))
        cur.execute("UPDATE ui_overrides SET accent_color = ? WHERE role = ?", (new_color, target_role))
        reply_parts.append(f"🎨 '{target_role}' akkauntining asosiy urg'u rangi {new_color} ga o'zgartirildi!")

    if not reply_parts:
        cur.execute("SELECT COUNT(*) as c FROM users WHERE role != 'chief'")
        u_cnt = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) as c FROM subjects")
        s_cnt = cur.fetchone()["c"]
        reply_parts.append(f"🤖 Buyruq qabul qilindi va xotiraga saqlandi. Hozirda tizimda {u_cnt} ta foydalanuvchi va {s_cnt} ta faol fan mavjud.")

    conn.commit()
    conn.close()
    return {"reply": "\n".join(reply_parts)}

@app.delete("/api/chief/ai/memory/{mem_id}")
def api_delete_ai_memory(mem_id: int, request: Request):
    user = get_current_user(request)
    if not user or user["session_role"] != "chief":
        raise HTTPException(status_code=403, detail="Ruxsat yo'q.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM ai_memories WHERE id = ?", (mem_id,))
    conn.commit()
    conn.close()
    return {"status": "deleted"}


@app.get("/api/admin/users")
def admin_list_users(user=Depends(get_current_user)):
    if user["role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Faqat boshqaruvchi yoki bosh boshqaruvchi kira oladi.")
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
        subjects = conn.execute("""
            SELECT id, title, teacher_id FROM subjects
            WHERE title IS NOT NULL AND TRIM(title) != ''
              AND title NOT IN (
                  'Fizika: Mexanika va Elektr',
                  'Matematika: Algebra va Geometriya',
                  'Dasturlash: Python va AI Asoslari'
              )
        """).fetchall()
        teacher_subjects = {}
        for s in subjects:
            tid = s["teacher_id"]
            if tid:
                teacher_subjects.setdefault(tid, []).append(s["title"])

        # Compute approval ratio from votes table if present
        vote_ratios = {}
        try:
            vrows = conn.execute("SELECT target_user_id, vote_type FROM votes").fetchall()
            counts = {}
            for vr in vrows:
                tid = vr["target_user_id"] if "target_user_id" in vr.keys() else None
                if tid is None:
                    continue
                vt = (vr["vote_type"] if "vote_type" in vr.keys() else "").lower()
                c = counts.setdefault(tid, {"yes": 0, "no": 0})
                if vt in ("yes", "approve", "for", "roziman"):
                    c["yes"] += 1
                elif vt in ("no", "reject", "against", "noroziman"):
                    c["no"] += 1
            for tid, c in counts.items():
                tot = c["yes"] + c["no"]
                vote_ratios[tid] = (c["yes"] / tot * 100.0) if tot > 0 else 100.0
        except Exception:
            vote_ratios = {}

        users_list = []
        students_cnt = teachers_cnt = managers_cnt = 0
        for r in rows:
            role = r["role"]
            if role in ("chief", "manager") and user["role"] != "chief":
                continue
            if role == "student":
                students_cnt += 1
            elif role == "teacher":
                teachers_cnt += 1
            elif role == "manager":
                managers_cnt += 1
            u = {
                "id": r["id"],
                "username": r["username"] if "username" in r.keys() else "",
                "first_name": r["first_name"] if "first_name" in r.keys() else "",
                "last_name": r["last_name"] if "last_name" in r.keys() else "",
                "middle_name": r["middle_name"] if "middle_name" in r.keys() else "",
                "role": r["role"] if "role" in r.keys() else "",
                "phone": r["phone"] if "phone" in r.keys() else "",
                "birth_date": r["birth_date"] if "birth_date" in r.keys() else "",
                "cipher_code": r["cipher_code"] if "cipher_code" in r.keys() else "",
                "face_image": r["face_image"] if "face_image" in r.keys() and r["face_image"] else "",
                "created_at": r["created_at"] if "created_at" in r.keys() and r["created_at"] else "",
                "rank_level": r["rank_level"] if "rank_level" in r.keys() and r["rank_level"] else "Boshlang'ich",
                "approval_pct": round(vote_ratios.get(r["id"], 100.0), 1),
            }
            u["subjects"] = teacher_subjects.get(r["id"], [])
            users_list.append(u)
        if user["role"] == "manager" and not any(x["id"] == user["id"] for x in users_list):
            users_list.append({
                "id": user["id"],
                "username": user.get("username", ""),
                "first_name": user.get("first_name", ""),
                "last_name": user.get("last_name", ""),
                "middle_name": user.get("middle_name", ""),
                "role": "manager",
                "phone": user.get("phone", ""),
                "birth_date": user.get("birth_date", ""),
                "cipher_code": user.get("cipher_code", ""),
                "face_image": user.get("face_image", ""),
                "created_at": user.get("created_at", ""),
                "rank_level": "Boshqaruv",
                "approval_pct": 100.0,
                "subjects": [],
            })
            managers_cnt += 1
        return {
            "stats": {
                "total": students_cnt + teachers_cnt + managers_cnt,
                "students": students_cnt,
                "teachers": teachers_cnt,
                "managers": managers_cnt,
            },
            "users": users_list,
        }

@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, user=Depends(get_current_user)):
    if user["role"] not in ("manager", "chief"):
        raise HTTPException(status_code=403, detail="Faqat boshqaruvchi yoki bosh boshqaruvchi o'chira oladi.")
    if user_id == user["id"]:
        raise HTTPException(status_code=400, detail="O'zingizning akkauntingizni o'chira olmaysiz.")
    with get_db() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi.")
        if target["role"] in ("chief", "manager") and user["role"] != "chief":
            raise HTTPException(status_code=403, detail="Boshqaruvchini o'chirish mumkin emas.")
        if target["role"] == "chief":
            raise HTTPException(status_code=403, detail="Bosh boshqaruvchini o'chirish mumkin emas.")
        if user["role"] != "chief" and target["role"] in ("teacher", "manager"):
            try:
                vrows = conn.execute("SELECT vote_type FROM votes WHERE target_user_id = ?", (user_id,)).fetchall()
                yes_cnt = sum(1 for vr in vrows if (vr["vote_type"] or "").lower() in ("yes", "approve", "for", "roziman"))
                no_cnt = sum(1 for vr in vrows if (vr["vote_type"] or "").lower() in ("no", "reject", "against", "noroziman"))
                tot = yes_cnt + no_cnt
                if tot == 0 or (yes_cnt / tot) <= 0.5:
                    raise HTTPException(status_code=403, detail="O'chirish uchun rozilar ovozi 50% dan yuqori bo'lishi kerak.")
            except HTTPException:
                raise
            except Exception:
                raise HTTPException(status_code=403, detail="O'chirish uchun ovozlar tasdiqlanmagan.")
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    return {"ok": True, "message": "Foydalanuvchi o'chirildi."}


if __name__ == "__main__":
    import threading
    import webbrowser
    import uvicorn

    url = "http://127.0.0.1:8000"
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"TESTtolli brauzer manzili: {url}")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
