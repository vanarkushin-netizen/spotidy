import os, secrets, hashlib, hmac, base64, json, time, uuid, urllib.parse, urllib.request, urllib.error
import re
import unicodedata
import jwt
from contextlib import contextmanager
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse, HTMLResponse
import html as html_lib
from pathlib import Path
from pydantic import BaseModel, Field
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not configured in Render Environment")

@contextmanager
def db_conn():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10) as conn:
        yield conn


def normalize_track_key(value):
    normalized = unicodedata.normalize("NFKC", str(value or "")).casefold()
    key = "".join(ch for ch in normalized if ch.isalnum())
    return key or "untitled"


def strip_mp3_metadata(raw):
    data = bytes(raw or b"")
    # Remove ID3v2 tags from the beginning; their size is sync-safe.
    while len(data) >= 10 and data[:3] == b"ID3":
        size_bytes = data[6:10]
        if any(value & 0x80 for value in size_bytes):
            break
        tag_size = ((size_bytes[0] & 0x7f) << 21) | ((size_bytes[1] & 0x7f) << 14) | ((size_bytes[2] & 0x7f) << 7) | (size_bytes[3] & 0x7f)
        total = 10 + tag_size
        if total > len(data):
            break
        data = data[total:]

    # Remove common trailing tags, leaving the MP3 frame stream intact.
    changed = True
    while changed:
        changed = False
        if len(data) >= 128 and data[-128:-125] == b"TAG":
            data = data[:-128]
            changed = True
            if len(data) >= 227 and data[-227:-223] == b"TAG+":
                data = data[:-227]
                changed = True
            continue
        if len(data) >= 32 and data[-32:-24] == b"APETAGEX":
            tag_size = int.from_bytes(data[-20:-16], "little", signed=False)
            if 32 <= tag_size <= len(data):
                data = data[:-tag_size]
                changed = True
                continue
        if len(data) >= 15 and data[-9:] == b"LYRICS200":
            size_part = data[-15:-9]
            if size_part.isdigit():
                tag_size = int(size_part.decode("ascii")) + 15
                if 15 <= tag_size <= len(data):
                    tag_start = len(data) - tag_size
                    marker = data.rfind(b"LYRICSBEGIN", tag_start, len(data) - 15)
                    data = data[:marker] if marker >= 0 else data[:tag_start]
                    changed = True
    return data


def looks_like_mp3_frame_stream(data):
    sample = data[:2048]
    for index in range(max(0, len(sample) - 1)):
        first, second = sample[index], sample[index + 1]
        if first == 0xff and (second & 0xe0) == 0xe0 and ((second >> 3) & 0x03) != 0x01:
            return True
    return False


def track_audio_fingerprint(raw, audio_type):
    audio_bytes = bytes(raw or b"")
    mime = (audio_type or "").lower()
    # Inspect the bytes too: a renamed MP3 may be sent with an incorrect browser MIME type.
    if mime in {"audio/mpeg", "audio/mp3"} or audio_bytes.startswith(b"ID3") or looks_like_mp3_frame_stream(audio_bytes):
        stripped = strip_mp3_metadata(audio_bytes)
        if stripped:
            audio_bytes = stripped
    return hashlib.sha256(audio_bytes).hexdigest()


def init_db():
    statements = [
        """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, username TEXT NOT NULL, username_lower TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', premium BOOLEAN NOT NULL DEFAULT FALSE,
            bio TEXT NOT NULL DEFAULT '', avatar TEXT, blocked BOOLEAN NOT NULL DEFAULT FALSE, created BIGINT NOT NULL
        )""",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS banner TEXT",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS artist_name TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS artist_bio TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS artist_since BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE",
        "DROP TABLE IF EXISTS external_tracks",
        """CREATE TABLE IF NOT EXISTS user_library (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            favorite_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
            history_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
            updated BIGINT NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS tracks (
            id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
            artist TEXT NOT NULL, album TEXT NOT NULL DEFAULT '', genre TEXT NOT NULL DEFAULT '',
            lyrics TEXT NOT NULL DEFAULT '', duration DOUBLE PRECISION NOT NULL DEFAULT 0,
            audio_data BYTEA NOT NULL, audio_type TEXT NOT NULL, cover_data BYTEA, cover_type TEXT,
            created BIGINT NOT NULL, approved BOOLEAN NOT NULL DEFAULT TRUE
        )""",
        """CREATE TABLE IF NOT EXISTS track_upload_fingerprints (
            audio_fingerprint TEXT PRIMARY KEY, created BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS track_upload_titles (
            title_key TEXT NOT NULL, artist_key TEXT NOT NULL, created BIGINT NOT NULL,
            PRIMARY KEY(title_key,artist_key)
        )""",
        "CREATE INDEX IF NOT EXISTS track_upload_titles_artist_idx ON track_upload_titles(artist_key)",
        "ALTER TABLE tracks ADD COLUMN IF NOT EXISTS play_count BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE tracks ADD COLUMN IF NOT EXISTS review_status TEXT NOT NULL DEFAULT 'approved'",
        "ALTER TABLE tracks ADD COLUMN IF NOT EXISTS moderation_note TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE tracks ADD COLUMN IF NOT EXISTS reviewed BIGINT",
        "UPDATE users SET artist_since=COALESCE((SELECT MIN(created) FROM tracks WHERE owner_id=users.id),0) WHERE artist_since=0 AND EXISTS(SELECT 1 FROM tracks WHERE owner_id=users.id)",
        "UPDATE tracks SET review_status=CASE WHEN approved THEN 'approved' ELSE 'pending' END WHERE review_status='approved' AND approved=FALSE",
        """CREATE TABLE IF NOT EXISTS playlists (
            id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', public BOOLEAN NOT NULL DEFAULT TRUE,
            track_ids JSONB NOT NULL DEFAULT '[]'::jsonb, created BIGINT NOT NULL
        )""",
        "ALTER TABLE playlists ADD COLUMN IF NOT EXISTS folder TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE playlists ADD COLUMN IF NOT EXISTS collaborators JSONB NOT NULL DEFAULT '[]'::jsonb",
        """CREATE TABLE IF NOT EXISTS artist_follows (
            follower_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            artist_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created BIGINT NOT NULL, PRIMARY KEY(follower_id,artist_id)
        )""",
        """CREATE TABLE IF NOT EXISTS artist_verification_requests (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            reason TEXT NOT NULL, evidence_links TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending', created BIGINT NOT NULL,
            reviewed BIGINT, reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
            review_note TEXT NOT NULL DEFAULT ''
        )""",
        "CREATE UNIQUE INDEX IF NOT EXISTS artist_verification_one_pending_idx ON artist_verification_requests(user_id) WHERE status='pending'",
        """CREATE TABLE IF NOT EXISTS notifications (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL, read BOOLEAN NOT NULL DEFAULT FALSE
        )""",
        """CREATE TABLE IF NOT EXISTS playback_presence (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            track_id TEXT REFERENCES tracks(id) ON DELETE SET NULL,
            playing BOOLEAN NOT NULL DEFAULT FALSE, position DOUBLE PRECISION NOT NULL DEFAULT 0,
            updated BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS media_items (
            id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            media_type TEXT NOT NULL, title TEXT NOT NULL, creator TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '', media_url TEXT NOT NULL, artwork_url TEXT NOT NULL DEFAULT '',
            created BIGINT NOT NULL, approved BOOLEAN NOT NULL DEFAULT FALSE
        )""",
        "CREATE INDEX IF NOT EXISTS notifications_user_created_idx ON notifications(user_id,created DESC)",
        "CREATE INDEX IF NOT EXISTS media_items_type_created_idx ON media_items(media_type,created DESC)",
        """CREATE TABLE IF NOT EXISTS friendships (
            user_id TEXT NOT NULL REFERENCES users(id), friend_id TEXT NOT NULL REFERENCES users(id),
            created BIGINT NOT NULL, PRIMARY KEY(user_id, friend_id)
        )""",
        """CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY, sender_id TEXT NOT NULL REFERENCES users(id),
            recipient_id TEXT NOT NULL REFERENCES users(id), body TEXT NOT NULL, created BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS rooms (
            code TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), track_id TEXT,
            created BIGINT NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE
        )""",
        "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS queue_ids JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS position DOUBLE PRECISION NOT NULL DEFAULT 0",
        "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS playing BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS state_updated BIGINT NOT NULL DEFAULT 0",
        """CREATE TABLE IF NOT EXISTS room_members (
            code TEXT NOT NULL REFERENCES rooms(code), user_id TEXT NOT NULL REFERENCES users(id),
            joined BIGINT NOT NULL, PRIMARY KEY(code, user_id)
        )""",
        "CREATE INDEX IF NOT EXISTS tracks_created_idx ON tracks(created DESC)",
        "CREATE INDEX IF NOT EXISTS playlists_owner_created_idx ON playlists(owner_id, created DESC)",
        "CREATE INDEX IF NOT EXISTS messages_pair_created_idx ON messages(sender_id, recipient_id, created)",
        """CREATE TABLE IF NOT EXISTS admin_logs (
            id BIGSERIAL PRIMARY KEY, actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
            actor_name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
            target_type TEXT NOT NULL DEFAULT '', target_id TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS announcements (
            id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
            active BOOLEAN NOT NULL DEFAULT TRUE, created BIGINT NOT NULL,
            updated BIGINT NOT NULL, created_by TEXT REFERENCES users(id) ON DELETE SET NULL
        )""",
        """CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY, value JSONB NOT NULL, updated BIGINT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS admin_logs_created_idx ON admin_logs(created DESC)",
        "CREATE INDEX IF NOT EXISTS announcements_active_created_idx ON announcements(active, created DESC)",
    ]
    with db_conn() as conn:
        for sql in statements:
            conn.execute(sql)
        conn.execute(
            "INSERT INTO app_settings(key,value,updated) VALUES('registrations_open','true'::jsonb,%s) ON CONFLICT(key) DO NOTHING",
            (int(time.time()),)
        )
        guard_migration = conn.execute("SELECT value FROM app_settings WHERE key='track_upload_guard_backfill_v1'").fetchone()
        if not guard_migration:
            with conn.cursor(name="spotidy_track_guard_backfill") as cursor:
                cursor.execute("SELECT title,artist,audio_data,audio_type,created FROM tracks ORDER BY created ASC")
                while True:
                    batch = cursor.fetchmany(20)
                    if not batch:
                        break
                    for row in batch:
                        fingerprint = track_audio_fingerprint(row["audio_data"], row["audio_type"])
                        title_key = normalize_track_key(row["title"])
                        artist_key = normalize_track_key(row["artist"])
                        created = int(row["created"] or time.time())
                        conn.execute("INSERT INTO track_upload_fingerprints(audio_fingerprint,created) VALUES(%s,%s) ON CONFLICT DO NOTHING", (fingerprint,created))
                        conn.execute("INSERT INTO track_upload_titles(title_key,artist_key,created) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING", (title_key,artist_key,created))
            conn.execute(
                "INSERT INTO app_settings(key,value,updated) VALUES('track_upload_guard_backfill_v1','true'::jsonb,%s) ON CONFLICT(key) DO NOTHING",
                (int(time.time()),)
            )

init_db()

OWNER_NAME = "MrManto"
OWNER_SETUP_KEY = os.getenv("OWNER_SETUP_KEY", "")
JWT_SECRET = os.getenv("JWT_SECRET", secrets.token_urlsafe(48))
TOKEN_TTL = 60 * 60 * 24 * 30
app = FastAPI(title="Spotidy API", version="3.0.0")
configured_origins = [x.strip().rstrip("/") for x in os.getenv("CORS_ORIGINS", "").split(",") if x.strip()]
if "*" in configured_origins:
    allowed_origins = ["*"]
else:
    allowed_origins = sorted(set(configured_origins + [
        "https://vanarkushin-netizen.github.io",
        "https://spotidy-api.onrender.com",
    ]))
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000)
    return salt + "$" + base64.urlsafe_b64encode(digest).decode()

def verify_password(password, stored):
    try:
        salt, _ = stored.split("$", 1)
        return hmac.compare_digest(password_hash(password, salt), stored)
    except Exception:
        return False

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def token_for(uid):
    payload = b64(json.dumps({"sub":uid,"exp":int(time.time())+TOKEN_TTL}).encode())
    sig = b64(hmac.new(JWT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + sig

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Требуется вход")
    try:
        payload, signature = authorization[7:].split(".", 1)
        expected = b64(hmac.new(JWT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            raise ValueError()
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if data["exp"] < time.time():
            raise ValueError()
    except Exception:
        raise HTTPException(401, "Сессия истекла, войдите снова")
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=%s", (data["sub"],)).fetchone()
    if not row or row["blocked"]:
        raise HTTPException(401, "Аккаунт недоступен")
    return row

def public_user(x):
    artist_name = x.get("artist_name","") or ""
    artist_since = int(x.get("artist_since") or 0)
    is_artist = bool(artist_since or artist_name.strip())
    return {"id":x["id"],"username":x["username"],"role":x.get("role","user"),"premium":bool(x.get("premium",False)),
        "bio":x.get("bio",""),"avatar":x.get("avatar"),"banner":x.get("banner"),
        "artist_name":artist_name,"artist_bio":x.get("artist_bio",""),"artist_since":artist_since,
        "is_artist":is_artist,"verified":bool(x.get("verified",False)),"created":x.get("created",0)}

class AuthBody(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=8, max_length=128)
    owner_key: Optional[str] = None

class MessageBody(BaseModel):
    recipient: str
    body: str = Field(min_length=1, max_length=2000)

class PlaylistBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=500)
    public: bool = True
    track_ids: list[str] = Field(default_factory=list)
    folder: str = Field(default="", max_length=80)

class PlaylistCollaboratorBody(BaseModel):
    username: str = Field(min_length=3, max_length=24)

class ProfileBody(BaseModel):
    bio: str = Field(default="", max_length=2000)
    avatar: Optional[str] = Field(default=None, max_length=3200000)
    banner: Optional[str] = Field(default=None, max_length=3200000)
    artist_name: str = Field(default="", max_length=80)
    artist_bio: str = Field(default="", max_length=1000)

class ArtistVerificationBody(BaseModel):
    reason: str = Field(min_length=10, max_length=1500)
    evidence_links: str = Field(default="", max_length=2000)

class ArtistVerificationDecision(BaseModel):
    approved: bool
    note: str = Field(default="", max_length=1000)

class LibraryStateBody(BaseModel):
    favorite_ids: list[str] = Field(default_factory=list, max_length=1000)
    history_ids: list[str] = Field(default_factory=list, max_length=200)

class RoomStateBody(BaseModel):
    track_id: Optional[str] = None
    queue_ids: list[str] = Field(default_factory=list, max_length=100)
    position: float = Field(default=0, ge=0, le=86400)
    playing: bool = False

class AdminUserUpdate(BaseModel):
    premium: Optional[bool] = None
    blocked: Optional[bool] = None

class AdminTrackUpdate(BaseModel):
    approved: bool
    note: str = Field(default="", max_length=500)

class AdminAnnouncementBody(BaseModel):
    title: str = Field(min_length=2, max_length=80)
    body: str = Field(min_length=2, max_length=800)
    active: bool = True

class AdminAnnouncementState(BaseModel):
    active: bool

class AdminSettingsUpdate(BaseModel):
    registrations_open: Optional[bool] = None

class TrackMeta(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    artist: str = Field(min_length=1, max_length=120)
    album: str = Field(default="", max_length=120)
    genre: str = Field(default="", max_length=60)
    lyrics: str = Field(default="", max_length=12000)
    duration: float = 0

@app.get("/")
def root():
    # Serve the actual Spotidy interface from the same Render service as the API.
    # This keeps the website and API on one deployment, so index.html updates go live together.
    frontend = Path(__file__).with_name("index.html")
    if not frontend.is_file():
        raise HTTPException(404, "Frontend index.html was not found on the server")
    return FileResponse(frontend, media_type="text/html")

@app.get("/sw.js")
def service_worker():
    worker = Path(__file__).with_name("sw.js")
    if not worker.is_file():
        raise HTTPException(404, "Service worker was not found")
    return FileResponse(worker, media_type="application/javascript", headers={"Cache-Control":"no-cache"})

@app.get("/api")
def api_info():
    return {"service":"Spotidy API","status":"online","database":"PostgreSQL","owner":OWNER_NAME}

@app.get("/health")
def health():
    try:
        with db_conn() as conn:
            conn.execute("SELECT 1")
        return {"ok":True,"service":"spotidy","database":"postgresql"}
    except Exception:
        raise HTTPException(503, "PostgreSQL недоступна")

@app.post("/api/register")
def register(body: AuthBody):
    with db_conn() as conn:
        setting = conn.execute("SELECT value FROM app_settings WHERE key='registrations_open'").fetchone()
    if setting and setting["value"] is False:
        raise HTTPException(403, "Регистрация временно закрыта администратором Spotidy")
    name = body.username.strip()
    owner = name.casefold() == OWNER_NAME.casefold()
    if owner and (not OWNER_SETUP_KEY or not body.owner_key or not hmac.compare_digest(body.owner_key, OWNER_SETUP_KEY)):
        raise HTTPException(409, "Ник MrManto зарезервирован за владельцем Spotidy")
    if not owner and body.owner_key:
        raise HTTPException(400, "Ключ владельца разрешён только для MrManto")
    uid = str(uuid.uuid4())
    role = "owner" if owner else "user"
    try:
        with db_conn() as conn:
            conn.execute("INSERT INTO users (id,username,username_lower,password_hash,role,created) VALUES (%s,%s,%s,%s,%s,%s)",
                         (uid,name,name.casefold(),password_hash(body.password),role,int(time.time())))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Это имя пользователя уже занято")
    return {"token":token_for(uid),"user":{"id":uid,"username":name,"role":role,"premium":False}}

@app.post("/api/login")
def login(body: AuthBody):
    with db_conn() as conn:
        x = conn.execute("SELECT * FROM users WHERE username_lower=%s", (body.username.strip().casefold(),)).fetchone()
    if not x or not verify_password(body.password, x["password_hash"]):
        raise HTTPException(401, "Неверный логин или пароль")
    if x["blocked"]:
        raise HTTPException(403, "Аккаунт заблокирован")
    return {"token":token_for(x["id"]),"user":public_user(x)}


class DiscordOAuthCodeBody(BaseModel):
    code: str = Field(min_length=8, max_length=2048)


@app.post("/api/discord/token")
def exchange_discord_activity_code(body: DiscordOAuthCodeBody):
    """Exchange a one-time Embedded App SDK OAuth code without exposing the client secret."""
    client_id = os.getenv("DISCORD_CLIENT_ID", "1584821016398405654").strip()
    client_secret = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
    if not client_secret:
        raise HTTPException(503, "Discord OAuth ещё не настроен: добавь DISCORD_CLIENT_SECRET в Render Environment")
    form = {
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "authorization_code",
        "code": body.code,
    }
    request = urllib.request.Request(
        "https://discord.com/api/oauth2/token",
        data=urllib.parse.urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            token_data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            detail = json.loads(error.read().decode("utf-8"))
        except Exception:
            detail = {}
        message = detail.get("error_description") or detail.get("error") or "Discord отклонил OAuth-код"
        raise HTTPException(error.code if 400 <= error.code < 500 else 502, message)
    except Exception:
        raise HTTPException(502, "Не удалось связаться с Discord OAuth")
    access_token = token_data.get("access_token")
    if not access_token:
        raise HTTPException(502, "Discord не вернул access_token")
    return {"access_token": access_token, "token_type": token_data.get("token_type", "Bearer")}


@app.get("/api/me")
def me(u=Depends(current_user)):
    return public_user(u)

@app.put("/api/me/profile")
def update_profile(body: ProfileBody, u=Depends(current_user)):
    for image_value in (body.avatar, body.banner):
        if image_value and not image_value.startswith("data:image/"):
            raise HTTPException(400, "Изображение должно быть в формате image data URL")
    with db_conn() as conn:
        conn.execute(
            """UPDATE users SET bio=%s, avatar=COALESCE(NULLIF(%s,''),avatar),
               banner=COALESCE(NULLIF(%s,''),banner), artist_name=%s, artist_bio=%s WHERE id=%s""",
            (body.bio, body.avatar, body.banner, body.artist_name, body.artist_bio, u["id"])
        )
        updated = conn.execute("SELECT * FROM users WHERE id=%s", (u["id"],)).fetchone()
    return public_user(updated)

@app.get("/api/me/library")
def get_my_library(u=Depends(current_user)):
    with db_conn() as conn:
        row = conn.execute("SELECT favorite_ids,history_ids FROM user_library WHERE user_id=%s", (u["id"],)).fetchone()
    if not row:
        return {"favorite_ids": [], "history_ids": []}
    return {"favorite_ids": row["favorite_ids"] or [], "history_ids": row["history_ids"] or []}

@app.put("/api/me/library")
def save_my_library(body: LibraryStateBody, u=Depends(current_user)):
    favorite_ids = list(dict.fromkeys(body.favorite_ids))[:1000]
    history_ids = list(dict.fromkeys(body.history_ids))[:200]
    with db_conn() as conn:
        valid = conn.execute(
            "SELECT id FROM tracks WHERE approved=TRUE AND id = ANY(%s)",
            (list(set(favorite_ids + history_ids)),)
        ).fetchall()
        allowed = {row["id"] for row in valid}
        favorite_ids = [x for x in favorite_ids if x in allowed]
        history_ids = [x for x in history_ids if x in allowed]
        conn.execute(
            """INSERT INTO user_library(user_id,favorite_ids,history_ids,updated)
               VALUES(%s,%s,%s,%s)
               ON CONFLICT(user_id) DO UPDATE SET favorite_ids=EXCLUDED.favorite_ids,
               history_ids=EXCLUDED.history_ids, updated=EXCLUDED.updated""",
            (u["id"], Jsonb(favorite_ids), Jsonb(history_ids), int(time.time()))
        )
    return {"ok": True, "favorite_ids": favorite_ids, "history_ids": history_ids}

def require_owner(u):
    if u.get("role") != "owner":
        raise HTTPException(403, "Только владелец Spotidy может выполнять это действие")
    return u

def write_admin_log(conn, actor, action, target_type="", target_id="", details=""):
    conn.execute(
        """INSERT INTO admin_logs(actor_id,actor_name,action,target_type,target_id,details,created)
           VALUES(%s,%s,%s,%s,%s,%s,%s)""",
        (actor["id"],actor["username"],action,target_type,target_id,details,int(time.time()))
    )

@app.get("/api/admin/overview")
def admin_overview(u=Depends(current_user)):
    require_owner(u)
    now = int(time.time())
    today_start = now - (now % 86400)
    week_start = today_start - 6 * 86400
    with db_conn() as conn:
        users = conn.execute(
            """SELECT u.id,u.username,u.role,u.premium,u.blocked,u.created,
                      COUNT(DISTINCT t.id)::int AS track_count,
                      COUNT(DISTINCT p.id)::int AS playlist_count
               FROM users u
               LEFT JOIN tracks t ON t.owner_id=u.id
               LEFT JOIN playlists p ON p.owner_id=u.id
               GROUP BY u.id ORDER BY u.created DESC"""
        ).fetchall()
        tracks = conn.execute(
            """SELECT t.id,t.owner_id,u.username AS owner_name,t.title,t.artist,t.album,t.genre,
                      t.approved,t.review_status,t.moderation_note,t.play_count,t.created
               FROM tracks t JOIN users u ON u.id=t.owner_id
               ORDER BY t.created DESC"""
        ).fetchall()
        counts = conn.execute(
            """SELECT
               (SELECT COUNT(*)::int FROM users) AS users_total,
               (SELECT COUNT(*)::int FROM users WHERE created >= %s) AS users_today,
               (SELECT COUNT(*)::int FROM users WHERE created >= %s) AS users_week,
               (SELECT COUNT(*)::int FROM tracks) AS tracks_total,
               (SELECT COUNT(*)::int FROM tracks WHERE review_status='pending') AS tracks_pending,
               (SELECT COUNT(*)::int FROM tracks WHERE review_status='rejected') AS tracks_rejected,
               (SELECT COUNT(*)::int FROM tracks WHERE approved=TRUE) AS tracks_approved,
               (SELECT COALESCE(SUM(play_count),0)::bigint FROM tracks WHERE approved=TRUE) AS plays_total,
               (SELECT COUNT(*)::int FROM playlists) AS playlists_total,
               (SELECT COUNT(*)::int FROM messages) AS messages_total,
               (SELECT COUNT(*)::int FROM rooms WHERE active=TRUE) AS rooms_active,
               (SELECT COALESCE(SUM(jsonb_array_length(favorite_ids)),0)::int FROM user_library) AS favorites_total,
               (pg_database_size(current_database()) / 1048576.0)::numeric(12,2) AS storage_mb""",
            (today_start,week_start)
        ).fetchone()
        weekly_rows = conn.execute(
            """SELECT to_char(date_trunc('day',to_timestamp(created)),'YYYY-MM-DD') AS day,
                      COUNT(*)::int AS total
               FROM users WHERE created >= %s
               GROUP BY 1 ORDER BY 1""",
            (week_start,)
        ).fetchall()
        settings = conn.execute(
            "SELECT value FROM app_settings WHERE key='registrations_open'"
        ).fetchone()
        top_uploaders = conn.execute(
            """SELECT u.username,COUNT(t.id)::int AS total
               FROM users u JOIN tracks t ON t.owner_id=u.id
               GROUP BY u.id ORDER BY total DESC,u.username LIMIT 5"""
        ).fetchall()
    weekly_map = {x["day"]:int(x["total"]) for x in weekly_rows}
    weekly = []
    for offset in range(6,-1,-1):
        stamp = today_start - offset * 86400
        day = time.strftime("%Y-%m-%d",time.gmtime(stamp))
        weekly.append({"day":day,"total":weekly_map.get(day,0)})
    return {
        "stats":dict(counts or {}),
        "weekly":weekly,
        "top_uploaders":[{"username":x["username"],"total":int(x["total"])} for x in top_uploaders],
        "registrations_open":True if not settings else bool(settings["value"]),
        "users":[
            {"id":x["id"],"username":x["username"],"role":x["role"],
             "premium":bool(x["premium"]),"blocked":bool(x["blocked"]),
             "created":x["created"],"track_count":int(x["track_count"] or 0),
             "playlist_count":int(x["playlist_count"] or 0)}
            for x in users
        ],
        "tracks":[
            {"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],
             "title":x["title"],"artist":x["artist"],"album":x["album"],
             "genre":x["genre"],"approved":bool(x["approved"]),
             "review_status":x.get("review_status") or ("approved" if x["approved"] else "pending"),
             "moderation_note":x.get("moderation_note") or "",
             "play_count":int(x.get("play_count") or 0),"created":x["created"]}
            for x in tracks
        ]
    }

@app.get("/api/admin/activity")
def admin_activity(limit: int = 100, u=Depends(current_user)):
    require_owner(u)
    limit = max(1,min(int(limit),250))
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT id,actor_name,action,target_type,target_id,details,created
               FROM admin_logs ORDER BY created DESC,id DESC LIMIT %s""",
            (limit,)
        ).fetchall()
    return [
        {"id":x["id"],"actor_name":x["actor_name"],"action":x["action"],
         "target_type":x["target_type"],"target_id":x["target_id"],
         "details":x["details"],"created":x["created"]}
        for x in rows
    ]

@app.get("/api/admin/announcements")
def admin_list_announcements(u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT id,title,body,active,created,updated
               FROM announcements ORDER BY created DESC LIMIT 100"""
        ).fetchall()
    return [
        {"id":x["id"],"title":x["title"],"body":x["body"],
         "active":bool(x["active"]),"created":x["created"],"updated":x["updated"]}
        for x in rows
    ]

@app.get("/api/announcements")
def public_announcements():
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT id,title,body,created FROM announcements
               WHERE active=TRUE ORDER BY created DESC LIMIT 3"""
        ).fetchall()
    return [
        {"id":x["id"],"title":x["title"],"body":x["body"],"created":x["created"]}
        for x in rows
    ]

@app.post("/api/admin/announcements")
def admin_create_announcement(body: AdminAnnouncementBody, u=Depends(current_user)):
    require_owner(u)
    now = int(time.time())
    announcement_id = str(uuid.uuid4())
    with db_conn() as conn:
        conn.execute(
            """INSERT INTO announcements(id,title,body,active,created,updated,created_by)
               VALUES(%s,%s,%s,%s,%s,%s,%s)""",
            (announcement_id,body.title.strip(),body.body.strip(),body.active,now,now,u["id"])
        )
        write_admin_log(conn,u,"Создано объявление","Объявление",announcement_id,body.title.strip())
    return {"ok":True,"id":announcement_id}

@app.put("/api/admin/announcements/{announcement_id}")
def admin_update_announcement(announcement_id: str, body: AdminAnnouncementState, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row = conn.execute(
            """UPDATE announcements SET active=%s,updated=%s
               WHERE id=%s RETURNING title""",
            (body.active,int(time.time()),announcement_id)
        ).fetchone()
        if not row:
            raise HTTPException(404,"Объявление не найдено")
        write_admin_log(conn,u,"Изменён статус объявления","Объявление",announcement_id,
                        ("Опубликовано: " if body.active else "Скрыто: ")+row["title"])
    return {"ok":True}

@app.delete("/api/admin/announcements/{announcement_id}")
def admin_delete_announcement(announcement_id: str, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row = conn.execute(
            "DELETE FROM announcements WHERE id=%s RETURNING title",
            (announcement_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404,"Объявление не найдено")
        write_admin_log(conn,u,"Удалено объявление","Объявление",announcement_id,row["title"])
    return {"ok":True}

@app.get("/api/admin/settings")
def admin_get_settings(u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row = conn.execute(
            "SELECT value FROM app_settings WHERE key='registrations_open'"
        ).fetchone()
    return {"registrations_open":True if not row else bool(row["value"])}

@app.put("/api/admin/settings")
def admin_update_settings(body: AdminSettingsUpdate, u=Depends(current_user)):
    require_owner(u)
    if body.registrations_open is None:
        raise HTTPException(400,"Нет настроек для сохранения")
    with db_conn() as conn:
        conn.execute(
            """INSERT INTO app_settings(key,value,updated)
               VALUES('registrations_open',%s,%s)
               ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated=EXCLUDED.updated""",
            (Jsonb(body.registrations_open),int(time.time()))
        )
        write_admin_log(conn,u,"Изменены настройки","Настройки","registrations_open",
                        "Регистрация "+("открыта" if body.registrations_open else "закрыта"))
    return {"ok":True,"registrations_open":body.registrations_open}

@app.put("/api/admin/users/{user_id}")
def admin_update_user(user_id: str, body: AdminUserUpdate, u=Depends(current_user)):
    require_owner(u)
    if body.premium is None and body.blocked is None:
        raise HTTPException(400, "Нет изменений для сохранения")
    if user_id == u["id"] and body.blocked is True:
        raise HTTPException(400,"Нельзя заблокировать собственный аккаунт")
    with db_conn() as conn:
        updated = conn.execute(
            """UPDATE users SET premium=COALESCE(%s,premium), blocked=COALESCE(%s,blocked)
               WHERE id=%s RETURNING *""",
            (body.premium,body.blocked,user_id)
        ).fetchone()
        if updated:
            changes = []
            if body.premium is not None: changes.append("Premium: "+("включён" if body.premium else "выключен"))
            if body.blocked is not None: changes.append("Статус: "+("заблокирован" if body.blocked else "активен"))
            write_admin_log(conn,u,"Изменён пользователь","Пользователь",user_id,", ".join(changes))
    if not updated:
        raise HTTPException(404, "Пользователь не найден")
    return public_user(updated) | {"blocked": bool(updated["blocked"])}

@app.get("/api/admin/tracks/{track_id}/preview")
def admin_preview_track(track_id: str, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row = conn.execute("SELECT audio_data,audio_type FROM tracks WHERE id=%s",(track_id,)).fetchone()
    if not row:
        raise HTTPException(404,"Трек не найден")
    return StreamingResponse(iter([bytes(row["audio_data"])]),
        media_type=row["audio_type"] or "audio/mpeg",
        headers={"Cache-Control":"no-store"})

@app.put("/api/admin/tracks/{track_id}")
def admin_update_track(track_id: str, body: AdminTrackUpdate, u=Depends(current_user)):
    require_owner(u)
    status = "approved" if body.approved else "rejected"
    note = "" if body.approved else body.note.strip()
    with db_conn() as conn:
        row = conn.execute(
            """UPDATE tracks SET approved=%s,review_status=%s,moderation_note=%s,reviewed=%s
               WHERE id=%s RETURNING title,artist""",
            (body.approved,status,note,int(time.time()),track_id)
        ).fetchone()
        if not row:
            raise HTTPException(404,"Трек не найден")
        write_admin_log(conn,u,"Трек одобрен" if body.approved else "Трек отклонён",
            "Трек",track_id,row["title"]+" — "+row["artist"]+(("; Причина: "+note) if note else ""))
        if body.approved:
            followers=conn.execute("SELECT follower_id FROM artist_follows WHERE artist_id=(SELECT owner_id FROM tracks WHERE id=%s)",(track_id,)).fetchall()
            for follower in followers:
                add_notification(conn,follower["follower_id"],"release","Новый релиз",row["artist"]+" выпустил(а) трек «"+row["title"]+"».",track_id)
    return {"ok":True,"status":status,"moderation_note":note}

@app.delete("/api/admin/tracks/{track_id}")
def admin_delete_track(track_id: str, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row = conn.execute("DELETE FROM tracks WHERE id=%s RETURNING title,artist", (track_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Трек не найден")
        conn.execute(
            """UPDATE playlists SET track_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(track_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb)""", (track_id,)
        )
        conn.execute(
            """UPDATE user_library SET favorite_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(favorite_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb), history_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(history_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb)""", (track_id,track_id)
        )
        write_admin_log(conn,u,"Удалён трек","Трек",track_id,row["title"]+" — "+row["artist"])
    return {"ok": True}

@app.post("/api/tracks/{track_id}/play")
def count_track_play(track_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        row = conn.execute(
            "UPDATE tracks SET play_count=play_count+1 WHERE id=%s AND approved=TRUE RETURNING play_count",
            (track_id,)
        ).fetchone()
    if not row:
        raise HTTPException(404,"Опубликованный трек не найден")
    return {"ok":True,"play_count":int(row["play_count"])}

@app.get("/api/artists")
def list_artists(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT users.id,users.artist_name,users.artist_bio,users.avatar,users.banner,
                      users.artist_since,users.verified,users.created,
                      COUNT(tracks.id)::int AS track_count,
                      COALESCE(SUM(tracks.play_count),0)::bigint AS total_plays,
                      (SELECT COUNT(*)::int FROM artist_follows WHERE artist_id=users.id) AS follower_count
               FROM users LEFT JOIN tracks ON tracks.owner_id=users.id AND tracks.approved=TRUE
               WHERE users.blocked=FALSE AND (users.artist_since>0 OR users.artist_name<>'')
               GROUP BY users.id ORDER BY total_plays DESC,users.created DESC"""
        ).fetchall()
    return [{"id":x["id"],"artist_name":x["artist_name"],"artist_bio":x["artist_bio"],
        "avatar":x["avatar"],"banner":x["banner"],"artist_since":int(x["artist_since"] or 0),
        "verified":bool(x["verified"]),"created":x["created"],
        "track_count":int(x["track_count"] or 0),"total_plays":int(x["total_plays"] or 0),
        "follower_count":int(x["follower_count"] or 0)} for x in rows]

@app.get("/api/artists/{artist_id}")
def get_artist(artist_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        artist=conn.execute("SELECT * FROM users WHERE id=%s AND blocked=FALSE AND (artist_since>0 OR artist_name<>'')",(artist_id,)).fetchone()
        if not artist: raise HTTPException(404,"Исполнитель не найден")
        tracks=conn.execute(
            """SELECT tracks.*,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS owner_name,users.verified AS owner_verified FROM tracks
               JOIN users ON users.id=tracks.owner_id
               WHERE tracks.owner_id=%s AND tracks.approved=TRUE ORDER BY tracks.created DESC""",
            (artist_id,)
        ).fetchall()
        stats=conn.execute(
            """SELECT COUNT(*)::int AS track_count,COALESCE(SUM(play_count),0)::bigint AS total_plays
               FROM tracks WHERE owner_id=%s AND approved=TRUE""",(artist_id,)
        ).fetchone()
        followers=conn.execute("SELECT COUNT(*)::int AS amount FROM artist_follows WHERE artist_id=%s",(artist_id,)).fetchone()
    return {"artist":public_user(artist),"track_count":int(stats["track_count"] or 0),
        "total_plays":int(stats["total_plays"] or 0),"follower_count":int(followers["amount"] or 0),
        "tracks":[catalog_track_payload(x) for x in tracks]}


@app.get("/api/users")
def list_users(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM users WHERE blocked=FALSE ORDER BY username").fetchall()
    return [public_user(x) for x in rows]

@app.get("/api/friends")
def get_friends(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("""SELECT users.* FROM users JOIN friendships ON users.id=friendships.friend_id
                               WHERE friendships.user_id=%s AND users.blocked=FALSE ORDER BY users.username""", (u["id"],)).fetchall()
    return [public_user(x) for x in rows]

@app.get("/api/blend/{username}")
def get_blend(username: str, u=Depends(current_user)):
    with db_conn() as conn:
        friend = conn.execute(
            """SELECT users.* FROM users JOIN friendships ON friendships.friend_id=users.id
               WHERE friendships.user_id=%s AND users.username_lower=%s AND users.blocked=FALSE""",
            (u["id"], username.casefold())
        ).fetchone()
        if not friend:
            raise HTTPException(403, "Blend доступен только с добавленным другом")
        own_library = conn.execute("SELECT favorite_ids,history_ids FROM user_library WHERE user_id=%s", (u["id"],)).fetchone()
        friend_library = conn.execute("SELECT favorite_ids,history_ids FROM user_library WHERE user_id=%s", (friend["id"],)).fetchone()
        rows = conn.execute(
            """SELECT t.id,t.title,t.artist,t.album,t.genre,t.lyrics,t.duration,t.created,
                      t.cover_data IS NOT NULL AS has_cover,COALESCE(NULLIF(u.artist_name,''),'Исполнитель') AS owner_name,u.verified AS owner_verified,t.owner_id
               FROM tracks t JOIN users u ON u.id=t.owner_id
               WHERE t.approved=TRUE ORDER BY t.created DESC LIMIT 500"""
        ).fetchall()

    own_favs = set((own_library or {}).get("favorite_ids") or [])
    own_history = set((own_library or {}).get("history_ids") or [])
    friend_favs = set((friend_library or {}).get("favorite_ids") or [])
    friend_history = set((friend_library or {}).get("history_ids") or [])
    genre_counts = {}
    by_id = {}
    for track in rows:
        tid = track["id"]
        by_id[tid] = track
        genre = (track.get("genre") or "").strip().casefold()
        if not genre:
            continue
        genre_counts.setdefault(genre, [0, 0])
        if tid in own_favs or tid in own_history:
            genre_counts[genre][0] += 1
        if tid in friend_favs or tid in friend_history:
            genre_counts[genre][1] += 1

    ranked = []
    for track in rows:
        tid = track["id"]
        genre = (track.get("genre") or "").strip().casefold()
        own_score = (4 if tid in own_favs else 0) + (1 if tid in own_history else 0)
        friend_score = (4 if tid in friend_favs else 0) + (1 if tid in friend_history else 0)
        shared = genre_counts.get(genre, [0, 0])
        score = own_score + friend_score + min(4, (shared[0] + shared[1]) * 0.35)
        ranked.append((score, track["created"], track))
    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)

    top_genres = sorted(
        ((genre, counts[0] + counts[1]) for genre, counts in genre_counts.items()),
        key=lambda item: item[1], reverse=True
    )[:3]
    result = []
    for score, _, track in ranked[:60]:
        result.append({
            "id":track["id"],"owner_id":track["owner_id"],"owner_name":track["owner_name"],
            "title":track["title"],"artist":track["artist"],"album":track["album"],
            "genre":track["genre"],"lyrics":track["lyrics"],"duration":track["duration"],
            "audio_url":"/api/public/tracks/"+track["id"]+"/audio",
            "cover_url":"/api/public/tracks/"+track["id"]+"/cover" if track["has_cover"] else None,
            "created":track["created"],"blend_score":round(score, 2)
        })
    return {"friend":public_user(friend),"tracks":result,"top_genres":[x[0] for x in top_genres]}

@app.post("/api/friends/{username}")
def add_friend(username: str, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT * FROM users WHERE username_lower=%s AND blocked=FALSE", (username.casefold(),)).fetchone()
        if not x:
            raise HTTPException(404, "Пользователь не найден")
        if x["id"] == u["id"]:
            raise HTTPException(400, "Нельзя добавить самого себя")
        now = int(time.time())
        conn.execute("INSERT INTO friendships(user_id,friend_id,created) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING", (u["id"],x["id"],now))
        conn.execute("INSERT INTO friendships(user_id,friend_id,created) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING", (x["id"],u["id"],now))
    return {"ok":True}

@app.delete("/api/friends/{username}")
def remove_friend(username: str, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT id FROM users WHERE username_lower=%s", (username.casefold(),)).fetchone()
        if x:
            conn.execute("DELETE FROM friendships WHERE (user_id=%s AND friend_id=%s) OR (user_id=%s AND friend_id=%s)", (u["id"],x["id"],x["id"],u["id"]))
    return {"ok":True}

@app.get("/api/messages/{username}")
def get_messages(username: str, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT * FROM users WHERE username_lower=%s", (username.casefold(),)).fetchone()
        if not x:
            raise HTTPException(404, "Пользователь не найден")
        rows = conn.execute("""SELECT m.*, s.username AS sender, r.username AS recipient
            FROM messages m JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.recipient_id
            WHERE (m.sender_id=%s AND m.recipient_id=%s) OR (m.sender_id=%s AND m.recipient_id=%s)
            ORDER BY m.created LIMIT 500""", (u["id"],x["id"],x["id"],u["id"])).fetchall()
    return [{"id":m["id"],"sender_id":m["sender_id"],"recipient_id":m["recipient_id"],"body":m["body"],"created":m["created"],"sender":m["sender"],"recipient":m["recipient"]} for m in rows]

@app.post("/api/messages")
def send_message(body: MessageBody, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT * FROM users WHERE username_lower=%s AND blocked=FALSE", (body.recipient.casefold(),)).fetchone()
        if not x:
            raise HTTPException(404, "Получатель не найден")
        if x["id"] == u["id"]:
            raise HTTPException(400, "Нельзя отправить сообщение самому себе")
        mid = str(uuid.uuid4())
        conn.execute("INSERT INTO messages(id,sender_id,recipient_id,body,created) VALUES(%s,%s,%s,%s,%s)", (mid,u["id"],x["id"],body.body.strip(),int(time.time())))
        add_notification(conn,x["id"],"message","Новое сообщение",u["username"]+": "+body.body.strip()[:300],u["username"])
    return {"ok":True,"id":mid}

@app.get("/api/playlists")
def list_playlists(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("""SELECT p.*, u.username AS owner_name,
            COALESCE((SELECT jsonb_agg(jsonb_build_object('id',cu.id,'username',cu.username))
                FROM users cu WHERE p.collaborators ? cu.id), '[]'::jsonb) AS collaborator_users
            FROM playlists p JOIN users u ON u.id=p.owner_id
            WHERE p.public=TRUE OR p.owner_id=%s OR p.collaborators ? %s
            ORDER BY p.created DESC""", (u["id"],u["id"])).fetchall()
    return [{"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],
        "name":x["name"],"description":x["description"],"folder":x.get("folder",""),
        "public":bool(x["public"]),"track_ids":x["track_ids"],"created":x["created"],
        "collaborators":x.get("collaborators") or [],
        "collaborator_users":x.get("collaborator_users") or []} for x in rows]

@app.post("/api/playlists")
def create_playlist(body: PlaylistBody, u=Depends(current_user)):
    pid = str(uuid.uuid4())
    with db_conn() as conn:
        conn.execute("""INSERT INTO playlists(id,owner_id,name,description,public,track_ids,folder,created)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
            (pid,u["id"],body.name.strip(),body.description,body.public,Jsonb(body.track_ids),body.folder.strip(),int(time.time())))
    return {"id":pid,"ok":True}

@app.put("/api/playlists/{playlist_id}")
def update_playlist(playlist_id: str, body: PlaylistBody, u=Depends(current_user)):
    with db_conn() as conn:
        cur = conn.execute("""UPDATE playlists SET name=%s,description=%s,public=%s,track_ids=%s,folder=%s
            WHERE id=%s AND (owner_id=%s OR collaborators ? %s)""",
            (body.name.strip(),body.description,body.public,Jsonb(body.track_ids),body.folder.strip(),playlist_id,u["id"],u["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Плейлист не найден или нет прав")
    return {"ok":True}

@app.post("/api/playlists/{playlist_id}/collaborators")
def add_playlist_collaborator(playlist_id: str, body: PlaylistCollaboratorBody, u=Depends(current_user)):
    with db_conn() as conn:
        playlist = conn.execute("SELECT owner_id FROM playlists WHERE id=%s", (playlist_id,)).fetchone()
        if not playlist:
            raise HTTPException(404, "Плейлист не найден")
        if playlist["owner_id"] != u["id"]:
            raise HTTPException(403, "Только владелец может приглашать участников")
        target = conn.execute("SELECT id,username FROM users WHERE username_lower=%s", (body.username.strip().lower(),)).fetchone()
        if not target:
            raise HTTPException(404, "Пользователь не найден")
        if target["id"] == u["id"]:
            raise HTTPException(400, "Ты уже владелец плейлиста")
        conn.execute("""UPDATE playlists
            SET collaborators=CASE WHEN collaborators ? %s THEN collaborators ELSE collaborators || %s END
            WHERE id=%s AND owner_id=%s""",
            (target["id"],Jsonb([target["id"]]),playlist_id,u["id"]))
    return {"ok":True,"username":target["username"]}

@app.delete("/api/playlists/{playlist_id}/collaborators/{username}")
def remove_playlist_collaborator(playlist_id: str, username: str, u=Depends(current_user)):
    with db_conn() as conn:
        playlist = conn.execute("SELECT owner_id FROM playlists WHERE id=%s", (playlist_id,)).fetchone()
        if not playlist:
            raise HTTPException(404, "Плейлист не найден")
        if playlist["owner_id"] != u["id"]:
            raise HTTPException(403, "Только владелец может удалять участников")
        target = conn.execute("SELECT id FROM users WHERE username_lower=%s", (username.strip().lower(),)).fetchone()
        if not target:
            raise HTTPException(404, "Пользователь не найден")
        conn.execute("""UPDATE playlists SET collaborators=COALESCE(
            (SELECT jsonb_agg(value) FROM jsonb_array_elements_text(collaborators) AS item(value) WHERE value <> %s),
            '[]'::jsonb) WHERE id=%s AND owner_id=%s""", (target["id"],playlist_id,u["id"]))
    return {"ok":True}

@app.delete("/api/playlists/{playlist_id}")
def delete_playlist(playlist_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        cur=conn.execute("DELETE FROM playlists WHERE id=%s AND owner_id=%s", (playlist_id,u["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Плейлист не найден или нет прав")
    return {"ok":True}

@app.post("/api/tracks")
async def upload_track(meta: str = Form(...), audio: UploadFile=File(...), cover: Optional[UploadFile]=File(None), u=Depends(current_user)):
    try:
        data = TrackMeta(**json.loads(meta))
    except Exception:
        raise HTTPException(400, "Некорректные данные трека")
    allowed = {"audio/mpeg","audio/mp3","audio/mp4","audio/aac","audio/ogg","audio/wav","audio/x-wav","audio/flac","audio/webm"}
    extension_types = {
        ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".mp4": "audio/mp4",
        ".aac": "audio/aac", ".ogg": "audio/ogg", ".oga": "audio/ogg",
        ".wav": "audio/wav", ".flac": "audio/flac", ".webm": "audio/webm"
    }
    audio_type = (audio.content_type or "").lower()
    if audio_type not in allowed:
        audio_type = extension_types.get(Path(audio.filename or "").suffix.lower(), "")
    if audio_type not in allowed:
        raise HTTPException(415, "Неподдерживаемый формат аудио. Используй MP3, M4A, AAC, OGG, WAV или FLAC.")
    raw = await audio.read(25*1024*1024+1)
    if len(raw) > 25*1024*1024:
        raise HTTPException(413, "Максимальный размер аудио — 25 МБ")
    audio_fingerprint = track_audio_fingerprint(raw, audio_type)
    title_key = normalize_track_key(data.title)
    artist_key = normalize_track_key(data.artist)
    cover_raw, cover_type = None, None
    if cover:
        cover_raw = await cover.read(5*1024*1024+1)
        if len(cover_raw) > 5*1024*1024:
            raise HTTPException(413, "Обложка слишком большая")
        cover_type = cover.content_type or "image/jpeg"
        if not cover_type.startswith("image/"):
            raise HTTPException(415, "Файл обложки должен быть изображением")
    tid = str(uuid.uuid4())
    now = int(time.time())
    with db_conn() as conn:
        fingerprint_added = conn.execute(
            "INSERT INTO track_upload_fingerprints(audio_fingerprint,created) VALUES(%s,%s) ON CONFLICT DO NOTHING RETURNING audio_fingerprint",
            (audio_fingerprint,now)
        ).fetchone()
        if not fingerprint_added:
            raise HTTPException(409, "Этот аудиофайл уже загружали в Spotidy. Переименование файла, изменение обложки или MP3-тегов не сделает его новым треком.")
        title_added = conn.execute(
            "INSERT INTO track_upload_titles(title_key,artist_key,created) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING RETURNING title_key",
            (title_key,artist_key,now)
        ).fetchone()
        if not title_added:
            raise HTTPException(409, "У этого исполнителя уже есть трек с таким названием. Повторная загрузка не принята.")
        conn.execute("""INSERT INTO tracks(id,owner_id,title,artist,album,genre,lyrics,duration,audio_data,audio_type,cover_data,cover_type,created,approved,review_status)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,FALSE,'pending')""",
            (tid,u["id"],data.title,data.artist,data.album,data.genre,data.lyrics,data.duration,raw,audio_type,cover_raw,cover_type,now))
        conn.execute("UPDATE users SET artist_since=CASE WHEN artist_since=0 THEN %s ELSE artist_since END WHERE id=%s",(now,u["id"]))
    return {"id":tid,"ok":True,"status":"pending","message":"Трек отправлен на модерацию."}

@app.put("/api/tracks/{track_id}")
def update_track(track_id: str, body: TrackMeta, u=Depends(current_user)):
    with db_conn() as conn:
        cur = conn.execute(
            """UPDATE tracks SET title=%s,artist=%s,album=%s,genre=%s,lyrics=%s,duration=%s
               WHERE id=%s AND owner_id=%s""",
            (body.title,body.artist,body.album,body.genre,body.lyrics,body.duration,track_id,u["id"])
        )
        if cur.rowcount == 0:
            raise HTTPException(404, "Трек не найден или нет прав")
    return {"ok": True}

@app.delete("/api/tracks/{track_id}")
def delete_track(track_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        cur = conn.execute("DELETE FROM tracks WHERE id=%s AND owner_id=%s", (track_id,u["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Трек не найден или нет прав")
        conn.execute(
            """UPDATE playlists SET track_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(track_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb)""",
            (track_id,)
        )
        conn.execute(
            """UPDATE user_library SET favorite_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(favorite_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb),
               history_ids=COALESCE(
               (SELECT jsonb_agg(v) FROM jsonb_array_elements_text(history_ids) AS x(v) WHERE v<>%s),
               '[]'::jsonb)""",
            (track_id,track_id)
        )
    return {"ok": True}

def catalog_track_payload(x):
    return {
        "id":x["id"],"owner_id":x["owner_id"],"owner_name":x.get("owner_name","Исполнитель"),"owner_verified":bool(x.get("owner_verified",False)),
        "title":x["title"],"artist":x["artist"],"album":x["album"],
        "genre":x["genre"],"lyrics":x["lyrics"],"duration":x["duration"],
        "play_count":int(x.get("play_count") or 0),
        "review_status":x.get("review_status") or ("approved" if x.get("approved") else "pending"),
        "moderation_note":x.get("moderation_note") or "",
        "audio_url":"/api/public/tracks/"+x["id"]+"/audio" if x.get("approved") else None,
        "cover_url":"/api/public/tracks/"+x["id"]+"/cover" if x["cover_data"] is not None and x.get("approved") else None,
        "created":x["created"],
    }

@app.get("/api/catalog")
def paged_catalog(limit: int = 36, offset: int = 0, q: str = "", mine: bool = False, u=Depends(current_user)):
    # Only send the metadata needed for the visible catalog/search page.
    limit = max(1, min(int(limit), 60))
    offset = max(0, min(int(offset), 1000000))
    query = str(q or "").strip()[:100]
    pattern = "%"+query+"%"
    where = "((%s=TRUE AND t.owner_id=%s) OR (%s=FALSE AND t.approved=TRUE)) AND (%s='' OR concat_ws(' ',t.title,t.artist,t.album,t.genre,u.username) ILIKE %s)"
    params = (mine,u["id"],mine,query,pattern)
    with db_conn() as conn:
        total_row = conn.execute(
            "SELECT COUNT(*) AS total FROM tracks t JOIN users u ON u.id=t.owner_id WHERE "+where,
            params
        ).fetchone()
        rows = conn.execute(
            "SELECT t.*,COALESCE(NULLIF(u.artist_name,''),'Исполнитель') AS owner_name,u.verified AS owner_verified FROM tracks t JOIN users u ON u.id=t.owner_id WHERE "+where+
            " ORDER BY t.created DESC LIMIT %s OFFSET %s",
            params+(limit,offset)
        ).fetchall()
    return {
        "items":[catalog_track_payload(x) for x in rows],
        "total":int(total_row["total"] if total_row else 0),
        "limit":limit,"offset":offset
    }

@app.get("/api/tracks/lookup")
def lookup_tracks(ids: str = "", u=Depends(current_user)):
    # Resolve only the IDs referenced by playlists, likes or listening history.
    requested = list(dict.fromkeys(x.strip() for x in str(ids or "").split(",") if x.strip()))[:250]
    if not requested:
        return {"items":[]}
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT t.*,COALESCE(NULLIF(u.artist_name,''),'Исполнитель') AS owner_name,u.verified AS owner_verified FROM tracks t
               JOIN users u ON u.id=t.owner_id
               WHERE t.approved=TRUE AND t.id=ANY(%s)""",
            (requested,)
        ).fetchall()
    return {"items":[catalog_track_payload(x) for x in rows]}

@app.get("/api/discover")
def discover_for_user(hour: int = 12, u=Depends(current_user)):
    # Discovery runs here, not in the browser. Work is capped to the newest 320
    # approved tracks so large libraries do not require a full browser-side sort.
    hour = max(0, min(int(hour), 23))
    with db_conn() as conn:
        library = conn.execute(
            "SELECT favorite_ids,history_ids FROM user_library WHERE user_id=%s",
            (u["id"],)
        ).fetchone()
        rows = conn.execute(
            """SELECT t.*,COALESCE(NULLIF(u.artist_name,''),'Исполнитель') AS owner_name,u.verified AS owner_verified FROM tracks t
               JOIN users u ON u.id=t.owner_id
               WHERE t.approved=TRUE ORDER BY t.created DESC LIMIT 320"""
        ).fetchall()

    favorites = list((library or {}).get("favorite_ids") or [])
    history_ids = list((library or {}).get("history_ids") or [])
    by_id = {x["id"]:x for x in rows}
    recent_rows = [by_id[x] for x in history_ids[:40] if x in by_id]
    favorite_rows = [by_id[x] for x in favorites[:60] if x in by_id]

    genre_counts = {}
    for item in recent_rows + favorite_rows:
        genre = str(item.get("genre") or "").strip().lower()
        if genre:
            genre_counts[genre] = genre_counts.get(genre, 0) + 1
    preferred_genre = max(genre_counts, key=genre_counts.get) if genre_counts else ""
    listened_artists = {
        str(x.get("artist") or "").strip().lower()
        for x in recent_rows + favorite_rows if x.get("artist")
    }

    week_key = time.strftime("%Y-%W", time.gmtime())
    def stable_order(item, seed):
        key = str(item["id"]) + ":" + str(seed)
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    history_set = set(history_ids)
    favorite_set = set(favorites)
    weekly_candidates = [
        x for x in rows if x["id"] not in history_set and x["id"] not in favorite_set
    ]
    if len(weekly_candidates) < 5:
        weekly_candidates = [x for x in rows if x["id"] not in history_set]
    if not weekly_candidates:
        weekly_candidates = rows
    weekly = sorted(weekly_candidates, key=lambda x:stable_order(x,week_key))[:12]

    now = int(time.time())
    release_candidates = [
        x for x in rows
        if str(x.get("artist") or "").strip().lower() in listened_artists
        and now-int(x.get("created") or 0) <= 45*86400
    ]
    if len(release_candidates) < 4:
        release_candidates = [x for x in rows if now-int(x.get("created") or 0) <= 45*86400]
    if not release_candidates:
        release_candidates = rows
    release = sorted(release_candidates, key=lambda x:(-int(x.get("created") or 0),stable_order(x,week_key)))[:12]

    morning = ["chill","acoustic","ambient","lofi","jazz","класс","спокой","акуст"]
    daytime = ["pop","dance","hip","electro","поп","танц","рэп"]
    evening = ["rock","indie","pop","electro","рок","инди"]
    night = ["ambient","lofi","jazz","classical","chill","лоуфай","джаз","класс"]
    desired = morning if hour < 11 else daytime if hour < 17 else evening if hour < 21 else night
    day_candidates = [
        x for x in rows
        if any(tag in str(x.get("genre") or "").lower() for tag in desired)
        or (preferred_genre and str(x.get("genre") or "").lower() == preferred_genre)
    ]
    if len(day_candidates) < 4:
        day_candidates = rows
    day_key = time.strftime("%Y-%m-%d", time.gmtime()) + ":" + str(hour//4)
    daylist = sorted(day_candidates, key=lambda x:stable_order(x,day_key))[:12]

    return {
        "weekly":[catalog_track_payload(x) for x in weekly],
        "release":[catalog_track_payload(x) for x in release],
        "daylist":[catalog_track_payload(x) for x in daylist],
        "hour":hour,
        "based_on":"history_and_favorites"
    }

@app.get("/api/tracks")
def list_tracks(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("""SELECT t.*, COALESCE(NULLIF(u.artist_name,''),'Исполнитель') AS owner_name,u.verified AS owner_verified FROM tracks t JOIN users u ON u.id=t.owner_id
            WHERE t.approved=TRUE ORDER BY t.created DESC""").fetchall()
    return [{"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],"title":x["title"],"artist":x["artist"],"album":x["album"],"genre":x["genre"],"lyrics":x["lyrics"],"duration":x["duration"],"audio_url":"/api/tracks/"+x["id"]+"/audio","cover_url":"/api/tracks/"+x["id"]+"/cover" if x["cover_data"] is not None else None,"created":x["created"]} for x in rows]

def stream_bytes(data, media_type):
    if data is None:
        raise HTTPException(404, "Файл не найден")
    return StreamingResponse(iter([bytes(data)]), media_type=media_type)

@app.get("/api/tracks/{track_id}/audio")
def track_audio(track_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT audio_data,audio_type FROM tracks WHERE id=%s AND approved=TRUE", (track_id,)).fetchone()
    if not x:
        raise HTTPException(404, "Трек не найден")
    return stream_bytes(x["audio_data"], x["audio_type"] or "audio/mpeg")

@app.get("/api/tracks/{track_id}/cover")
def track_cover(track_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        x = conn.execute("SELECT cover_data,cover_type FROM tracks WHERE id=%s AND approved=TRUE", (track_id,)).fetchone()
    if not x or x["cover_data"] is None:
        raise HTTPException(404, "Обложка не найдена")
    return stream_bytes(x["cover_data"], x["cover_type"] or "image/jpeg")

@app.get("/api/public/tracks/{track_id}/cover")
def public_track_cover(track_id: str):
    # Approved track covers are public media; browser caching avoids repeated downloads.
    with db_conn() as conn:
        x = conn.execute(
            "SELECT cover_data,cover_type FROM tracks WHERE id=%s AND approved=TRUE",
            (track_id,)
        ).fetchone()
    if not x or x["cover_data"] is None:
        raise HTTPException(404, "Обложка не найдена")
    return StreamingResponse(
        iter([bytes(x["cover_data"])]),
        media_type=x["cover_type"] or "image/jpeg",
        headers={"Cache-Control": "public, max-age=86400"}
    )

@app.get("/api/public/tracks/{track_id}/audio")
def public_track_audio(track_id: str, range_header: Optional[str] = Header(default=None, alias="Range")):
    # Approved catalog tracks are public; support HTTP byte ranges for fast start and seeking.
    with db_conn() as conn:
        x = conn.execute(
            "SELECT audio_data,audio_type FROM tracks WHERE id=%s AND approved=TRUE",
            (track_id,)
        ).fetchone()
    if not x:
        raise HTTPException(404, "Трек не найден")

    data = bytes(x["audio_data"])
    total = len(data)
    start, end = 0, total - 1
    status_code = 200
    headers = {
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=3600",
        "Content-Length": str(total),
    }
    if range_header:
        import re
        match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if not match or (not match.group(1) and not match.group(2)):
            raise HTTPException(416, "Некорректный диапазон", headers={"Content-Range": f"bytes */{total}"})
        first, last = match.groups()
        if not first:
            suffix = int(last)
            if suffix <= 0:
                raise HTTPException(416, "Некорректный диапазон", headers={"Content-Range": f"bytes */{total}"})
            start = max(total - suffix, 0)
        else:
            start = int(first)
        end = min(int(last), total - 1) if last else total - 1
        if start >= total or start > end:
            raise HTTPException(416, "Диапазон вне файла", headers={"Content-Range": f"bytes */{total}"})
        headers["Content-Range"] = f"bytes {start}-{end}/{total}"
        headers["Content-Length"] = str(end - start + 1)
        status_code = 206

    return StreamingResponse(
        iter([data[start:end + 1]]),
        status_code=status_code,
        media_type=x["audio_type"] or "audio/mpeg",
        headers=headers,
    )

class PresenceBody(BaseModel):
    track_id: Optional[str] = None
    playing: bool = False
    position: float = Field(default=0, ge=0, le=86400)

class MediaItemBody(BaseModel):
    media_type: str = Field(pattern="^(podcast|audiobook|video)$")
    title: str = Field(min_length=1, max_length=160)
    creator: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=2000)
    media_url: str = Field(min_length=8, max_length=2000)
    artwork_url: str = Field(default="", max_length=2000)

def add_notification(conn, user_id, kind, title, body="", target=""):
    conn.execute(
        "INSERT INTO notifications(id,user_id,kind,title,body,target,created) VALUES(%s,%s,%s,%s,%s,%s,%s)",
        (str(uuid.uuid4()),user_id,kind,title[:160],body[:500],target[:500],int(time.time()))
    )

@app.get("/api/me/artist-verification")
def my_artist_verification(u=Depends(current_user)):
    with db_conn() as conn:
        profile = conn.execute(
            "SELECT artist_since,artist_name,verified FROM users WHERE id=%s",
            (u["id"],)
        ).fetchone()
        request = conn.execute(
            """SELECT id,reason,evidence_links,status,created,reviewed,review_note
               FROM artist_verification_requests WHERE user_id=%s
               ORDER BY created DESC LIMIT 1""",
            (u["id"],)
        ).fetchone()
    is_artist = bool((profile or {}).get("artist_since") or (profile or {}).get("artist_name"))
    return {
        "is_artist":is_artist,
        "verified":bool((profile or {}).get("verified",False)),
        "request":dict(request) if request else None
    }


@app.post("/api/artist-verification")
def submit_artist_verification(body: ArtistVerificationBody, u=Depends(current_user)):
    reason = body.reason.strip()
    evidence_links = body.evidence_links.strip()
    if len(reason) < 10:
        raise HTTPException(400,"Напиши немного подробнее, почему профиль должен быть подтверждён.")
    with db_conn() as conn:
        profile = conn.execute(
            "SELECT artist_since,artist_name,verified FROM users WHERE id=%s",
            (u["id"],)
        ).fetchone()
        if not profile or not (profile.get("artist_since") or profile.get("artist_name")):
            raise HTTPException(403,"Сначала загрузи хотя бы один трек — аккаунт автоматически станет профилем исполнителя.")
        if profile.get("verified"):
            raise HTTPException(409,"Этот профиль уже подтверждён.")
        pending = conn.execute(
            "SELECT id FROM artist_verification_requests WHERE user_id=%s AND status='pending'",
            (u["id"],)
        ).fetchone()
        if pending:
            raise HTTPException(409,"Заявка уже находится на рассмотрении.")
        request_id = str(uuid.uuid4())
        now = int(time.time())
        conn.execute(
            """INSERT INTO artist_verification_requests(id,user_id,reason,evidence_links,status,created)
               VALUES(%s,%s,%s,%s,'pending',%s)""",
            (request_id,u["id"],reason,evidence_links,now)
        )
        add_notification(conn,u["id"],"verification","Заявка на верификацию отправлена",
            "Владелец Spotidy рассмотрит твою заявку.","")
    return {"ok":True,"id":request_id,"status":"pending"}


@app.get("/api/owner/artist-verifications")
def owner_artist_verifications(status: str = "pending", u=Depends(current_user)):
    require_owner(u)
    status = str(status or "pending").lower()
    if status not in {"pending","approved","rejected","all"}:
        raise HTTPException(400,"Неизвестный статус заявки.")
    with db_conn() as conn:
        if status == "all":
            rows = conn.execute(
                """SELECT r.*,u.username AS account_name,u.artist_name,u.artist_bio,
                          u.avatar,u.banner,u.verified
                   FROM artist_verification_requests r
                   JOIN users u ON u.id=r.user_id
                   ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END,r.created DESC
                   LIMIT 300"""
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT r.*,u.username AS account_name,u.artist_name,u.artist_bio,
                          u.avatar,u.banner,u.verified
                   FROM artist_verification_requests r
                   JOIN users u ON u.id=r.user_id
                   WHERE r.status=%s ORDER BY r.created DESC LIMIT 300""",
                (status,)
            ).fetchall()
    return [dict(row) for row in rows]


@app.put("/api/owner/artist-verifications/{request_id}")
def owner_decide_artist_verification(request_id: str, body: ArtistVerificationDecision, u=Depends(current_user)):
    require_owner(u)
    now = int(time.time())
    status = "approved" if body.approved else "rejected"
    with db_conn() as conn:
        request = conn.execute(
            """SELECT r.*,u.artist_name FROM artist_verification_requests r
               JOIN users u ON u.id=r.user_id WHERE r.id=%s FOR UPDATE OF r""",
            (request_id,)
        ).fetchone()
        if not request:
            raise HTTPException(404,"Заявка не найдена.")
        if request["status"] != "pending":
            raise HTTPException(409,"Эта заявка уже рассмотрена.")
        conn.execute(
            """UPDATE artist_verification_requests
               SET status=%s,reviewed=%s,reviewed_by=%s,review_note=%s WHERE id=%s""",
            (status,now,u["id"],body.note.strip(),request_id)
        )
        conn.execute("UPDATE users SET verified=%s WHERE id=%s",(body.approved,request["user_id"]))
        add_notification(
            conn,request["user_id"],"verification",
            "Профиль исполнителя подтверждён" if body.approved else "Результат проверки профиля",
            "Владелец Spotidy подтвердил профиль." if body.approved else
            ("Заявка отклонена. Комментарий: "+body.note.strip() if body.note.strip() else "Заявка на верификацию отклонена."),
            request["user_id"]
        )
        write_admin_log(conn,u,"artist_verification_"+status,"artist",request["user_id"],
            (request.get("artist_name") or "Исполнитель")+" · "+(body.note.strip() or ""))
    return {"ok":True,"status":status,"verified":bool(body.approved)}


@app.get("/api/follows")
def list_follows(u=Depends(current_user)):
    with db_conn() as conn:
        rows=conn.execute("""SELECT users.id,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS artist_name,users.avatar,users.verified,
            artist_follows.created FROM artist_follows JOIN users ON users.id=artist_follows.artist_id
            WHERE artist_follows.follower_id=%s ORDER BY artist_follows.created DESC""",(u["id"],)).fetchall()
    return [dict(x) for x in rows]

@app.post("/api/follows/{artist_id}")
def follow_artist(artist_id: str, u=Depends(current_user)):
    if artist_id==u["id"]: raise HTTPException(400,"Нельзя подписаться на себя")
    with db_conn() as conn:
        artist=conn.execute("SELECT id,username,artist_name FROM users WHERE id=%s AND blocked=FALSE",(artist_id,)).fetchone()
        if not artist: raise HTTPException(404,"Исполнитель не найден")
        cur=conn.execute("INSERT INTO artist_follows(follower_id,artist_id,created) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",(u["id"],artist_id,int(time.time())))
        if cur.rowcount: add_notification(conn,artist_id,"follower","Новый подписчик",u["username"]+" подписался на вас.",u["id"])
    return {"ok":True,"following":True}

@app.delete("/api/follows/{artist_id}")
def unfollow_artist(artist_id: str, u=Depends(current_user)):
    with db_conn() as conn: conn.execute("DELETE FROM artist_follows WHERE follower_id=%s AND artist_id=%s",(u["id"],artist_id))
    return {"ok":True,"following":False}

@app.get("/api/notifications")
def get_notifications(u=Depends(current_user)):
    with db_conn() as conn:
        rows=conn.execute("SELECT * FROM notifications WHERE user_id=%s ORDER BY created DESC LIMIT 100",(u["id"],)).fetchall()
        unread=conn.execute("SELECT COUNT(*)::int AS n FROM notifications WHERE user_id=%s AND read=FALSE",(u["id"],)).fetchone()["n"]
    return {"items":[dict(x) for x in rows],"unread":int(unread)}

@app.post("/api/notifications/read")
def read_notifications(u=Depends(current_user)):
    with db_conn() as conn: conn.execute("UPDATE notifications SET read=TRUE WHERE user_id=%s",(u["id"],))
    return {"ok":True}

@app.put("/api/presence")
def update_presence(body: PresenceBody, u=Depends(current_user)):
    track_id=body.track_id
    with db_conn() as conn:
        if track_id:
            valid=conn.execute("SELECT id FROM tracks WHERE id=%s AND approved=TRUE",(track_id,)).fetchone()
            if not valid: track_id=None
        conn.execute("""INSERT INTO playback_presence(user_id,track_id,playing,position,updated)
            VALUES(%s,%s,%s,%s,%s) ON CONFLICT(user_id) DO UPDATE SET
            track_id=EXCLUDED.track_id,playing=EXCLUDED.playing,position=EXCLUDED.position,updated=EXCLUDED.updated""",
            (u["id"],track_id,body.playing,body.position,int(time.time())))
    return {"ok":True}

@app.get("/api/friends/activity")
def friends_activity(u=Depends(current_user)):
    with db_conn() as conn:
        rows=conn.execute("""SELECT users.id,users.username,users.avatar,tracks.id AS track_id,
            tracks.title,tracks.artist,tracks.cover_data IS NOT NULL AS has_cover,
            playback_presence.playing,playback_presence.position,playback_presence.updated
            FROM friendships JOIN users ON users.id=friendships.friend_id
            LEFT JOIN playback_presence ON playback_presence.user_id=users.id
            LEFT JOIN tracks ON tracks.id=playback_presence.track_id AND tracks.approved=TRUE
            WHERE friendships.user_id=%s AND users.blocked=FALSE
            ORDER BY playback_presence.updated DESC NULLS LAST""",(u["id"],)).fetchall()
    now=int(time.time())
    return [{"id":x["id"],"username":x["username"],"avatar":x["avatar"],
        "track_id":x["track_id"],"title":x["title"],"artist":x["artist"],
        "playing":bool(x["playing"]) and now-int(x["updated"] or 0)<120,
        "position":float(x["position"] or 0),"updated":x["updated"]} for x in rows]


def share_page_shell(title, description, body):
    safe_title = html_lib.escape(str(title or "Spotidy"))
    safe_description = html_lib.escape(str(description or "Музыка на Spotidy"))
    return HTMLResponse("""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#101810"><meta name="description" content="{}">
<title>{} — Spotidy</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;background:radial-gradient(ellipse at 20% 0,#1b5932 0,transparent 48%),#090b09;color:#fff;font:15px Arial,sans-serif;display:grid;place-items:center;padding:24px}}
main{{width:min(760px,100%);background:#151a16;border:1px solid #ffffff18;border-radius:20px;padding:clamp(20px,5vw,38px);box-shadow:0 24px 80px #0009}}
.brand{{font-weight:900;letter-spacing:-1px;font-size:23px;margin-bottom:24px}}.brand span{{color:#1ed760}}
h1{{font-size:clamp(28px,6vw,42px);margin:0 0 8px;overflow-wrap:anywhere}}p{{color:#b8c0b9;line-height:1.55}}
.cover{{width:min(260px,70vw);aspect-ratio:1;object-fit:cover;border-radius:13px;background:#26352a;display:block;margin:22px 0;box-shadow:0 15px 40px #0008}}
audio{{width:100%;margin:16px 0;accent-color:#1ed760}}.item{{display:grid;grid-template-columns:52px 1fr;gap:14px;align-items:center;padding:12px 0;border-top:1px solid #ffffff14}}
.item img{{width:52px;height:52px;object-fit:cover;border-radius:7px;background:#26352a}}.item b,.item small{{display:block}}.item small{{color:#aab2ab;margin-top:5px}}
a{{color:#1ed760}}.footer{{border-top:1px solid #ffffff16;margin-top:24px;padding-top:18px;color:#879188;font-size:12px}}
</style></head><body><main><div class="brand">Spot<span>idy</span></div>{}</main></body></html>""".format(safe_description, safe_title, body))


@app.get("/share/track/{track_id}", response_class=HTMLResponse)
def share_track_page(track_id: str):
    with db_conn() as conn:
        x = conn.execute("""SELECT tracks.*,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS owner_name
            FROM tracks JOIN users ON users.id=tracks.owner_id
            WHERE tracks.id=%s AND tracks.approved=TRUE""", (track_id,)).fetchone()
    if not x:
        raise HTTPException(404, "Трек не найден")
    title = html_lib.escape(x["title"])
    artist = html_lib.escape(x["artist"] or x["owner_name"])
    owner = html_lib.escape(x["owner_name"])
    cover = '<img class="cover" src="/api/public/tracks/{}/cover" alt="Обложка">'.format(track_id) if x["cover_data"] is not None else ""
    body = '<h1>{}</h1><p>{} · Исполнитель: {}</p>{}<audio controls preload="metadata" src="/api/public/tracks/{}/audio"></audio><div class="footer">Публичный трек на Spotidy · <a href="/">Открыть Spotidy</a></div>'.format(title, artist, owner, cover, track_id)
    return share_page_shell(x["title"], "Слушай {} на Spotidy".format(x["title"]), body)


@app.get("/share/playlist/{playlist_id}", response_class=HTMLResponse)
def share_playlist_page(playlist_id: str):
    with db_conn() as conn:
        p = conn.execute("""SELECT playlists.*,COALESCE(NULLIF(users.artist_name,''),'Пользователь') AS owner_name
            FROM playlists JOIN users ON users.id=playlists.owner_id
            WHERE playlists.id=%s AND playlists.public=TRUE""", (playlist_id,)).fetchone()
        if not p:
            raise HTTPException(404, "Публичный плейлист не найден")
        ids = list(p["track_ids"] or [])
        rows = conn.execute("""SELECT tracks.*,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS owner_name
            FROM tracks JOIN users ON users.id=tracks.owner_id
            WHERE tracks.id=ANY(%s) AND tracks.approved=TRUE""", (ids,)).fetchall() if ids else []
    by_id = {x["id"]: x for x in rows}
    items = []
    for track_id in ids:
        x = by_id.get(track_id)
        if not x:
            continue
        cover = '<img src="/api/public/tracks/{}/cover" alt="">'.format(track_id) if x["cover_data"] is not None else '<div></div>'
        items.append('<div class="item">{}<div><b>{}</b><small>{}</small><audio controls preload="none" src="/api/public/tracks/{}/audio"></audio></div></div>'.format(
            cover, html_lib.escape(x["title"]), html_lib.escape(x["artist"] or x["owner_name"]), track_id))
    body = '<h1>{}</h1><p>{}</p><p>{}</p>{}<div class="footer">Публичный плейлист на Spotidy · <a href="/">Открыть Spotidy</a></div>'.format(
        html_lib.escape(p["name"]), html_lib.escape(p["description"] or "Подборка музыки"), html_lib.escape(p["owner_name"]),
        "".join(items) if items else "<p>В этом плейлисте пока нет доступных опубликованных треков.</p>")
    return share_page_shell(p["name"], "Плейлист {} на Spotidy".format(p["name"]), body)


@app.get("/api/share/track/{track_id}")
def share_track(track_id: str):
    with db_conn() as conn:
        x=conn.execute("""SELECT tracks.*,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS owner_name,users.verified AS owner_verified FROM tracks
            JOIN users ON users.id=tracks.owner_id WHERE tracks.id=%s AND tracks.approved=TRUE""",(track_id,)).fetchone()
    if not x: raise HTTPException(404,"Трек не найден")
    return {"id":x["id"],"title":x["title"],"artist":x["artist"],"album":x["album"],
        "owner_name":x["owner_name"],"duration":x["duration"],"play_count":int(x.get("play_count") or 0),
        "audio_url":"/api/public/tracks/"+x["id"]+"/audio",
        "cover_url":"/api/public/tracks/"+x["id"]+"/cover" if x["cover_data"] is not None else None}

@app.get("/api/share/playlist/{playlist_id}")
def share_playlist(playlist_id: str):
    with db_conn() as conn:
        p=conn.execute("""SELECT playlists.*,COALESCE(NULLIF(users.artist_name,''),'Пользователь') AS owner_name FROM playlists
            JOIN users ON users.id=playlists.owner_id WHERE playlists.id=%s AND playlists.public=TRUE""",(playlist_id,)).fetchone()
        if not p: raise HTTPException(404,"Публичный плейлист не найден")
        ids=list(p["track_ids"] or [])
        rows=conn.execute("""SELECT tracks.*,COALESCE(NULLIF(users.artist_name,''),'Исполнитель') AS owner_name,users.verified AS owner_verified FROM tracks
            JOIN users ON users.id=tracks.owner_id WHERE tracks.id=ANY(%s) AND tracks.approved=TRUE""",(ids,)).fetchall()
    by_id={x["id"]:x for x in rows}
    return {"id":p["id"],"name":p["name"],"description":p["description"],"owner_name":p["owner_name"],
        "tracks":[catalog_track_payload(by_id[x]) for x in ids if x in by_id]}

@app.get("/api/admin/media")
def admin_list_media(u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        rows=conn.execute("""SELECT media_items.*,users.username AS owner_name FROM media_items
            JOIN users ON users.id=media_items.owner_id ORDER BY media_items.created DESC LIMIT 300""").fetchall()
    return [dict(x) for x in rows]

@app.put("/api/admin/media/{media_id}")
def admin_review_media(media_id: str, approved: bool, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        row=conn.execute("""UPDATE media_items SET approved=%s WHERE id=%s
            RETURNING owner_id,title,media_type""",(approved,media_id)).fetchone()
        if not row: raise HTTPException(404,"Публикация не найдена")
        if approved:
            add_notification(conn,row["owner_id"],"media_approved","Публикация одобрена","Материал «"+row["title"]+"» опубликован.",media_id)
    return {"ok":True,"approved":approved}

@app.get("/api/media")
def list_media(media_type: str = "podcast", u=Depends(current_user)):
    if media_type not in ("podcast","audiobook","video"): raise HTTPException(400,"Неизвестный тип раздела")
    with db_conn() as conn:
        rows=conn.execute("""SELECT media_items.id,media_items.media_type,media_items.title,
            media_items.creator,media_items.description,media_items.media_url,media_items.artwork_url,
            media_items.created,users.username AS owner_name FROM media_items JOIN users ON users.id=media_items.owner_id
            WHERE media_items.media_type=%s AND media_items.approved=TRUE ORDER BY media_items.created DESC LIMIT 200""",(media_type,)).fetchall()
    return [dict(x) for x in rows]

@app.post("/api/media")
def submit_media(body: MediaItemBody, u=Depends(current_user)):
    parsed=urllib.parse.urlparse(body.media_url)
    if parsed.scheme!="https" or not parsed.netloc: raise HTTPException(400,"Ссылка на медиа должна начинаться с https://")
    if body.artwork_url and (urllib.parse.urlparse(body.artwork_url).scheme!="https" or not urllib.parse.urlparse(body.artwork_url).netloc):
        raise HTTPException(400,"Ссылка на обложку должна начинаться с https://")
    mid=str(uuid.uuid4())
    with db_conn() as conn:
        conn.execute("""INSERT INTO media_items(id,owner_id,media_type,title,creator,description,media_url,artwork_url,created,approved)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,FALSE)""",
            (mid,u["id"],body.media_type,body.title.strip(),body.creator.strip(),body.description.strip(),body.media_url,body.artwork_url,int(time.time())))
    return {"ok":True,"id":mid,"status":"pending"}

@app.get("/api/rooms")
def get_rooms(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("""SELECT r.*,u.username AS owner_name FROM rooms r JOIN users u ON u.id=r.owner_id
            WHERE r.active=TRUE ORDER BY r.created DESC""").fetchall()
    return [{"code":x["code"],"owner_id":x["owner_id"],"track_id":x["track_id"],"created":x["created"],"active":x["active"],"owner_name":x["owner_name"]} for x in rows]

@app.post("/api/rooms")
def create_room(u=Depends(current_user)):
    code = secrets.token_urlsafe(5).replace("-","").replace("_","").upper()[:8]
    with db_conn() as conn:
        conn.execute("INSERT INTO rooms(code,owner_id,created,active) VALUES(%s,%s,%s,TRUE)", (code,u["id"],int(time.time())))
        conn.execute("INSERT INTO room_members(code,user_id,joined) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING", (code,u["id"],int(time.time())))
    return {"code":code}

@app.get("/api/rooms/{code}")
def get_room_state(code: str, u=Depends(current_user)):
    code = code.upper()
    with db_conn() as conn:
        room = conn.execute(
            """SELECT r.*,owner.username AS owner_name FROM rooms r
               JOIN users owner ON owner.id=r.owner_id
               WHERE r.code=%s AND r.active=TRUE""", (code,)
        ).fetchone()
        if not room:
            raise HTTPException(404, "Комната не найдена")
        member = conn.execute(
            "SELECT 1 FROM room_members WHERE code=%s AND user_id=%s", (code,u["id"])
        ).fetchone()
        if not member:
            raise HTTPException(403, "Сначала войди в комнату")
        members = conn.execute(
            """SELECT users.id,users.username FROM room_members
               JOIN users ON users.id=room_members.user_id
               WHERE room_members.code=%s ORDER BY room_members.joined""", (code,)
        ).fetchall()
    return {
        "code":room["code"],"owner_id":room["owner_id"],"owner_name":room["owner_name"],
        "track_id":room["track_id"],"queue_ids":room.get("queue_ids") or [],
        "position":float(room.get("position") or 0),"playing":bool(room.get("playing")),
        "state_updated":room.get("state_updated") or 0,
        "members":[{"id":x["id"],"username":x["username"]} for x in members]
    }

@app.put("/api/rooms/{code}/state")
def update_room_state(code: str, body: RoomStateBody, u=Depends(current_user)):
    code = code.upper()
    queue_ids = list(dict.fromkeys(body.queue_ids))
    if body.track_id and body.track_id not in queue_ids:
        queue_ids.insert(0, body.track_id)
    with db_conn() as conn:
        room = conn.execute(
            "SELECT owner_id,active FROM rooms WHERE code=%s", (code,)
        ).fetchone()
        if not room or not room["active"]:
            raise HTTPException(404, "Комната не найдена")
        if room["owner_id"] != u["id"]:
            raise HTTPException(403, "Управлять воспроизведением может только владелец комнаты")
        if queue_ids:
            existing = conn.execute(
                "SELECT id FROM tracks WHERE id=ANY(%s) AND approved=TRUE", (queue_ids,)
            ).fetchall()
            valid_ids = {x["id"] for x in existing}
            queue_ids = [x for x in queue_ids if x in valid_ids]
        track_id = body.track_id if body.track_id in queue_ids else (queue_ids[0] if queue_ids else None)
        conn.execute(
            """UPDATE rooms SET track_id=%s,queue_ids=%s,position=%s,playing=%s,state_updated=%s
               WHERE code=%s""",
            (track_id,Jsonb(queue_ids),body.position,body.playing,int(time.time()*1000),code)
        )
    return {"ok":True}

@app.post("/api/rooms/{code}/join")
def join_room(code: str, u=Depends(current_user)):
    code = code.upper()
    with db_conn() as conn:
        r = conn.execute("SELECT code FROM rooms WHERE code=%s AND active=TRUE", (code,)).fetchone()
        if not r:
            raise HTTPException(404, "Комната не найдена")
        conn.execute("INSERT INTO room_members(code,user_id,joined) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING", (code,u["id"],int(time.time())))
    return {"ok":True}

@app.delete("/api/rooms/{code}/members/me")
def leave_room(code: str, u=Depends(current_user)):
    with db_conn() as conn:
        conn.execute("DELETE FROM room_members WHERE code=%s AND user_id=%s", (code.upper(),u["id"]))
    return {"ok":True}

@app.delete("/api/rooms/{code}")
def close_room(code: str, u=Depends(current_user)):
    with db_conn() as conn:
        cur = conn.execute("UPDATE rooms SET active=FALSE WHERE code=%s AND owner_id=%s", (code.upper(),u["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Комната не найдена")
    return {"ok":True}
