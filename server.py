import os, secrets, hashlib, hmac, base64, json, time, uuid, urllib.parse, urllib.request, urllib.error
import re
import jwt
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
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
        """CREATE TABLE IF NOT EXISTS external_tracks (
            id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            source_id TEXT NOT NULL,
            file_name TEXT NOT NULL,
            title TEXT NOT NULL,
            artist TEXT NOT NULL DEFAULT '',
            album TEXT NOT NULL DEFAULT '',
            genre TEXT NOT NULL DEFAULT '',
            duration DOUBLE PRECISION NOT NULL DEFAULT 0,
            audio_url TEXT NOT NULL,
            cover_url TEXT,
            source_url TEXT NOT NULL,
            license TEXT NOT NULL,
            license_url TEXT NOT NULL,
            attribution TEXT NOT NULL DEFAULT '',
            created BIGINT NOT NULL,
            UNIQUE(provider, source_id, file_name)
        )""",
        "CREATE INDEX IF NOT EXISTS external_tracks_created_idx ON external_tracks(created DESC)",
        """CREATE TABLE IF NOT EXISTS playlists (
            id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', public BOOLEAN NOT NULL DEFAULT TRUE,
            track_ids JSONB NOT NULL DEFAULT '[]'::jsonb, created BIGINT NOT NULL
        )""",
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
    ]
    with db_conn() as conn:
        for sql in statements:
            conn.execute(sql)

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
    return {"id":x["id"],"username":x["username"],"role":x.get("role","user"),"premium":bool(x.get("premium",False)),"bio":x.get("bio",""),"avatar":x.get("avatar"),"banner":x.get("banner"),"artist_name":x.get("artist_name",""),"artist_bio":x.get("artist_bio",""),"created":x.get("created",0)}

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

class ProfileBody(BaseModel):
    bio: str = Field(default="", max_length=2000)
    avatar: Optional[str] = Field(default=None, max_length=3200000)
    banner: Optional[str] = Field(default=None, max_length=3200000)
    artist_name: str = Field(default="", max_length=80)
    artist_bio: str = Field(default="", max_length=1000)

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

_apple_music_token_cache = {"token": None, "expires_at": 0}

@app.get("/api/apple-music/developer-token")
def apple_music_developer_token():
    """Return a short-lived MusicKit developer token; never expose the .p8 private key."""
    team_id = os.getenv("APPLE_MUSIC_TEAM_ID", "").strip()
    key_id = os.getenv("APPLE_MUSIC_KEY_ID", "").strip()
    private_key = os.getenv("APPLE_MUSIC_PRIVATE_KEY", "").strip().replace("\\n", "\n")
    if not (team_id and key_id and private_key):
        raise HTTPException(
            503,
            "Apple Music пока не настроен. В Render добавь APPLE_MUSIC_TEAM_ID, APPLE_MUSIC_KEY_ID и APPLE_MUSIC_PRIVATE_KEY."
        )
    now = int(time.time())
    cached = _apple_music_token_cache
    if cached["token"] and now < int(cached["expires_at"]) - 3600:
        return {"developer_token": cached["token"], "expires_at": cached["expires_at"]}

    origins = [
        item.strip().rstrip("/")
        for item in os.getenv(
            "APPLE_MUSIC_ALLOWED_ORIGINS",
            "https://spotidy-api.onrender.com,https://vanarkushin-netizen.github.io"
        ).split(",")
        if item.strip()
    ]
    try:
        token = jwt.encode(
            {"iss": team_id, "iat": now, "exp": now + 30 * 24 * 60 * 60, "origin": origins},
            private_key,
            algorithm="ES256",
            headers={"kid": key_id},
        )
    except Exception as exc:
        raise HTTPException(503, "Не удалось создать Apple Music developer token. Проверь Team ID, Key ID и private key в Render.") from exc

    expires_at = now + 30 * 24 * 60 * 60
    _apple_music_token_cache.update({"token": token, "expires_at": expires_at})
    return {"developer_token": token, "expires_at": expires_at}


POPULAR_MARKETS = [
    ("ru", "Россия", "ru"),
    ("us", "США", "en"),
    ("gb", "Великобритания", "en"),
    ("ca", "Канада", "en"),
    ("au", "Австралия", "en"),
]
_popular_charts_cache = {"saved_at": 0, "payload": None}

def fetch_apple_popular_chart(market):
    code, label, language = market
    errors = []
    for host in ("rss.marketingtools.apple.com", "rss.applemarketingtools.com"):
        for limit in (200, 100):
            url = f"https://{host}/api/v2/{code}/music/most-played/{limit}/songs.json"
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "Spotidy/1.0 (+https://spotidy-api.onrender.com)", "Accept": "application/json"},
            )
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                results = payload.get("feed", {}).get("results", [])
                if not isinstance(results, list) or not results:
                    raise ValueError("Apple Music returned an empty chart")
                songs = []
                for rank, item in enumerate(results, 1):
                    title = str(item.get("name") or item.get("trackName") or "").strip()
                    artist = str(item.get("artistName") or "").strip()
                    store_url = str(item.get("url") or "").strip()
                    if not title or not artist:
                        continue
                    if not store_url.startswith("https://music.apple.com/"):
                        query = urllib.parse.urlencode({"term": f"{title} {artist}"})
                        store_url = f"https://music.apple.com/{code}/search?{query}"
                    artwork = item.get("artwork") or {}
                    artwork_url = artwork.get("url", "") if isinstance(artwork, dict) else ""
                    if artwork_url:
                        artwork_url = str(artwork_url).replace("{w}", "160").replace("{h}", "160").replace("{f}", "jpg")
                        if not artwork_url.startswith("https://"):
                            artwork_url = ""
                    raw_id = str(item.get("id") or "")
                    parsed_url = urllib.parse.urlparse(store_url)
                    query_id = urllib.parse.parse_qs(parsed_url.query).get("i", [""])[0]
                    music_id = raw_id if raw_id.isdigit() else (query_id if query_id.isdigit() else "")
                    if not music_id:
                        path_match = re.search(r"/(\d+)(?:$|/)", parsed_url.path)
                        music_id = path_match.group(1) if path_match else ""
                    songs.append({
                        "id": raw_id or f"{code}-{rank}",
                        "music_id": music_id,
                        "title": title,
                        "artist": artist,
                        "album": str(item.get("albumName") or ""),
                        "store_url": store_url,
                        "artwork_url": artwork_url,
                        "rank": rank,
                        "market": code,
                        "market_label": label,
                        "language_group": language,
                    })
                if songs:
                    return {"code": code, "label": label, "language_group": language, "tracks": songs}
                raise ValueError("Apple Music chart contained no usable tracks")
            except Exception as exc:
                errors.append(str(exc))
    raise RuntimeError(f"{label}: " + "; ".join(errors[-2:]))

@app.get("/api/discover/popular")
def discover_popular_tracks():
    now = time.time()
    cached = _popular_charts_cache.get("payload")
    if cached and now - _popular_charts_cache.get("saved_at", 0) < 1800:
        return cached

    markets = []
    failures = []
    with ThreadPoolExecutor(max_workers=len(POPULAR_MARKETS)) as executor:
        futures = {executor.submit(fetch_apple_popular_chart, market): market for market in POPULAR_MARKETS}
        for future in as_completed(futures):
            try:
                markets.append(future.result())
            except Exception as exc:
                failures.append(str(exc))
    markets.sort(key=lambda item: POPULAR_MARKETS.index(
        next(market for market in POPULAR_MARKETS if market[0] == item["code"])
    ))
    total = sum(len(item["tracks"]) for item in markets)
    if total == 0:
        raise HTTPException(502, "Не удалось загрузить популярные чарты Apple Music. Попробуй обновить страницу позже.")
    payload = {
        "provider": "Apple Music",
        "updated": int(time.time()),
        "total": total,
        "markets": markets,
        "partial": bool(failures),
        "message": "; ".join(failures)[:500] if failures else "",
    }
    _popular_charts_cache["saved_at"] = now
    _popular_charts_cache["payload"] = payload
    return payload



# Shared MP3 catalogue from Internet Archive public APIs.
# Accept only CC BY, CC BY-SA, CC0 and Public Domain Mark licences.
IA_ALLOWED_LICENSE_PATHS = (
    "/licenses/by/",
    "/licenses/by-sa/",
    "/publicdomain/zero/",
    "/publicdomain/mark/",
)
_ia_catalog_state = {"last_attempt": 0, "last_success": 0}
_ia_catalog_lock = __import__("threading").Lock()

def _ia_first(value, default=""):
    if isinstance(value, list):
        value = value[0] if value else default
    if isinstance(value, dict):
        return default
    return str(value if value is not None else default).strip()

def _ia_license(url):
    value = str(url or "").strip()
    try:
        parsed = urllib.parse.urlparse(value)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        if host not in {"creativecommons.org", "www.creativecommons.org"}:
            return ""
        if any(path.startswith(prefix) for prefix in IA_ALLOWED_LICENSE_PATHS):
            return value
    except Exception:
        return ""
    return ""

def _ia_json(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Spotidy/1.0 (+https://spotidy-api.onrender.com)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))

def _ia_search_docs(query, rows=60):
    params = [
        ("q", query),
        ("fl[]", "identifier"),
        ("fl[]", "title"),
        ("fl[]", "creator"),
        ("fl[]", "licenseurl"),
        ("fl[]", "subject"),
        ("rows", str(rows)),
        ("page", "1"),
        ("output", "json"),
        ("sort[]", "downloads desc"),
    ]
    url = "https://archive.org/advancedsearch.php?" + urllib.parse.urlencode(params)
    payload = _ia_json(url)
    return payload.get("response", {}).get("docs", []) if isinstance(payload, dict) else []

def _ia_item_tracks(doc):
    identifier = _ia_first(doc.get("identifier"))
    if not identifier or not re.fullmatch(r"[A-Za-z0-9._-]{3,160}", identifier):
        return []

    payload = _ia_json("https://archive.org/metadata/" + urllib.parse.quote(identifier, safe=""))
    meta = payload.get("metadata") or {}
    if not isinstance(meta, dict) or str(meta.get("mediatype") or "").lower() != "audio":
        return []

    license_url = _ia_license(meta.get("licenseurl") or doc.get("licenseurl"))
    if not license_url:
        return []

    title = _ia_first(meta.get("title") or doc.get("title"), identifier)[:240]
    artist = _ia_first(meta.get("creator") or doc.get("creator"), "Неизвестный автор")[:240]
    subject = meta.get("subject") or doc.get("subject") or []
    if isinstance(subject, str):
        subject_text = subject.replace(";", " ")
    elif isinstance(subject, list):
        subject_text = " ".join(str(x) for x in subject)
    else:
        subject_text = ""

    keywords = (
        "music", "song", "rock", "pop", "electronic", "jazz", "folk",
        "classical", "instrument", "soundtrack", "hip-hop", "ambient"
    )
    collection = meta.get("collection") or []
    collection_text = " ".join(collection if isinstance(collection, list) else [str(collection)]).lower()
    title_text = (title + " " + artist).lower()
    if not any(term in subject_text.lower() for term in keywords):
        if not any(term in collection_text or term in title_text for term in keywords):
            return []

    mp3_files = []
    for file_info in payload.get("files") or []:
        if not isinstance(file_info, dict):
            continue
        file_name = str(file_info.get("name") or "")
        if not file_name.lower().endswith(".mp3") or file_name.startswith("__"):
            continue
        format_name = str(file_info.get("format") or "").lower()
        if format_name and "mp3" not in format_name:
            continue
        try:
            duration = float(file_info.get("length") or 0)
        except (TypeError, ValueError):
            duration = 0
        if duration and (duration < 12 or duration > 1200):
            continue
        try:
            size = int(file_info.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        mp3_files.append((duration, size, file_name, format_name))

    if not mp3_files:
        return []
    # One MP3 rendition per Archive item prevents duplicate bitrates appearing as separate tracks.
    mp3_files.sort(key=lambda item: (("vbr" in item[3]) or ("128" in item[3]), item[1]), reverse=True)
    duration, _, file_name, _ = mp3_files[0]
    audio_url = (
        "https://archive.org/download/"
        + urllib.parse.quote(identifier, safe="")
        + "/"
        + urllib.parse.quote(file_name, safe="/")
    )
    source_url = "https://archive.org/details/" + urllib.parse.quote(identifier, safe="")
    cover_url = "https://archive.org/services/img/" + urllib.parse.quote(identifier, safe="")
    license_parts = [part for part in urllib.parse.urlparse(license_url).path.split("/") if part]
    license_labels = {
        "by": "CC BY", "by-sa": "CC BY-SA",
        "zero": "CC0", "mark": "Public Domain Mark",
    }
    license_code = next((part for part in license_parts if part in license_labels), "by")
    license_index = license_parts.index(license_code)
    license_version = license_parts[license_index + 1] if license_index + 1 < len(license_parts) else ""
    if license_version == "us" and license_index + 2 < len(license_parts):
        license_version += " " + license_parts[license_index + 2]
    license_name = (license_labels[license_code] + (" " + license_version if license_version else "")).strip()
    safe_id = "ia_" + hashlib.sha1((identifier + "\n" + file_name).encode("utf-8")).hexdigest()[:24]
    track_title = title
    if len(mp3_files) > 1:
        file_title = Path(file_name).stem
        cleaned = re.sub(r"^\d+[\s._-]+", "", file_title).replace("_", " ").strip()
        if 2 <= len(cleaned) <= 120 and cleaned.lower() not in {identifier.lower(), title.lower()}:
            track_title = cleaned
    attribution = f"{track_title} — {artist}. {source_url}. License: {license_url}"
    return [{
        "id": safe_id,
        "provider": "Internet Archive",
        "source_id": identifier,
        "file_name": file_name,
        "title": track_title[:240],
        "artist": artist,
        "album": _ia_first(meta.get("album"), title)[:240],
        "genre": subject_text[:300],
        "duration": round(duration, 2),
        "audio_url": audio_url,
        "cover_url": cover_url,
        "source_url": source_url,
        "license": license_name,
        "license_url": license_url,
        "attribution": attribution[:1000],
        "created": int(time.time()),
    }]

def sync_archive_catalog(force=False):
    now = time.time()
    if not force and ((_ia_catalog_state["last_success"] and now - _ia_catalog_state["last_success"] < 12 * 60 * 60) or now - _ia_catalog_state["last_attempt"] < 15 * 60):
        return
    if not _ia_catalog_lock.acquire(blocking=False):
        return
    try:
        now = time.time()
        if not force and ((_ia_catalog_state["last_success"] and now - _ia_catalog_state["last_success"] < 12 * 60 * 60) or now - _ia_catalog_state["last_attempt"] < 15 * 60):
            return
        _ia_catalog_state["last_attempt"] = now

        queries = (
            "mediatype:audio AND subject:music AND licenseurl:http*creativecommons.org*",
            "mediatype:audio AND licenseurl:http*creativecommons.org*",
        )
        docs = []
        seen = set()
        for query in queries:
            try:
                for doc in _ia_search_docs(query, rows=40):
                    identifier = _ia_first(doc.get("identifier"))
                    if identifier and identifier not in seen:
                        seen.add(identifier)
                        docs.append(doc)
                if len(docs) >= 12:
                    break
            except Exception as exc:
                print("Internet Archive search warning:", str(exc)[:240])

        found = []
        with ThreadPoolExecutor(max_workers=12) as executor:
            futures = [executor.submit(_ia_item_tracks, doc) for doc in docs[:12]]
            for future in as_completed(futures):
                try:
                    found.extend(future.result())
                except Exception as exc:
                    print("Internet Archive metadata warning:", str(exc)[:200])

        found = found[:100]
        if found:
            with db_conn() as conn:
                for item in found:
                    conn.execute(
                        """INSERT INTO external_tracks
                           (id,provider,source_id,file_name,title,artist,album,genre,duration,audio_url,
                            cover_url,source_url,license,license_url,attribution,created)
                           VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT(id) DO UPDATE SET
                             title=EXCLUDED.title,artist=EXCLUDED.artist,album=EXCLUDED.album,
                             genre=EXCLUDED.genre,duration=EXCLUDED.duration,audio_url=EXCLUDED.audio_url,
                             cover_url=EXCLUDED.cover_url,source_url=EXCLUDED.source_url,
                             license=EXCLUDED.license,license_url=EXCLUDED.license_url,
                             attribution=EXCLUDED.attribution""",
                        (
                            item["id"], item["provider"], item["source_id"], item["file_name"],
                            item["title"], item["artist"], item["album"], item["genre"],
                            item["duration"], item["audio_url"], item["cover_url"], item["source_url"],
                            item["license"], item["license_url"], item["attribution"], item["created"],
                        )
                    )
            _ia_catalog_state["last_success"] = time.time()
            print(f"Internet Archive catalog synced: {len(found)} MP3 tracks")
        else:
            print("Internet Archive catalog sync returned no verified MP3 tracks")
    except Exception as exc:
        print("Internet Archive catalog sync failed:", str(exc)[:400])
    finally:
        _ia_catalog_lock.release()


@app.post("/api/register")
def register(body: AuthBody):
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
        requested_ids = list(set(favorite_ids + history_ids))
        valid = conn.execute(
            "SELECT id FROM tracks WHERE approved=TRUE AND id = ANY(%s)",
            (requested_ids,)
        ).fetchall()
        external_valid = conn.execute(
            "SELECT id FROM external_tracks WHERE id = ANY(%s)",
            (requested_ids,)
        ).fetchall()
        allowed = {row["id"] for row in valid}
        allowed.update(row["id"] for row in external_valid)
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

@app.get("/api/admin/overview")
def admin_overview(u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        users = conn.execute("SELECT * FROM users ORDER BY created DESC").fetchall()
        tracks = conn.execute("""SELECT t.id,t.owner_id,u.username AS owner_name,t.title,t.artist,
            t.approved,t.created FROM tracks t JOIN users u ON u.id=t.owner_id ORDER BY t.created DESC""").fetchall()
    return {
        "users": [{"id":x["id"],"username":x["username"],"role":x["role"],"premium":bool(x["premium"]),"blocked":bool(x["blocked"]),"created":x["created"]} for x in users],
        "tracks": [{"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],"title":x["title"],"artist":x["artist"],"approved":bool(x["approved"]),"created":x["created"]} for x in tracks]
    }

@app.put("/api/admin/users/{user_id}")
def admin_update_user(user_id: str, body: AdminUserUpdate, u=Depends(current_user)):
    require_owner(u)
    if body.premium is None and body.blocked is None:
        raise HTTPException(400, "Нет изменений для сохранения")
    with db_conn() as conn:
        updated = conn.execute(
            """UPDATE users SET premium=COALESCE(%s,premium), blocked=COALESCE(%s,blocked)
               WHERE id=%s RETURNING *""",
            (body.premium,body.blocked,user_id)
        ).fetchone()
    if not updated:
        raise HTTPException(404, "Пользователь не найден")
    return public_user(updated) | {"blocked": bool(updated["blocked"])}

@app.put("/api/admin/tracks/{track_id}")
def admin_update_track(track_id: str, body: AdminTrackUpdate, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        cur = conn.execute("UPDATE tracks SET approved=%s WHERE id=%s", (body.approved,track_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Трек не найден")
    return {"ok": True}

@app.delete("/api/admin/tracks/{track_id}")
def admin_delete_track(track_id: str, u=Depends(current_user)):
    require_owner(u)
    with db_conn() as conn:
        cur = conn.execute("DELETE FROM tracks WHERE id=%s", (track_id,))
        if cur.rowcount == 0:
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
    return {"ok": True}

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
                      t.cover_data IS NOT NULL AS has_cover,u.username AS owner_name,t.owner_id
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
    return {"ok":True,"id":mid}

@app.get("/api/playlists")
def list_playlists(u=Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute("""SELECT p.*, u.username AS owner_name FROM playlists p JOIN users u ON u.id=p.owner_id
            WHERE p.public=TRUE OR p.owner_id=%s ORDER BY p.created DESC""", (u["id"],)).fetchall()
    return [{"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],"name":x["name"],"description":x["description"],"public":bool(x["public"]),"track_ids":x["track_ids"],"created":x["created"]} for x in rows]

@app.post("/api/playlists")
def create_playlist(body: PlaylistBody, u=Depends(current_user)):
    pid = str(uuid.uuid4())
    with db_conn() as conn:
        conn.execute("INSERT INTO playlists(id,owner_id,name,description,public,track_ids,created) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                     (pid,u["id"],body.name.strip(),body.description,body.public,Jsonb(body.track_ids),int(time.time())))
    return {"id":pid,"ok":True}

@app.put("/api/playlists/{playlist_id}")
def update_playlist(playlist_id: str, body: PlaylistBody, u=Depends(current_user)):
    with db_conn() as conn:
        cur = conn.execute("UPDATE playlists SET name=%s,description=%s,public=%s,track_ids=%s WHERE id=%s AND owner_id=%s",
                           (body.name.strip(),body.description,body.public,Jsonb(body.track_ids),playlist_id,u["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Плейлист не найден или нет прав")
    return {"ok":True}

@app.delete("/api/playlists/{playlist_id}")
def delete_playlist(playlist_id: str, u=Depends(current_user)):
    with db_conn() as conn:
        conn.execute("DELETE FROM playlists WHERE id=%s AND owner_id=%s", (playlist_id,u["id"]))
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
    cover_raw, cover_type = None, None
    if cover:
        cover_raw = await cover.read(5*1024*1024+1)
        if len(cover_raw) > 5*1024*1024:
            raise HTTPException(413, "Обложка слишком большая")
        cover_type = cover.content_type or "image/jpeg"
        if not cover_type.startswith("image/"):
            raise HTTPException(415, "Файл обложки должен быть изображением")
    tid = str(uuid.uuid4())
    with db_conn() as conn:
        conn.execute("""INSERT INTO tracks(id,owner_id,title,artist,album,genre,lyrics,duration,audio_data,audio_type,cover_data,cover_type,created,approved)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,TRUE)""",
            (tid,u["id"],data.title,data.artist,data.album,data.genre,data.lyrics,data.duration,raw,audio_type,cover_raw,cover_type,int(time.time())))
    return {"id":tid,"ok":True}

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

@app.get("/api/tracks")
def list_tracks(u=Depends(current_user)):
    # The shared public catalogue is refreshed every 12 hours; failed attempts can retry after 15 minutes.
    sync_archive_catalog()
    with db_conn() as conn:
        rows = conn.execute("""SELECT t.*, u.username AS owner_name FROM tracks t JOIN users u ON u.id=t.owner_id
            WHERE t.approved=TRUE ORDER BY t.created DESC""").fetchall()
        external_rows = conn.execute(
            """SELECT * FROM external_tracks ORDER BY created DESC LIMIT 500"""
        ).fetchall()

    result = [
        {
            "id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],
            "title":x["title"],"artist":x["artist"],"album":x["album"],"genre":x["genre"],
            "lyrics":x["lyrics"],"duration":x["duration"],
            "audio_url":"/api/tracks/"+x["id"]+"/audio",
            "cover_url":"/api/tracks/"+x["id"]+"/cover" if x["cover_data"] is not None else None,
            "created":x["created"]
        }
        for x in rows
    ]
    result.extend([
        {
            "id":x["id"],"owner_id":None,"owner_name":x["provider"],
            "title":x["title"],"artist":x["artist"],"album":x["album"],"genre":x["genre"],
            "lyrics":"","duration":x["duration"],
            "audio_url":"/api/public/external-tracks/"+x["id"]+"/audio",
            "cover_url":x["cover_url"],"created":x["created"],
            "external_provider":x["provider"],"source_url":x["source_url"],
            "license":x["license"],"license_url":x["license_url"],
            "attribution":x["attribution"]
        }
        for x in external_rows
    ])
    result.sort(key=lambda item: int(item.get("created") or 0), reverse=True)
    return result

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


@app.get("/api/public/external-tracks/{track_id}/audio")
def public_external_track_audio(track_id: str, range_header: Optional[str] = Header(default=None, alias="Range")):
    with db_conn() as conn:
        item = conn.execute(
            "SELECT audio_url FROM external_tracks WHERE id=%s",
            (track_id,)
        ).fetchone()
    if not item:
        raise HTTPException(404, "Трек не найден в общем каталоге")
    headers = {
        "User-Agent": "Spotidy/1.0 (+https://spotidy-api.onrender.com)",
        **({"Range": range_header} if range_header else {}),
    }
    request = urllib.request.Request(item["audio_url"], headers=headers)
    try:
        upstream = urllib.request.urlopen(request, timeout=30)
    except urllib.error.HTTPError as exc:
        raise HTTPException(exc.code if 400 <= exc.code < 500 else 502, "Исходный MP3 сейчас недоступен") from exc
    except Exception as exc:
        raise HTTPException(502, "Не удалось открыть MP3 из Internet Archive") from exc

    response_headers = {"Accept-Ranges": upstream.headers.get("Accept-Ranges", "bytes")}
    for name in ("Content-Length", "Content-Range", "Last-Modified", "ETag"):
        value = upstream.headers.get(name)
        if value:
            response_headers[name] = value
    response_headers["Cache-Control"] = "public, max-age=3600"
    status_code = getattr(upstream, "status", 200)

    def stream_chunks():
        try:
            while True:
                chunk = upstream.read(64 * 1024)
                if not chunk:
                    break
                yield chunk
        finally:
            upstream.close()

    return StreamingResponse(
        stream_chunks(),
        status_code=status_code,
        media_type="audio/mpeg",
        headers=response_headers,
    )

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
            external_existing = conn.execute(
                "SELECT id FROM external_tracks WHERE id=ANY(%s)", (queue_ids,)
            ).fetchall()
            valid_ids = {x["id"] for x in existing}
            valid_ids.update(x["id"] for x in external_existing)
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
