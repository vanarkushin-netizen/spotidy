import os
import sqlite3
import secrets
import hashlib
import hmac
import base64
import json
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("SPOTIDY_DATA_DIR", APP_DIR / "data"))
UPLOAD_DIR = DATA_DIR / "uploads"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "spotidy.db"
OWNER_NAME = "MrManto"
OWNER_SETUP_KEY = os.getenv("OWNER_SETUP_KEY", "")
JWT_SECRET = os.getenv("JWT_SECRET", secrets.token_urlsafe(48))
TOKEN_TTL = 60 * 60 * 24 * 30

app = FastAPI(title="Spotidy API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
          premium INTEGER NOT NULL DEFAULT 0, bio TEXT NOT NULL DEFAULT '',
          avatar TEXT, blocked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tracks(
          id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL,
          artist TEXT NOT NULL, album TEXT DEFAULT '', genre TEXT DEFAULT '',
          lyrics TEXT DEFAULT '', duration REAL DEFAULT 0, audio_path TEXT NOT NULL,
          cover_path TEXT, created INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS playlists(
          id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL,
          description TEXT DEFAULT '', public INTEGER NOT NULL DEFAULT 1,
          track_ids TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS friendships(
          user_id TEXT NOT NULL, friend_id TEXT NOT NULL, created INTEGER NOT NULL,
          UNIQUE(user_id, friend_id)
        );
        CREATE TABLE IF NOT EXISTS messages(
          id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, recipient_id TEXT NOT NULL,
          body TEXT NOT NULL, created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rooms(
          code TEXT PRIMARY KEY, owner_id TEXT NOT NULL, track_id TEXT,
          created INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS room_members(
          code TEXT NOT NULL, user_id TEXT NOT NULL, joined INTEGER NOT NULL,
          UNIQUE(code, user_id)
        );
        CREATE TABLE IF NOT EXISTS follows(
          user_id TEXT NOT NULL, artist_user_id TEXT NOT NULL,
          UNIQUE(user_id, artist_user_id)
        );
        CREATE TABLE IF NOT EXISTS user_settings(
          user_id TEXT PRIMARY KEY, settings TEXT NOT NULL DEFAULT '{}'
        );
        """)
init_db()

def password_hash(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000)
    return salt + "$" + base64.urlsafe_b64encode(digest).decode()

def verify_password(password: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
        return hmac.compare_digest(password_hash(password, salt), stored)
    except Exception:
        return False

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def token_for(user_id: str) -> str:
    payload = b64(json.dumps({"sub": user_id, "exp": int(time.time()) + TOKEN_TTL}).encode())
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
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (data["sub"],)).fetchone()
    if not row or row["blocked"]:
        raise HTTPException(401, "Аккаунт недоступен")
    return dict(row)

def public_user(row):
    return {"id": row["id"], "username": row["username"], "role": row["role"],
            "premium": bool(row["premium"]), "bio": row["bio"],
            "avatar": row["avatar"], "created": row["created"]}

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
    track_ids: list[str] = []

class TrackMeta(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    artist: str = Field(min_length=1, max_length=120)
    album: str = Field(default="", max_length=120)
    genre: str = Field(default="", max_length=60)
    lyrics: str = Field(default="", max_length=12000)
    duration: float = 0

@app.get("/")
def root():
    return {"service": "Spotidy API", "status": "online", "owner": OWNER_NAME}

@app.get("/health")
def health():
    return {"ok": True, "service": "spotidy"}

@app.post("/api/register")
def register(body: AuthBody):
    name = body.username.strip()
    is_owner_name = name.casefold() == OWNER_NAME.casefold()
    if is_owner_name and (not OWNER_SETUP_KEY or not body.owner_key or
                          not hmac.compare_digest(body.owner_key, OWNER_SETUP_KEY)):
        raise HTTPException(409, "Ник MrManto зарезервирован за владельцем Spotidy")
    if not is_owner_name and body.owner_key:
        raise HTTPException(400, "Ключ владельца разрешён только для MrManto")
    uid = str(uuid.uuid4())
    role = "owner" if is_owner_name else "user"
    with db() as c:
        try:
            c.execute("INSERT INTO users(id,username,password_hash,role,created) VALUES(?,?,?,?,?)",
                      (uid, name, password_hash(body.password), role, int(time.time())))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Это имя пользователя уже занято")
    return {"token": token_for(uid), "user": {"id": uid, "username": name, "role": role, "premium": False}}

@app.post("/api/login")
def login(body: AuthBody):
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (body.username.strip(),)).fetchone()
    if not row or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(401, "Неверный логин или пароль")
    if row["blocked"]:
        raise HTTPException(403, "Аккаунт заблокирован")
    return {"token": token_for(row["id"]), "user": public_user(dict(row))}

@app.get("/api/me")
def me(u=Depends(current_user)):
    return public_user(u)

@app.get("/api/users")
def users(u=Depends(current_user)):
    with db() as c:
        rows = c.execute("SELECT * FROM users WHERE blocked=0 ORDER BY username").fetchall()
    return [public_user(dict(x)) for x in rows]

@app.get("/api/friends")
def get_friends(u=Depends(current_user)):
    with db() as c:
        rows = c.execute("""SELECT users.* FROM friendships JOIN users ON users.id=friendships.friend_id
                            WHERE friendships.user_id=? ORDER BY users.username""", (u["id"],)).fetchall()
    return [public_user(dict(x)) for x in rows]

@app.post("/api/friends/{username}")
def add_friend(username: str, u=Depends(current_user)):
    with db() as c:
        friend = c.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE AND blocked=0", (username,)).fetchone()
        if not friend:
            raise HTTPException(404, "Пользователь не найден")
        if friend["id"] == u["id"]:
            raise HTTPException(400, "Нельзя добавить самого себя")
        c.execute("INSERT OR IGNORE INTO friendships VALUES(?,?,?)", (u["id"], friend["id"], int(time.time())))
        c.execute("INSERT OR IGNORE INTO friendships VALUES(?,?,?)", (friend["id"], u["id"], int(time.time())))
    return {"ok": True}

@app.delete("/api/friends/{username}")
def remove_friend(username: str, u=Depends(current_user)):
    with db() as c:
        row = c.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        if row:
            c.execute("DELETE FROM friendships WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
                      (u["id"], row["id"], row["id"], u["id"]))
    return {"ok": True}

@app.get("/api/messages/{username}")
def get_messages(username: str, u=Depends(current_user)):
    with db() as c:
        other = c.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        if not other:
            raise HTTPException(404, "Пользователь не найден")
        rows = c.execute("""SELECT messages.*, a.username AS sender, b.username AS recipient
          FROM messages JOIN users a ON a.id=messages.sender_id
          JOIN users b ON b.id=messages.recipient_id
          WHERE (sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?)
          ORDER BY created LIMIT 500""", (u["id"], other["id"], other["id"], u["id"])).fetchall()
    return [dict(x) for x in rows]

@app.post("/api/messages")
def send_message(body: MessageBody, u=Depends(current_user)):
    with db() as c:
        other = c.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE AND blocked=0", (body.recipient,)).fetchone()
        if not other:
            raise HTTPException(404, "Получатель не найден")
        if other["id"] == u["id"]:
            raise HTTPException(400, "Нельзя отправить сообщение самому себе")
        mid = str(uuid.uuid4())
        c.execute("INSERT INTO messages VALUES(?,?,?,?,?)", (mid, u["id"], other["id"], body.body.strip(), int(time.time())))
    return {"ok": True, "id": mid}

@app.get("/api/playlists")
def list_playlists(u=Depends(current_user)):
    with db() as c:
        rows = c.execute("""SELECT p.*, users.username AS owner_name FROM playlists p
          JOIN users ON users.id=p.owner_id WHERE p.public=1 OR p.owner_id=?
          ORDER BY p.created DESC""", (u["id"],)).fetchall()
    out=[]
    for row in rows:
        item=dict(row); item["track_ids"]=json.loads(item["track_ids"]); item["public"]=bool(item["public"]); out.append(item)
    return out

@app.post("/api/playlists")
def create_playlist(body: PlaylistBody, u=Depends(current_user)):
    pid=str(uuid.uuid4())
    with db() as c:
        c.execute("INSERT INTO playlists VALUES(?,?,?,?,?,?,?)",
                  (pid,u["id"],body.name.strip(),body.description,int(body.public),json.dumps(body.track_ids),int(time.time())))
    return {"id":pid,"ok":True}

@app.put("/api/playlists/{playlist_id}")
def update_playlist(playlist_id: str, body: PlaylistBody, u=Depends(current_user)):
    with db() as c:
        cur=c.execute("UPDATE playlists SET name=?,description=?,public=?,track_ids=? WHERE id=? AND owner_id=?",
          (body.name.strip(),body.description,int(body.public),json.dumps(body.track_ids),playlist_id,u["id"]))
        if cur.rowcount==0: raise HTTPException(404,"Плейлист не найден или нет прав")
    return {"ok":True}

@app.delete("/api/playlists/{playlist_id}")
def delete_playlist(playlist_id: str, u=Depends(current_user)):
    with db() as c:
        c.execute("DELETE FROM playlists WHERE id=? AND owner_id=?",(playlist_id,u["id"]))
    return {"ok":True}

@app.post("/api/tracks")
async def upload_track(meta: str, audio: UploadFile = File(...), cover: Optional[UploadFile] = File(None), u=Depends(current_user)):
    try: data=TrackMeta(**json.loads(meta))
    except Exception: raise HTTPException(400,"Некорректные данные трека")
    if audio.content_type not in {"audio/mpeg","audio/mp3","audio/mp4","audio/aac","audio/ogg","audio/wav","audio/x-wav","audio/flac","audio/webm"}:
        raise HTTPException(415,"Неподдерживаемый формат аудио")
    raw=await audio.read(100*1024*1024+1)
    if len(raw)>100*1024*1024: raise HTTPException(413,"Максимальный размер аудио — 100 МБ")
    tid=str(uuid.uuid4()); audio_path=UPLOAD_DIR/(tid+"_"+Path(audio.filename or "audio").name)
    audio_path.write_bytes(raw)
    cover_path=None
    if cover:
        img=await cover.read(10*1024*1024+1)
        if len(img)>10*1024*1024: raise HTTPException(413,"Обложка слишком большая")
        ext=Path(cover.filename or ".jpg").suffix[:10] or ".img"
        cover_path=UPLOAD_DIR/(tid+"_cover"+ext); cover_path.write_bytes(img)
    with db() as c:
        c.execute("INSERT INTO tracks VALUES(?,?,?,?,?,?,?,?,?,?,?,1)",
          (tid,u["id"],data.title,data.artist,data.album,data.genre,data.lyrics,data.duration,str(audio_path),str(cover_path) if cover_path else None,int(time.time())))
    return {"id":tid,"ok":True}

@app.get("/api/tracks")
def list_tracks(u=Depends(current_user)):
    with db() as c:
        rows=c.execute("""SELECT tracks.*, users.username AS owner_name FROM tracks
          JOIN users ON users.id=tracks.owner_id WHERE approved=1 ORDER BY created DESC""").fetchall()
    return [{"id":x["id"],"owner_id":x["owner_id"],"owner_name":x["owner_name"],"title":x["title"],
      "artist":x["artist"],"album":x["album"],"genre":x["genre"],"lyrics":x["lyrics"],"duration":x["duration"],
      "audio_url":"/api/tracks/"+x["id"]+"/audio","cover_url":"/api/tracks/"+x["id"]+"/cover" if x["cover_path"] else None,
      "created":x["created"]} for x in rows]

@app.get("/api/tracks/{track_id}/audio")
def track_audio(track_id: str, u=Depends(current_user)):
    with db() as c: row=c.execute("SELECT audio_path FROM tracks WHERE id=? AND approved=1",(track_id,)).fetchone()
    if not row or not Path(row["audio_path"]).exists(): raise HTTPException(404,"Трек не найден")
    return FileResponse(row["audio_path"])

@app.get("/api/tracks/{track_id}/cover")
def track_cover(track_id: str, u=Depends(current_user)):
    with db() as c: row=c.execute("SELECT cover_path FROM tracks WHERE id=? AND approved=1",(track_id,)).fetchone()
    if not row or not row["cover_path"] or not Path(row["cover_path"]).exists(): raise HTTPException(404,"Обложка не найдена")
    return FileResponse(row["cover_path"])

@app.get("/api/rooms")
def get_rooms(u=Depends(current_user)):
    with db() as c:
        rows=c.execute("SELECT rooms.*, users.username AS owner_name FROM rooms JOIN users ON users.id=rooms.owner_id WHERE active=1 ORDER BY created DESC").fetchall()
    return [dict(x) for x in rows]

@app.post("/api/rooms")
def create_room(u=Depends(current_user)):
    code=secrets.token_urlsafe(5).replace("-","").replace("_","").upper()[:8]
    with db() as c:
        c.execute("INSERT INTO rooms(code,owner_id,created) VALUES(?,?,?)",(code,u["id"],int(time.time())))
        c.execute("INSERT INTO room_members VALUES(?,?,?)",(code,u["id"],int(time.time())))
    return {"code":code}

@app.post("/api/rooms/{code}/join")
def join_room(code: str, u=Depends(current_user)):
    with db() as c:
        room=c.execute("SELECT code FROM rooms WHERE code=? AND active=1",(code.upper(),)).fetchone()
        if not room: raise HTTPException(404,"Комната не найдена")
        c.execute("INSERT OR IGNORE INTO room_members VALUES(?,?,?)",(code.upper(),u["id"],int(time.time())))
    return {"ok":True}

@app.delete("/api/rooms/{code}")
def close_room(code: str, u=Depends(current_user)):
    with db() as c:
        cur=c.execute("UPDATE rooms SET active=0 WHERE code=? AND owner_id=?",(code.upper(),u["id"]))
        if cur.rowcount==0: raise HTTPException(404,"Комната не найдена")
    return {"ok":True}
