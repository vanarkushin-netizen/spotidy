import os, secrets, hashlib, hmac, base64, json, time, uuid
from io import BytesIO
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError
from gridfs import GridFSBucket
from bson import ObjectId

URI = os.getenv("MONGODB_URI", "").strip()
if not URI:
    raise RuntimeError("MONGODB_URI is not configured in Render Environment")
client = MongoClient(URI, serverSelectionTimeoutMS=10000)
client.admin.command("ping")
db = client[os.getenv("MONGODB_DATABASE", "spotidy")]
users = db.users
tracks = db.tracks
playlists = db.playlists
friends = db.friendships
messages = db.messages
rooms = db.rooms
members = db.room_members
bucket = GridFSBucket(db, bucket_name="track_files")
users.create_index([("username_lower", ASCENDING)], unique=True)
tracks.create_index([("created", DESCENDING)])
playlists.create_index([("owner_id", ASCENDING), ("created", DESCENDING)])
friends.create_index([("user_id", ASCENDING), ("friend_id", ASCENDING)], unique=True)
messages.create_index([("sender_id", ASCENDING), ("recipient_id", ASCENDING), ("created", ASCENDING)])
rooms.create_index([("code", ASCENDING)], unique=True)
members.create_index([("code", ASCENDING), ("user_id", ASCENDING)], unique=True)

OWNER_NAME="MrManto"
OWNER_SETUP_KEY=os.getenv("OWNER_SETUP_KEY","")
JWT_SECRET=os.getenv("JWT_SECRET",secrets.token_urlsafe(48))
TOKEN_TTL=60*60*24*30
app=FastAPI(title="Spotidy API",version="2.0.0")
app.add_middleware(CORSMiddleware,allow_origins=os.getenv("CORS_ORIGINS","*").split(","),allow_credentials=False,allow_methods=["GET","POST","PUT","DELETE","OPTIONS"],allow_headers=["Authorization","Content-Type"])

def password_hash(password,salt=None):
    salt=salt or secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),240000)
    return salt+"$"+base64.urlsafe_b64encode(digest).decode()
def verify_password(password,stored):
    try:
        salt,_=stored.split("$",1)
        return hmac.compare_digest(password_hash(password,salt),stored)
    except Exception: return False
def b64(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def token_for(uid):
    payload=b64(json.dumps({"sub":uid,"exp":int(time.time())+TOKEN_TTL}).encode())
    sig=b64(hmac.new(JWT_SECRET.encode(),payload.encode(),hashlib.sha256).digest())
    return payload+"."+sig
def current_user(authorization:Optional[str]=Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Требуется вход")
    try:
        payload,signature=authorization[7:].split(".",1)
        expected=b64(hmac.new(JWT_SECRET.encode(),payload.encode(),hashlib.sha256).digest())
        if not hmac.compare_digest(signature,expected): raise ValueError()
        data=json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
        if data["exp"]<time.time(): raise ValueError()
    except Exception: raise HTTPException(401,"Сессия истекла, войдите снова")
    row=users.find_one({"id":data["sub"]})
    if not row or row.get("blocked"): raise HTTPException(401,"Аккаунт недоступен")
    return row
def public_user(x):
    return {"id":x["id"],"username":x["username"],"role":x.get("role","user"),"premium":bool(x.get("premium",False)),"bio":x.get("bio",""),"avatar":x.get("avatar"),"created":x.get("created",0)}

class AuthBody(BaseModel):
    username:str=Field(min_length=3,max_length=24)
    password:str=Field(min_length=8,max_length=128)
    owner_key:Optional[str]=None
class MessageBody(BaseModel):
    recipient:str
    body:str=Field(min_length=1,max_length=2000)
class PlaylistBody(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    description:str=Field(default="",max_length=500)
    public:bool=True
    track_ids:list[str]=[]
class TrackMeta(BaseModel):
    title:str=Field(min_length=1,max_length=120)
    artist:str=Field(min_length=1,max_length=120)
    album:str=Field(default="",max_length=120)
    genre:str=Field(default="",max_length=60)
    lyrics:str=Field(default="",max_length=12000)
    duration:float=0

@app.get("/")
def root(): return {"service":"Spotidy API","status":"online","database":"MongoDB","owner":OWNER_NAME}
@app.get("/health")
def health():
    try: client.admin.command("ping"); return {"ok":True,"service":"spotidy","database":"mongodb"}
    except Exception: raise HTTPException(503,"MongoDB недоступна")

@app.post("/api/register")
def register(body:AuthBody):
    name=body.username.strip(); owner=name.casefold()==OWNER_NAME.casefold()
    if owner and (not OWNER_SETUP_KEY or not body.owner_key or not hmac.compare_digest(body.owner_key,OWNER_SETUP_KEY)): raise HTTPException(409,"Ник MrManto зарезервирован за владельцем Spotidy")
    if not owner and body.owner_key: raise HTTPException(400,"Ключ владельца разрешён только для MrManto")
    uid=str(uuid.uuid4()); role="owner" if owner else "user"
    try: users.insert_one({"id":uid,"username":name,"username_lower":name.casefold(),"password_hash":password_hash(body.password),"role":role,"premium":False,"bio":"","avatar":None,"blocked":False,"created":int(time.time())})
    except DuplicateKeyError: raise HTTPException(409,"Это имя пользователя уже занято")
    return {"token":token_for(uid),"user":{"id":uid,"username":name,"role":role,"premium":False}}
@app.post("/api/login")
def login(body:AuthBody):
    x=users.find_one({"username_lower":body.username.strip().casefold()})
    if not x or not verify_password(body.password,x["password_hash"]): raise HTTPException(401,"Неверный логин или пароль")
    if x.get("blocked"): raise HTTPException(403,"Аккаунт заблокирован")
    return {"token":token_for(x["id"]),"user":public_user(x)}
@app.get("/api/me")
def me(u=Depends(current_user)): return public_user(u)
@app.get("/api/users")
def list_users(u=Depends(current_user)): return [public_user(x) for x in users.find({"blocked":False}).sort("username",ASCENDING)]

@app.get("/api/friends")
def get_friends(u=Depends(current_user)):
    ids=[x["friend_id"] for x in friends.find({"user_id":u["id"]})]
    return [public_user(x) for x in users.find({"id":{"$in":ids},"blocked":False}).sort("username",ASCENDING)]
@app.post("/api/friends/{username}")
def add_friend(username:str,u=Depends(current_user)):
    x=users.find_one({"username_lower":username.casefold(),"blocked":False})
    if not x: raise HTTPException(404,"Пользователь не найден")
    if x["id"]==u["id"]: raise HTTPException(400,"Нельзя добавить самого себя")
    now=int(time.time())
    for a,b in [(u["id"],x["id"]),(x["id"],u["id"])]: friends.update_one({"user_id":a,"friend_id":b},{"$setOnInsert":{"created":now}},upsert=True)
    return {"ok":True}
@app.delete("/api/friends/{username}")
def remove_friend(username:str,u=Depends(current_user)):
    x=users.find_one({"username_lower":username.casefold()})
    if x: friends.delete_many({"$or":[{"user_id":u["id"],"friend_id":x["id"]},{"user_id":x["id"],"friend_id":u["id"]}]})
    return {"ok":True}

@app.get("/api/messages/{username}")
def get_messages(username:str,u=Depends(current_user)):
    x=users.find_one({"username_lower":username.casefold()})
    if not x: raise HTTPException(404,"Пользователь не найден")
    q={"$or":[{"sender_id":u["id"],"recipient_id":x["id"]},{"sender_id":x["id"],"recipient_id":u["id"]}]}
    out=[]
    for m in messages.find(q).sort("created",ASCENDING).limit(500):
        a=users.find_one({"id":m["sender_id"]}) or {}; b=users.find_one({"id":m["recipient_id"]}) or {}
        out.append({"id":m["id"],"sender_id":m["sender_id"],"recipient_id":m["recipient_id"],"body":m["body"],"created":m["created"],"sender":a.get("username",""),"recipient":b.get("username","")})
    return out
@app.post("/api/messages")
def send_message(body:MessageBody,u=Depends(current_user)):
    x=users.find_one({"username_lower":body.recipient.casefold(),"blocked":False})
    if not x: raise HTTPException(404,"Получатель не найден")
    if x["id"]==u["id"]: raise HTTPException(400,"Нельзя отправить сообщение самому себе")
    mid=str(uuid.uuid4()); messages.insert_one({"id":mid,"sender_id":u["id"],"recipient_id":x["id"],"body":body.body.strip(),"created":int(time.time())})
    return {"ok":True,"id":mid}

@app.get("/api/playlists")
def list_playlists(u=Depends(current_user)):
    out=[]
    for x in playlists.find({"$or":[{"public":True},{"owner_id":u["id"]}]}).sort("created",DESCENDING):
        owner=users.find_one({"id":x["owner_id"]}) or {}
        out.append({"id":x["id"],"owner_id":x["owner_id"],"owner_name":owner.get("username",""),"name":x["name"],"description":x.get("description",""),"public":bool(x.get("public",True)),"track_ids":x.get("track_ids",[]),"created":x["created"]})
    return out
@app.post("/api/playlists")
def create_playlist(body:PlaylistBody,u=Depends(current_user)):
    pid=str(uuid.uuid4()); playlists.insert_one({"id":pid,"owner_id":u["id"],"name":body.name.strip(),"description":body.description,"public":body.public,"track_ids":body.track_ids,"created":int(time.time())})
    return {"id":pid,"ok":True}
@app.put("/api/playlists/{playlist_id}")
def update_playlist(playlist_id:str,body:PlaylistBody,u=Depends(current_user)):
    r=playlists.update_one({"id":playlist_id,"owner_id":u["id"]},{"$set":{"name":body.name.strip(),"description":body.description,"public":body.public,"track_ids":body.track_ids}})
    if not r.matched_count: raise HTTPException(404,"Плейлист не найден или нет прав")
    return {"ok":True}
@app.delete("/api/playlists/{playlist_id}")
def delete_playlist(playlist_id:str,u=Depends(current_user)):
    playlists.delete_one({"id":playlist_id,"owner_id":u["id"]}); return {"ok":True}

@app.post("/api/tracks")
async def upload_track(meta:str,audio:UploadFile=File(...),cover:Optional[UploadFile]=File(None),u=Depends(current_user)):
    try: data=TrackMeta(**json.loads(meta))
    except Exception: raise HTTPException(400,"Некорректные данные трека")
    allowed={"audio/mpeg","audio/mp3","audio/mp4","audio/aac","audio/ogg","audio/wav","audio/x-wav","audio/flac","audio/webm"}
    if audio.content_type not in allowed: raise HTTPException(415,"Неподдерживаемый формат аудио")
    raw=await audio.read(100*1024*1024+1)
    if len(raw)>100*1024*1024: raise HTTPException(413,"Максимальный размер аудио — 100 МБ")
    tid=str(uuid.uuid4())
    aid=bucket.upload_from_stream((audio.filename or "audio").replace("/","_"),BytesIO(raw),metadata={"track_id":tid,"kind":"audio","owner_id":u["id"],"content_type":audio.content_type or "audio/mpeg"})
    cid=None
    if cover:
        img=await cover.read(10*1024*1024+1)
        if len(img)>10*1024*1024: bucket.delete(aid); raise HTTPException(413,"Обложка слишком большая")
        cid=bucket.upload_from_stream((cover.filename or "cover.jpg").replace("/","_"),BytesIO(img),metadata={"track_id":tid,"kind":"cover","owner_id":u["id"],"content_type":cover.content_type or "image/jpeg"})
    tracks.insert_one({"id":tid,"owner_id":u["id"],"title":data.title,"artist":data.artist,"album":data.album,"genre":data.genre,"lyrics":data.lyrics,"duration":data.duration,"audio_file_id":aid,"cover_file_id":cid,"created":int(time.time()),"approved":True})
    return {"id":tid,"ok":True}
@app.get("/api/tracks")
def list_tracks(u=Depends(current_user)):
    out=[]
    for x in tracks.find({"approved":True}).sort("created",DESCENDING):
        owner=users.find_one({"id":x["owner_id"]}) or {}
        out.append({"id":x["id"],"owner_id":x["owner_id"],"owner_name":owner.get("username",""),"title":x["title"],"artist":x["artist"],"album":x.get("album",""),"genre":x.get("genre",""),"lyrics":x.get("lyrics",""),"duration":x.get("duration",0),"audio_url":"/api/tracks/"+x["id"]+"/audio","cover_url":"/api/tracks/"+x["id"]+"/cover" if x.get("cover_file_id") else None,"created":x["created"]})
    return out
def file_stream(fid,default_type):
    try: f=bucket.open_download_stream(ObjectId(fid))
    except Exception: raise HTTPException(404,"Файл не найден")
    typ=(f.metadata or {}).get("content_type",default_type)
    def chunks():
        try:
            while True:
                part=f.read(1024*1024)
                if not part: break
                yield part
        finally: f.close()
    return StreamingResponse(chunks(),media_type=typ)
@app.get("/api/tracks/{track_id}/audio")
def track_audio(track_id:str,u=Depends(current_user)):
    x=tracks.find_one({"id":track_id,"approved":True})
    if not x: raise HTTPException(404,"Трек не найден")
    return file_stream(str(x["audio_file_id"]),"audio/mpeg")
@app.get("/api/tracks/{track_id}/cover")
def track_cover(track_id:str,u=Depends(current_user)):
    x=tracks.find_one({"id":track_id,"approved":True})
    if not x or not x.get("cover_file_id"): raise HTTPException(404,"Обложка не найдена")
    return file_stream(str(x["cover_file_id"]),"image/jpeg")

@app.get("/api/rooms")
def get_rooms(u=Depends(current_user)):
    out=[]
    for x in rooms.find({"active":True}).sort("created",DESCENDING):
        owner=users.find_one({"id":x["owner_id"]}) or {}
        out.append({"code":x["code"],"owner_id":x["owner_id"],"track_id":x.get("track_id"),"created":x["created"],"active":x["active"],"owner_name":owner.get("username","")})
    return out
@app.post("/api/rooms")
def create_room(u=Depends(current_user)):
    code=secrets.token_urlsafe(5).replace("-","").replace("_","").upper()[:8]
    rooms.insert_one({"code":code,"owner_id":u["id"],"track_id":None,"created":int(time.time()),"active":True})
    members.update_one({"code":code,"user_id":u["id"]},{"$setOnInsert":{"joined":int(time.time())}},upsert=True)
    return {"code":code}
@app.post("/api/rooms/{code}/join")
def join_room(code:str,u=Depends(current_user)):
    if not rooms.find_one({"code":code.upper(),"active":True}): raise HTTPException(404,"Комната не найдена")
    members.update_one({"code":code.upper(),"user_id":u["id"]},{"$setOnInsert":{"joined":int(time.time())}},upsert=True)
    return {"ok":True}
@app.delete("/api/rooms/{code}")
def close_room(code:str,u=Depends(current_user)):
    r=rooms.update_one({"code":code.upper(),"owner_id":u["id"]},{"$set":{"active":False}})
    if not r.matched_count: raise HTTPException(404,"Комната не найдена")
    return {"ok":True}
