# Spotidy

## Discord Activity (Embedded App SDK)

Spotidy now includes a Discord Embedded App SDK connection flow. Open Spotidy as an Activity inside Discord, then use **Settings → Discord Activity → Connect Discord**. When the connection is authorized, playback and pause events update the Activity Rich Presence with the current track and artist.

### Render configuration

Add this environment variable to the Spotidy API service in Render:

- `DISCORD_CLIENT_SECRET` — the OAuth2 Client Secret from the same Discord application. Keep it private; do not put it in GitHub or send it in chat.

The application ID is already configured as `1584821016398405654`. The backend exchanges the one-time OAuth code at `POST /api/discord/token`; the Client Secret stays on the server.

### Discord requirements

- Activities must be enabled and the URL mapping must point to the deployed Spotidy site.
- Add the placeholder redirect URI `https://127.0.0.1` under the application's OAuth2 Redirects, as described in Discord's Activity setup guide.
- The custom personal Rich Presence update requests `rpc.activities.write`. Discord documents this scope as restricted to approved applications, so the connection may be denied until Discord grants access. The SDK integration cannot bypass that restriction.
- Open Spotidy from Discord's App Launcher to run it as an Activity. Opening the normal website in a browser does not establish the Embedded App SDK connection.

Spotidy — твой музыкальный сервис с общим каталогом, плейлистами, Jam-комнатами, Blend и офлайн-загрузками.

## Popular charts and Apple Music playback

The Spotidy home page and **Популярное 400+** page load current Apple Music charts for Russia, the United States, the United Kingdom, Canada, and Australia through `GET /api/discover/popular`.

For in-app full-track playback, Spotidy uses Apple's MusicKit on the Web. Each user must authorize Apple Music in Spotidy, and full playback requires a valid Apple Music subscription. Spotidy does not download, host, or proxy commercial recordings.

### Apple Music setup in Render

MusicKit requires an Apple Developer Program account and a Media Services private key associated with a Media ID that has MusicKit enabled. Creating the key is an Account Holder/Admin task. Apple requires the person enrolling in the paid Developer Program to be the legal age of majority in their region, so the eligible adult responsible for the app must manage this account and its agreements.

Add these environment variables to the **Spotidy API** service in Render:

- `APPLE_MUSIC_TEAM_ID` — Team ID from Apple Developer account Membership details.
- `APPLE_MUSIC_KEY_ID` — Key ID shown for the Media Services private key.
- `APPLE_MUSIC_PRIVATE_KEY` — complete contents of the downloaded `.p8` private key. Keep it only in Render Environment; never commit it to GitHub or send it in chat.
- `APPLE_MUSIC_ALLOWED_ORIGINS` — optional comma-separated web origins. By default, Spotidy allows `https://spotidy-api.onrender.com` and `https://vanarkushin-netizen.github.io`.

The backend signs a short-lived ES256 developer token at `GET /api/apple-music/developer-token`; the private key is never sent to the browser. After Render deploys, open **Spotidy → Settings → Apple Music → Подключить Apple Music**. The home page's popular-track Play buttons then use the same bottom player as Spotidy uploads.



## Discord Rich Presence

В интеграции уже прописан Discord Application ID `1584821016398405654`. Вручную вводить его не нужно.

На Windows открой PowerShell в папке проекта и выполни:

```powershell
py -m pip install -r requirements-discord.txt
py discord_presence.py
```

Затем открой Discord Desktop и включи показ треков в **Настройки Spotidy → Discord Rich Presence**.

Полная инструкция: [DISCORD_PRESENCE_SETUP.md](DISCORD_PRESENCE_SETUP.md).

Для обычного API-сервера используй основной файл `requirements.txt`. Discord-помощник — отдельная программа для компьютера и не устанавливается на Render.
