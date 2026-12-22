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

Spotidy — твой музыкальный сервис с каталогом треков, которые пользователи загружают сами, плейлистами, Jam-комнатами, Blend и офлайн-загрузками.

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

## Музыкальные подборки и тексты

- Раздел **Тебе** содержит Discover Weekly, Release Radar и Daylist. Подборки формируются из пользовательских треков, истории и избранного.
- Плейлисты можно организовать по папкам и приглашать других пользователей Spotidy для совместного редактирования.
- В разделе **Текст песни** поддерживаются строки LRC с временными метками. При загрузке своего трека добавляй по одной строке в формате:

```text
[00:12.50] Первая строка
[00:16.20] Следующая строка
[00:20.00] Ещё одна строка
```

Текст и временные метки загружает пользователь; внешний каталог текстов песен не подключён.
- Умное перемешивание старается избегать недавних повторов и учитывать жанр и исполнителя текущего трека.
- Интерфейс получил анимации, новые SVG-значки и адаптацию для мобильного экрана.

Подборки работают по музыке, которую пользователи загрузили в Spotidy. Это не подключение к каталогу Spotify и не перенос лицензированного каталога Spotify.

## Интерфейс и производительность

- Основная навигация оставлена для главной, поиска, каталога, рекомендаций и медиатеки. Демонстрационные Premium, Store и Connect больше не выводятся в меню.
- Каталог и поиск используют `GET /api/catalog` с серверной пагинацией и поиском. Браузер получает только текущую страницу результатов.
- Рекомендации `GET /api/discover` рассчитываются на сервере по истории прослушивания, избранному и жанрам.
- При запуске клиент синхронизирует свежую часть общего каталога и собственные загрузки. Дополнительные записи подгружаются по мере открытия каталога, поиска, плейлистов, избранного и истории.
- Воспроизведение, декодирование и вывод звука остаются в браузере — это работа HTML Audio API. Аудиофайл запрашивается у сервера только при прослушивании.
- Service Worker использует новую версию кеша приложения, чтобы обновления интерфейса не застревали в старой копии.


## Track moderation and creator controls

New uploads enter the moderation queue and stay private until the owner approves them. The owner dashboard keeps separate views for pending, published, rejected, and all tracks; reviewed tracks remain available for listening, unpublishing, republishing, or deletion. Creators can see each track's moderation state and delete their own uploads from their library.

Published tracks increment a server-side play counter after playback successfully starts. Artist pages show the creator's published track count and combined plays.


## Player audio effects

- Browser-side three-band equalizer (bass, mids, treble) with per-browser saved settings.
- Adjustable crossfade and Automix controls are available in Settings. Crossfade is a client-side volume transition; exact gapless playback depends on browser decoding and source-file encoding.
- The current service stores uploaded source audio as-is. A selectable lossless/bitrate quality ladder requires server-side transcoding and is not represented as a quality switch until that pipeline exists.


## Social, media and sharing APIs

- Artist follow/unfollow endpoints and in-app notifications for new followers, direct messages, and newly approved releases.
- Friends listening presence is shared while a user is playing; stale presence expires from the activity view.
- Public JSON share endpoints are available for approved tracks and public playlists.
- Podcasts, audiobooks, and music-video submissions are stored as pending external HTTPS links and require owner approval before appearing in the media catalogs. These are links to hosted media, not files hosted/transcoded by Spotidy.
- Premium payments, audio transcoding/quality tiers, guaranteed gapless playback, and cross-device playback handoff still require dedicated provider/streaming infrastructure and are not represented as fully implemented.

## Artist pages and duplicate upload protection

- Artist directory entries open a full creator page with avatar, banner, artist bio, follower count, published-track count, total plays, album groups, popular tracks, and the complete published discography.
- Artist pages use the account's saved artist name, biography, avatar, and banner. A track's creator link opens the uploader's artist page.
- Uploads are checked on the server, not only in the browser. Spotidy stores a persistent SHA-256 fingerprint of the audio stream and a normalized title/artist key, so changing a filename, cover, letter case, spaces, punctuation, or MP3 metadata does not create a new upload.
- Existing tracks are added to the duplicate registry once during the database migration. Registry entries remain after a track is deleted, preventing the same source file from being uploaded again.
- MP3 tag-only changes are ignored when creating the audio fingerprint. Re-encoding audio changes the underlying stream, so no byte-based hash can prove that two re-encoded files are the same recording; the normalized title/artist check provides an additional duplicate guard.

## Artist accounts and verification

- The first successful music upload permanently marks the account as an artist. This remains true even if the creator later deletes their first upload.
- Artist pages use a stage name when supplied. Public track credits link the visible performer name directly to the creator's page and do not display the creator's login name.
- Artist verification is application-based. A creator submits a short explanation and optional evidence links from their profile; only the Spotidy owner can review the request and approve the verified badge. The badge is stored server-side and cannot be set through the normal profile editor.
- The owner verification queue is available in the owner control center under **Верификация**. Rejected requests may be resubmitted.

