# Spotidy

Spotidy — твой музыкальный сервис с общим каталогом, плейлистами, Jam-комнатами, Blend и офлайн-загрузками.

## Discord Rich Presence

Чтобы отображать в Discord название трека и исполнителя, запусти локальный Python-помощник:

```powershell
py -m pip install -r requirements-discord.txt
py discord_presence.py
```

При первом запуске потребуется Application ID приложения Spotidy из [Discord Developer Portal](https://discord.com/developers/applications).

Полная инструкция: [DISCORD_PRESENCE_SETUP.md](DISCORD_PRESENCE_SETUP.md).

Для обычного API-сервера используй основной файл `requirements.txt`. Discord-помощник — отдельная программа для компьютера и не устанавливается на Render.
