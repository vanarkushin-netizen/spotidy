# Spotidy

Spotidy — твой музыкальный сервис с общим каталогом, плейлистами, Jam-комнатами, Blend и офлайн-загрузками.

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
