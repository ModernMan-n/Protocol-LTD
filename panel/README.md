# LDT Panel (Lockdown Transport, в стиле 3x-ui)

Веб-панель для управления узлами, инбаундами и пользователями протокола LDT с учётом работы в условиях whitelist в РФ.

## Возможности

- **Узлы** — серверы (адрес/домен).
- **Инбаунды** — порт, транспорт (tcp / tls / ws / wss), SNI из whitelist.
- **Пользователи** — UUID, лимит трафика, срок действия.
- **Подписка** — ссылки формата `ldt://uuid@host:port?transport=tls&sni=cloud.mail.ru` для клиентов.

## Запуск

Из корня репозитория:

```bash
pip install -r panel/requirements.txt
set LDT_PANEL_PORT=2087
python -m uvicorn panel.backend.main:app --host 0.0.0.0 --port 2087
```

Или из папки `panel`:

```bash
pip install -r requirements.txt
uvicorn backend.main:app --host 0.0.0.0 --port 2087
```

Откройте в браузере: http://localhost:2087

## Переменные окружения

- `LDT_PANEL_HOST` / `PLVPN_LISTEN_HOST` — хост (по умолчанию 0.0.0.0).
- `LDT_PANEL_PORT` / `PLVPN_PANEL_PORT` — порт панели (2087).
- `LDT_DATABASE_PATH` / `PLVPN_DATABASE_PATH` — путь к SQLite БД (по умолчанию `panel/panel.db`).

## Домены whitelist

Список для выбора SNI в инбаундах: `panel/whitelist_domains.txt`. Источник: [russia-mobile-internet-whitelist](https://github.com/hxehex/russia-mobile-internet-whitelist).
