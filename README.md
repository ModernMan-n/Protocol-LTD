# LDT — Lockdown Transport (Protocol-LTD)

Собственный протокол туннелирования с шифрованием (X25519, ChaCha20-Poly1305), панель в стиле 3x-ui и транспорты для работы в условиях whitelist в РФ.

## Требования

- Python 3.10+
- Зависимости: `pip install -r requirements.txt`

## Быстрый старт (TCP)

```bash
pip install -r requirements.txt
python server.py 8443
# В другом терминале:
python client.py 127.0.0.1 8443
```

## Быстрый старт (TLS)

```bash
pip install -r requirements.txt
python scripts/gen_ldt_cert.py --out-dir .
python server_ldt.py --transport tls --port 8443 --cert cert.pem --key key.pem
# В другом терминале (клиент без проверки сертификата, для теста):
python client_ldt.py "ldt://test@127.0.0.1:8443?transport=tls" --test
```

## Структура проекта

| Путь | Назначение |
|------|------------|
| **PROTOCOL.md** | Спецификация протокола LDT |
| **src/crypto_ldt.py** | Криптография (X25519, HKDF, ChaCha20-Poly1305) |
| **src/protocol_ldt.py** | Формат кадров (data, auth/UUID) |
| **src/tunnel_ldt.py** | Handshake и туннель |
| **src/transport_ldt.py** | TLS (SNI) и WebSocket |
| **server_ldt.py** | Сервер: TCP/TLS/WS, `--mode echo|proxy`, учёт трафика |
| **client_ldt.py** | Клиент: парсит `ldt://`, транспорт + SNI |
| **client_socks5.py** | Локальный SOCKS5-прокси через LDT (нужен сервер `--mode proxy`) |
| **server.py** / **client.py** | Простой TCP тест (эхо) |
| **scripts/gen_ldt_cert.py** | Генерация самоподписанного сертификата для TLS |
| **panel/** | Веб-панель (узлы, инбаунды, пользователи, ldt:// подписки) |

## Панель (в стиле 3x-ui)

```bash
pip install -r panel/requirements.txt
python -m uvicorn panel.backend.main:app --host 0.0.0.0 --port 2087
```
Откройте http://localhost:2087 — узлы, инбаунды, пользователи, ссылки **ldt://** с транспортом и SNI из whitelist.

Чтобы сервер `server_ldt.py` вёл учёт трафика в панели, задайте путь к той же БД:
```bash
set LDT_DATABASE_PATH=.\panel\panel.db
python server_ldt.py --port 8443
```

## Сервер и клиент LDT

**Сервер** (по умолчанию `--mode echo`; для прокси наружу — `--mode proxy`):
```bash
python server_ldt.py --port 8443
python server_ldt.py --mode proxy --port 8443
python server_ldt.py --transport tls --port 8443 --cert cert.pem --key key.pem --mode proxy
```

**Клиент** (ссылка или аргументы):
```bash
python client_ldt.py "ldt://USER_UUID@1.2.3.4:8443?transport=tls&sni=cloud.mail.ru" --test
python client_ldt.py --host 127.0.0.1 --port 8443 --transport tls --sni cloud.mail.ru --uuid USER_UUID --test
# Долгое соединение: keepalive каждые 30 с (PING/PONG)
python client_ldt.py "ldt://USER_UUID@host:8443" --keepalive 30
```

**Локальный SOCKS5-прокси** (трафик через LDT; в браузере/системе укажите прокси 127.0.0.1:1080):
```bash
python client_socks5.py "ldt://USER_UUID@host:8443?transport=tls&sni=cloud.mail.ru"
# Свой порт: --port 1081  --listen 127.0.0.1
```
Сервер должен быть запущен с **`--mode proxy`**.

## Переменные окружения

См. **.env.example**. Основные:

- **LDT_PANEL_HOST**, **LDT_PANEL_PORT** — хост и порт панели (по умолчанию 0.0.0.0:2087).
- **LDT_PANEL_SECRET** — если задан, все запросы к `/api/*` требуют заголовок `X-API-Key` или `Authorization: Bearer <secret>`. В интерфейсе панели есть поле «API ключ».
- **LDT_DATABASE_PATH** — путь к SQLite БД панели; если задан при запуске `server_ldt.py`, включается учёт трафика по UUID и проверка лимита/срока.
- **PLVPN_*** — те же настройки со старыми именами (совместимость).

## Установка на сервер (одна команда)

Развёртывание панели и LDT proxy на Linux (VPS):

```bash
git clone https://github.com/YOUR_USER/Protocol-LTD.git
cd Protocol-LTD
sudo bash scripts/install.sh
```

Скрипт запросит порт панели, порт LDT и секрет API; установит зависимости, создаст .env и systemd-сервисы `ldt-panel`, `ldt-server`. Неинтерактивно: `sudo LDT_NONINTERACTIVE=1 LDT_PANEL_SECRET=ключ bash scripts/install.sh`.

Подробно: **docs/INSTALL_SERVER.md**.

## Документация

- **docs/INSTALL_SERVER.md** — установка панели и LDT на сервер (bash, systemd, кастомизация).
- **docs/WHITELIST_TRANSPORT.md** — использование транспорта в условиях whitelist в РФ (TLS SNI, WebSocket).

## Дальнейшее развитие

- TUN-интерфейс для маршрутизации трафика.
- UDP-транспорт.
