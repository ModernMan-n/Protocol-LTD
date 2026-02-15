#!/usr/bin/env bash
#
# Установка LDT Panel + LDT Server (proxy) на Linux.
# Запуск: из корня репозитория — bash scripts/install.sh
#         или одной командой — curl -sSL https://.../install.sh | sudo bash
#         с клонированием — REPO_URL=https://github.com/.../Protocol-LTD.git bash install.sh
#
set -e

# Каталог установки: по умолчанию /opt/ldt; при запуске из репозитория — корень репо
INSTALL_DIR="${INSTALL_DIR:-/opt/ldt}"
REPO_URL="${REPO_URL:-}"
# Если скрипт лежит в scripts/ внутри репо, используем родительский каталог как корень
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/../server_ldt.py" && -d "${SCRIPT_DIR}/../panel" ]]; then
  INSTALL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
  FROM_REPO=1
else
  FROM_REPO=0
fi

# Порты и секрет: из переменных окружения или интерактивно
PANEL_PORT="${LDT_PANEL_PORT:-2087}"
LDT_PORT="${LDT_SERVER_PORT:-8443}"
BIND_HOST="${LDT_BIND_HOST:-0.0.0.0}"
PANEL_SECRET="${LDT_PANEL_SECRET:-}"
# LDT_NONINTERACTIVE=1 — не спрашивать, использовать только переменные

# --- Проверка прав и ОС ---
if [[ $EUID -ne 0 ]] && [[ -z "${LDT_INSTALL_USER}" ]]; then
  echo "Запустите скрипт с sudo или задайте LDT_INSTALL_USER для установки в домашний каталог пользователя."
  echo "  sudo bash scripts/install.sh"
  echo "  или: LDT_INSTALL_USER=myuser bash scripts/install.sh"
  exit 1
fi

need_install_packages() {
  command -v python3 &>/dev/null && python3 -c "import venv" 2>/dev/null || return 0
  return 1
}

install_deps_debian() {
  apt-get update -qq
  apt-get install -y -qq python3 python3-pip python3-venv python3-dev git || true
}

install_deps_rhel() {
  yum install -y python3 python3-pip python3-devel git 2>/dev/null || \
  dnf install -y python3 python3-pip python3-devel git 2>/dev/null || true
}

# --- Установка зависимостей ОС ---
if [[ -z "${LDT_INSTALL_USER}" ]]; then
  if need_install_packages 2>/dev/null; then
    if [[ -f /etc/debian_version ]]; then
      install_deps_debian
    elif [[ -f /etc/redhat-release ]] || [[ -f /etc/fedora-release ]]; then
      install_deps_rhel
    else
      echo "Установите вручную: python3 (>=3.10), python3-pip, python3-venv"
      exit 1
    fi
  fi
fi

# --- Клонирование репозитория (если не из репо) ---
if [[ "$FROM_REPO" -eq 0 ]]; then
  if [[ -z "$REPO_URL" ]]; then
    echo "Не найден каталог проекта (server_ldt.py, panel/)."
    echo "Варианты:"
    echo "  1) Запустите из корня репозитория: cd /path/to/Protocol-LTD && sudo bash scripts/install.sh"
    echo "  2) Задайте REPO_URL для клонирования: sudo REPO_URL=https://github.com/.../Protocol-LTD.git bash install.sh"
    exit 1
  fi
  mkdir -p "$(dirname "$INSTALL_DIR")"
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    (cd "$INSTALL_DIR" && git pull --quiet 2>/dev/null || true)
  else
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR" 2>/dev/null || {
      echo "Не удалось клонировать $REPO_URL в $INSTALL_DIR"
      exit 1
    }
  fi
fi

cd "$INSTALL_DIR"

# --- Интерактивный ввод (если не задано переменными) ---
if [[ -z "${LDT_NONINTERACTIVE}" ]]; then
  echo ""
  echo "LDT: установка панели и сервера (proxy)"
  echo "Каталог: $INSTALL_DIR"
  echo ""
  read -p "Порт панели [${PANEL_PORT}]: " input_port
  PANEL_PORT="${input_port:-$PANEL_PORT}"
  read -p "Порт LDT-сервера (proxy) [${LDT_PORT}]: " input_ldt
  LDT_PORT="${input_ldt:-$LDT_PORT}"
  read -p "Секрет панели (API-ключ; пусто = без защиты): " input_secret
  PANEL_SECRET="${input_secret:-$PANEL_SECRET}"
  echo ""
fi

# --- Виртуальное окружение и зависимости ---
VENV_DIR="$INSTALL_DIR/venv"
if [[ ! -d "$VENV_DIR" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/pip" install -q --upgrade pip
"$VENV_DIR/bin/pip" install -q -r requirements.txt
"$VENV_DIR/bin/pip" install -q -r panel/requirements.txt

# --- Файл окружения ---
ENV_FILE="$INSTALL_DIR/.env"
cat > "$ENV_FILE" << EOF
# LDT — сгенерировано install.sh
LDT_PANEL_PORT=$PANEL_PORT
LDT_PANEL_HOST=$BIND_HOST
LDT_SERVER_PORT=$LDT_PORT
LDT_DATABASE_PATH=$INSTALL_DIR/panel/panel.db
LDT_PANEL_SECRET=$PANEL_SECRET
EOF
chmod 600 "$ENV_FILE" 2>/dev/null || true

# --- Инициализация БД панели ---
"$VENV_DIR/bin/python" -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
import os
for line in open('$ENV_FILE'):
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        k, v = line.split('=', 1)
        os.environ[k.strip()] = v.strip()
from panel.backend import database as db
db.init_db()
print('DB OK')
"

# --- Systemd (только при установке от root) ---
if [[ $EUID -eq 0 ]] && [[ -z "${LDT_INSTALL_USER}" ]] && command -v systemctl &>/dev/null; then
  PANEL_SVC="/etc/systemd/system/ldt-panel.service"
  SERVER_SVC="/etc/systemd/system/ldt-server.service"

  cat > "$PANEL_SVC" << EOF
[Unit]
Description=LDT Panel (Lockdown Transport)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_DIR/bin/uvicorn panel.backend.main:app --host $BIND_HOST --port $PANEL_PORT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

  cat > "$SERVER_SVC" << EOF
[Unit]
Description=LDT Server (proxy)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_DIR/bin/python server_ldt.py --mode proxy --host $BIND_HOST --port $LDT_PORT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable ldt-panel ldt-server
  systemctl restart ldt-panel ldt-server
  echo ""
  echo "Сервисы systemd: ldt-panel, ldt-server — включены и запущены."
else
  echo ""
  echo "Сервисы systemd не созданы (запуск не от root или нет systemctl)."
  echo "Запуск вручную:"
  echo "  cd $INSTALL_DIR && set -a && . ./.env && set +a"
  echo "  $VENV_DIR/bin/uvicorn panel.backend.main:app --host $BIND_HOST --port $PANEL_PORT   # панель"
  echo "  $VENV_DIR/bin/python server_ldt.py --mode proxy --host $BIND_HOST --port $LDT_PORT  # LDT proxy"
fi

# --- Итог ---
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-YOUR_SERVER_IP}"
echo ""
echo "=============================================="
echo "  LDT установлен в $INSTALL_DIR"
echo "=============================================="
echo "  Панель:    http://${SERVER_IP}:${PANEL_PORT}"
echo "  LDT proxy: ${SERVER_IP}:${LDT_PORT} (режим proxy)"
echo ""
echo "  В панели: добавьте узел (адрес этого сервера), инбаунд (порт $LDT_PORT, транспорт tcp или tls),"
echo "  пользователей — и копируйте ссылки ldt:// для выдачи клиентам."
echo ""
if [[ -n "$PANEL_SECRET" ]]; then
  echo "  API-ключ панели задан — в интерфейсе введите его в поле «API ключ»."
else
  echo "  Секрет панели не задан — доступ к API без ключа (задайте LDT_PANEL_SECRET в $ENV_FILE и перезапустите)."
fi
echo "=============================================="
