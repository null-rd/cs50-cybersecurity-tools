#!/usr/bin/env bash
# install.sh — instala o CS50 Cybersecurity Tools no Termux (sem root)
# NullSec Labs
set -u

echo "=== CS50 Cybersecurity Tools — NullSec Labs ==="
echo ""

# detecta Termux
if [ -d "/data/data/com.termux" ] || [ -n "${TERMUX_VERSION:-}" ]; then
  echo "Ambiente: Termux detectado."
  echo "Instalando dependências (curl, openssl, coreutils)..."
  pkg install -y curl openssl coreutils 2>/dev/null || echo "  (se algo falhar, rode: pkg update && pkg install curl openssl coreutils)"
  BIN_DIR="${PREFIX:-$HOME}/bin"
else
  echo "Ambiente: Linux comum."
  BIN_DIR="$HOME/bin"
fi
mkdir -p "$BIN_DIR"

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
for tool in \
  "semana0-contas/passcheck.sh" \
  "semana1-dados/hashkit.sh" \
  "semana1-dados/caesar.sh" \
  "semana2-sistemas/netcheck.sh" \
  "semana2-sistemas/headers.sh" \
  "semana3-software/webaudit.sh" \
  "semana4-privacidade/privcheck.sh"
do
  name="$(basename "$tool")"
  cp "$SRC_DIR/$tool" "$BIN_DIR/$name"
  chmod +x "$BIN_DIR/$name"
  echo "  instalado: $name"
done

echo ""
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "Adicionando $BIN_DIR ao PATH no ~/.bashrc..."
    echo "export PATH=\"$BIN_DIR:\$PATH\"" >> "$HOME/.bashrc"
    echo "  (feche e abra o Termux, ou rode: source ~/.bashrc)"
    ;;
esac

echo ""
echo "Pronto! Teste assim:"
echo "  passcheck.sh --gen"
echo "  caesar.sh \"Wklv lv d whvw\""
echo "  webaudit.sh https://null-rd.github.io"
echo "  privcheck.sh https://example.com"
echo "  netcheck.sh tls github.com"
echo ""
echo "Regra da casa: só teste sistemas seus ou com autorização por escrito."
