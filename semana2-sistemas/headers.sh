#!/data/data/com.termux/files/usr/bin/bash
# headers.sh — auditoria de headers de segurança HTTP (CS50 Semana 3: Securing Software)
# Uso: ./headers.sh https://seu-site-ou-site-autorizado
# Só teste sites seus ou com autorização. A ferramenta só lê os headers públicos (HEAD).

URL="${1:-https://null-rd.github.io}"

echo "== Auditoria de headers: $URL =="
HEADERS=$(curl -sI --max-time 15 "$URL")

if [ -z "$HEADERS" ]; then
  echo "Nao consegui ler os headers. Confira a URL e a conexao."
  exit 1
fi

echo "$HEADERS" | head -n 1
echo

SCORE=0
check() {
  local name="$1" desc="$2"
  if echo "$HEADERS" | grep -qi "^$name:"; then
    echo "[OK]      $name — $desc"
    SCORE=$((SCORE+1))
  else
    echo "[FALTA]   $name — $desc"
  fi
}

check "Content-Security-Policy" "limita de onde scripts/estilos podem carregar (defesa contra XSS)"
check "Strict-Transport-Security" "forca HTTPS (HSTS)"
check "X-Content-Type-Options" "impede o navegador de adivinhar o tipo do arquivo (nosniff)"
check "X-Frame-Options" "impede seu site de ser embutido em iframe alheio (clickjacking)"
check "Referrer-Policy" "controla quanto do endereco vaza pra outros sites"
check "Permissions-Policy" "liga/desliga recursos do navegador (camera, microfone, etc.)"

echo
echo "Placar: $SCORE/6 headers de seguranca presentes."
echo "Lembrete da Semana 3: header e camada extra; a defesa principal e tratar a entrada do usuario (escapes, prepared statements, validacao no servidor)."
