#!/usr/bin/env bash
# hashkit — canivete de hashes: identificar, calcular, verificar integridade, apagar de verdade
# NullSec Labs · CS50 Cybersecurity Tools (Semana 1 — Securing Data)
# Uso:
#   ./hashkit.sh id <hash>                 identifica o tipo do hash
#   ./hashkit.sh hash <arquivo>            calcula MD5/SHA-1/SHA-256/SHA-512
#   ./hashkit.sh verify <arquivo> <sha256> confere a integridade
#   ./hashkit.sh wipe <arquivo> [passes]   sobrescreve e apaga (exclusão de verdade)

set -u
C_RESET='\033[0m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[1;31m'; C_CYAN='\033[1;36m'

banner() {
  printf "${C_CYAN}"
  cat <<'EOF'
 _   _           _     _  ___ _
| | | | __ _ ___| |__ | |/ (_) |_
| |_| |/ _` / __| '_ \| ' /| | __|
|  _  | (_| \__ \ | | | . \| | |_
|_| |_|\__,_|___/_| |_|_|\_\_|\__|
EOF
  printf "${C_RESET} NullSec Labs · hashes e integridade (Semana 1)\n\n"
}

cmd_id() {
  local h="$1" len=${#1}
  echo "Hash: $h"
  echo "Comprimento: $len caracteres"
  case "$h" in
    '$2a$'*|'$2b$'*|'$2y$'*) echo "Tipo provável: bcrypt (hash lento, feito pra senhas)"; return ;;
    '$argon2'*)              echo "Tipo provável: Argon2 (hash lento moderno, pra senhas)"; return ;;
    '$6$'*)                  echo "Tipo provável: SHA-512 crypt (Linux /etc/shadow)"; return ;;
    '$5$'*)                  echo "Tipo provável: SHA-256 crypt (Linux /etc/shadow)"; return ;;
    '$1$'*)                  echo "Tipo provável: MD5 crypt (Linux antigo)"; return ;;
    '$pbkdf2'*)              echo "Tipo provável: PBKDF2 (derivado de senha)"; return ;;
    '*'*)                    if [ "$len" -eq 41 ]; then echo "Tipo provável: MySQL 4.1+ (SHA-1 duplo)"; return; fi ;;
  esac
  if [[ "$h" =~ ^[0-9a-fA-F]+$ ]]; then
    case "$len" in
      32)  echo "Tipo provável: MD5 (128 bits) — rápido demais pra senha, ok pra integridade legada" ;;
      40)  echo "Tipo provável: SHA-1 (160 bits) — quebrado pra colisão, evite" ;;
      56)  echo "Tipo provável: SHA-224" ;;
      64)  echo "Tipo provável: SHA-256 (256 bits) — padrão atual pra integridade" ;;
      96)  echo "Tipo provável: SHA-384" ;;
      128) echo "Tipo provável: SHA-512 (512 bits)" ;;
      16)  echo "Tipo provável: MySQL antigo / CRC de 64 bits" ;;
      *)   echo "Hex de $len caracteres — não bate com um hash clássico; pode ser truncado ou outro formato" ;;
    esac
  else
    echo "Não parece hex puro nem formato crypt conhecido. Pode ser Base64, JWT ou token opaco."
  fi
  echo ""
  echo "Lembrete da Semana 1: hash rápido (MD5/SHA-256) serve pra INTEGRIDADE."
  echo "Pra SENHA, o certo é hash lento com salt: bcrypt, Argon2 ou scrypt."
}

cmd_hash() {
  local f="$1"
  [ -f "$f" ] || { printf "${C_RED}Arquivo não encontrado: %s${C_RESET}\n" "$f"; exit 1; }
  echo "Arquivo: $f ($(stat -c%s "$f" 2>/dev/null || wc -c < "$f") bytes)"
  printf "MD5....: %s\n" "$(md5sum "$f" | awk '{print $1}')"
  printf "SHA-1..: %s\n" "$(sha1sum "$f" | awk '{print $1}')"
  printf "SHA-256: %s\n" "$(sha256sum "$f" | awk '{print $1}')"
  printf "SHA-512: %s\n" "$(sha512sum "$f" | awk '{print $1}')"
}

cmd_verify() {
  local f="$1" expected
  expected=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
  [ -f "$f" ] || { printf "${C_RED}Arquivo não encontrado: %s${C_RESET}\n" "$f"; exit 1; }
  local actual
  actual=$(sha256sum "$f" | awk '{print $1}')
  echo "Esperado: $expected"
  echo "Calculado: $actual"
  if [ "$actual" = "$expected" ]; then
    printf "${C_GREEN}ÍNTEGRO — o arquivo é exatamente o esperado.${C_RESET}\n"
  else
    printf "${C_RED}DIFERENTE — arquivo alterado, corrompido ou hash errado. Não confie.${C_RESET}\n"
    exit 2
  fi
}

cmd_wipe() {
  local f="$1" passes="${2:-3}"
  [ -f "$f" ] || { printf "${C_RED}Arquivo não encontrado: %s${C_RESET}\n" "$f"; exit 1; }
  local size
  size=$(stat -c%s "$f" 2>/dev/null || wc -c < "$f")
  printf "${C_YELLOW}WIPE: %s (%s bytes) será sobrescrito %s vez(es) e apagado.${C_RESET}\n" "$f" "$size" "$passes"
  printf "Isso é irreversível. Digite APAGAR pra confirmar: "
  read -r confirm
  [ "$confirm" = "APAGAR" ] || { echo "Cancelado. Nada foi apagado."; exit 0; }
  local i
  for ((i=1;i<=passes;i++)); do
    dd if=/dev/urandom of="$f" bs=4096 count=$(( (size+4095)/4096 )) conv=notrunc status=none 2>/dev/null
    echo "  passe $i/$passes (aleatório) ok"
  done
  dd if=/dev/zero of="$f" bs=4096 count=$(( (size+4095)/4096 )) conv=notrunc status=none 2>/dev/null
  echo "  passe final (zeros) ok"
  sync 2>/dev/null || true
  rm -f "$f"
  printf "${C_GREEN}Apagado de verdade — não é só tirar o ponteiro, como no rm comum.${C_RESET}\n"
  echo "Nota honesta: em SSD/flash, o wear-leveling pode guardar cópias antigas."
  echo "Pra dado crítico em flash, o certo é criptografia de disco desde o início."
}

usage() {
  banner
  cat <<'EOF'
Uso:
  ./hashkit.sh id <hash>                  identifica o tipo do hash
  ./hashkit.sh hash <arquivo>             calcula MD5/SHA-1/SHA-256/SHA-512
  ./hashkit.sh verify <arquivo> <sha256>  confere a integridade
  ./hashkit.sh wipe <arquivo> [passes]    sobrescreve e apaga de verdade
EOF
}

main() {
  case "${1:-}" in
    id)     [ $# -ge 2 ] && { banner; cmd_id "$2"; } || usage ;;
    hash)   [ $# -ge 2 ] && { banner; cmd_hash "$2"; } || usage ;;
    verify) [ $# -ge 3 ] && { banner; cmd_verify "$2" "$3"; } || usage ;;
    wipe)   [ $# -ge 2 ] && { banner; cmd_wipe "$2" "${3:-3}"; } || usage ;;
    *) usage ;;
  esac
}
main "$@"
