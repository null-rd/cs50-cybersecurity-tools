#!/usr/bin/env bash
# webaudit — auditoria rápida de postura de segurança web (headers, cookies, CSP)
# NullSec Labs · CS50 Cybersecurity Tools (Semana 3 — Securing Software)
# Companheiro leve da null_scan: nota 0-100 + relatório pronto pro seu report.
# Uso:
#   ./webaudit.sh <url>
#   ./webaudit.sh <url> --md relatorio.md

set -u
C_RESET='\033[0m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[1;31m'; C_CYAN='\033[1;36m'

SCORE=0; MAX=0; REPORT=""

banner() {
  printf "${C_CYAN}"
  cat <<'EOF'
__        __   _       _             _ _ _
\ \      / /__| |__   / \  _   _  __| (_) |_
 \ \ /\ / / _ \ '_ \ / _ \| | | |/ _` | | __|
  \ V  V /  __/ |_) / ___ \ |_| | (_| | | |_
   \_/\_/ \___|_.__/_/   \_\__,_|\__,_|_|\__|
EOF
  printf "${C_RESET} NullSec Labs · auditoria web (Semana 3)\n\n"
}

# check <nome> <pontos> <ok|warn|fail> <detalhe>
check() {
  local name="$1" pts="$2" status="$3" detail="$4"
  MAX=$((MAX+pts))
  case "$status" in
    ok)   SCORE=$((SCORE+pts)); printf "  ${C_GREEN}[OK]${C_RESET}   %-28s %s\n" "$name" "$detail"; REPORT+="- ✅ **$name** — $detail"$'\n' ;;
    warn) SCORE=$((SCORE+pts/2)); printf "  ${C_YELLOW}[!]${C_RESET}    %-28s %s\n" "$name" "$detail"; REPORT+="- ⚠️ **$name** — $detail"$'\n' ;;
    fail) printf "  ${C_RED}[X]${C_RESET}    %-28s %s\n" "$name" "$detail"; REPORT+="- ❌ **$name** — $detail"$'\n' ;;
  esac
}

get_header() {
  # $1 = headers brutos, $2 = nome
  printf '%s' "$1" | grep -i "^$2:" | head -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r'
}

main() {
  local url="${1:-}" md_file=""
  [ "${2:-}" = "--md" ] && md_file="${3:-}"
  if [ -z "$url" ]; then
    banner
    echo "Uso: ./webaudit.sh <url> [--md relatorio.md]"
    exit 1
  fi
  case "$url" in http://*|https://*) ;; *) url="https://$url" ;; esac

  banner
  echo "Alvo: $url"
  local headers
  headers=$(curl -s --max-time 15 -D - -o /dev/null -A "NullSec-WebAudit/1.0" "$url" 2>/dev/null)
  if [ -z "$headers" ]; then
    printf "${C_RED}Não consegui alcançar o alvo. URL certa? Site no ar?${C_RESET}\n"
    exit 1
  fi
  local status_line
  status_line=$(printf '%s' "$headers" | grep -E '^HTTP/' | tail -1 | tr -d '\r')
  echo "Resposta: $status_line"
  echo ""
  REPORT="# WebAudit — $url"$'\n\n'"Resposta: $status_line"$'\n\n'

  # HTTPS
  case "$url" in
    https://*) check "HTTPS" 10 ok "site servido sobre TLS" ;;
    *) check "HTTPS" 10 fail "site em HTTP puro — tudo em texto claro" ;;
  esac

  # HSTS
  local hsts
  hsts=$(get_header "$headers" "strict-transport-security")
  if [ -n "$hsts" ]; then
    local maxage
    maxage=$(printf '%s' "$hsts" | grep -o 'max-age=[0-9]*' | cut -d= -f2)
    if [ "${maxage:-0}" -ge 31536000 ] 2>/dev/null; then
      check "HSTS" 15 ok "max-age=${maxage} (1 ano+)"
    else
      check "HSTS" 15 warn "presente mas max-age curto (${maxage:-?})"
    fi
  else
    check "HSTS" 15 fail "ausente — navegador pode cair pra HTTP"
  fi

  # CSP (header ou meta tag — meta também é aplicada pelo navegador)
  local csp
  csp=$(get_header "$headers" "content-security-policy")
  if [ -z "$csp" ]; then
    local body
    body=$(curl -s --max-time 15 -A "NullSec-WebAudit/1.0" "$url" 2>/dev/null | head -c 200000)
    csp=$(printf '%s' "$body" | grep -oiE '<meta[^>]*http-equiv="content-security-policy"[^>]*content="[^"]*"' | head -1 | sed -E 's/.*content="([^"]*)".*/\1/')
    [ -n "$csp" ] && csp="META:$csp"
    # aproveita o corpo pra checar meta referrer também
    META_REFERRER=$(printf '%s' "$body" | grep -oiE '<meta[^>]*name="referrer"[^>]*content="[^"]*"' | head -1 | sed -E 's/.*content="([^"]*)".*/\1/')
  fi
  if [ -n "$csp" ]; then
    local issues="" via="header"
    case "$csp" in META:*) via="meta tag"; csp="${csp#META:}" ;; esac
    case "$csp" in *"'unsafe-inline'"*) issues+=" unsafe-inline;" ;; esac
    case "$csp" in *"'unsafe-eval'"*) issues+=" unsafe-eval;" ;; esac
    case "$csp" in *"*"*) issues+=" coringa *;" ;; esac
    if [ -n "$issues" ]; then
      check "CSP" 20 warn "presente ($via) mas fraca:$issues"
    elif [ "$via" = "meta tag" ]; then
      check "CSP" 20 warn "presente via meta tag (protege, mas header é mais forte: cobre frame-ancestors e relatórios)"
    else
      check "CSP" 20 ok "presente e sem fraquezas óbvias"
    fi
  else
    check "CSP" 20 fail "ausente — XSS tem caminho livre"
  fi

  # X-Content-Type-Options
  local xcto
  xcto=$(get_header "$headers" "x-content-type-options")
  if printf '%s' "$xcto" | grep -qi "nosniff"; then
    check "X-Content-Type-Options" 10 ok "nosniff"
  else
    check "X-Content-Type-Options" 10 fail "ausente — risco de MIME sniffing"
  fi

  # Clickjacking
  local xfo
  xfo=$(get_header "$headers" "x-frame-options")
  if [ -n "$xfo" ]; then
    check "Anti-clickjacking" 10 ok "X-Frame-Options: $xfo"
  elif [ "${via:-}" = "header" ] && printf '%s' "$csp" | grep -qi "frame-ancestors"; then
    check "Anti-clickjacking" 10 ok "CSP frame-ancestors presente"
  else
    check "Anti-clickjacking" 10 fail "sem X-Frame-Options nem frame-ancestors (meta CSP não cobre isso)"
  fi

  # Referrer-Policy (header ou meta)
  local rp
  rp=$(get_header "$headers" "referrer-policy")
  if [ -n "$rp" ]; then
    check "Referrer-Policy" 10 ok "$rp"
  elif [ -n "${META_REFERRER:-}" ]; then
    check "Referrer-Policy" 10 ok "via meta: $META_REFERRER"
  else
    check "Referrer-Policy" 10 warn "ausente — URLs podem vazar pra terceiros"
  fi

  # Permissions-Policy
  local pp
  pp=$(get_header "$headers" "permissions-policy")
  if [ -n "$pp" ]; then
    check "Permissions-Policy" 5 ok "presente"
  else
    check "Permissions-Policy" 5 warn "ausente — câmera/mic/localização sem trava explícita"
  fi

  # Cookies
  local cookies
  cookies=$(printf '%s' "$headers" | grep -i "^set-cookie:" | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r')
  if [ -n "$cookies" ]; then
    local bad=0 total=0 c
    while IFS= read -r c; do
      [ -z "$c" ] && continue
      total=$((total+1))
      local flags=""
      printf '%s' "$c" | grep -qi "httponly" || flags+=" sem-HttpOnly"
      printf '%s' "$c" | grep -qi "secure" || flags+=" sem-Secure"
      printf '%s' "$c" | grep -qi "samesite" || flags+=" sem-SameSite"
      [ -n "$flags" ] && bad=$((bad+1))
    done <<< "$cookies"
    if [ "$bad" -eq 0 ]; then
      check "Cookies" 15 ok "$total cookie(s), todos com HttpOnly+Secure+SameSite"
    else
      check "Cookies" 15 warn "$bad de $total cookie(s) com flags faltando"
    fi
  else
    check "Cookies" 15 ok "nenhum cookie definido nesta resposta"
  fi

  # Vazamento de versão
  local server xpb
  server=$(get_header "$headers" "server")
  xpb=$(get_header "$headers" "x-powered-by")
  if [ -n "$xpb" ]; then
    check "Vazamento de versão" 5 fail "X-Powered-By: $xpb (entrega a stack pro atacante)"
  elif printf '%s' "$server" | grep -qE '[0-9]+\.[0-9]+'; then
    check "Vazamento de versão" 5 warn "Server: $server (versão exposta)"
  else
    check "Vazamento de versão" 5 ok "sem versão de stack exposta"
  fi

  echo ""
  local pct=$(( SCORE * 100 / MAX ))
  local grade color
  if   [ "$pct" -ge 90 ]; then grade="A"; color="$C_GREEN"
  elif [ "$pct" -ge 75 ]; then grade="B"; color="$C_GREEN"
  elif [ "$pct" -ge 60 ]; then grade="C"; color="$C_YELLOW"
  elif [ "$pct" -ge 40 ]; then grade="D"; color="$C_YELLOW"
  else grade="F"; color="$C_RED"; fi
  printf "Nota: ${color}%s/100 (grau %s)${C_RESET}\n" "$pct" "$grade"
  REPORT+=$'\n'"**Nota: $pct/100 (grau $grade)**"$'\n'
  echo ""
  echo "Lição da Semana 3: defesa em profundidade. Nenhum header salva sozinho —"
  echo "é a combinação que fecha as portas do XSS, clickjacking e downgrade."

  if [ -n "$md_file" ]; then
    printf '%s' "$REPORT" > "$md_file"
    echo ""
    echo "Relatório salvo em: $md_file"
  fi
}
main "$@"
