#!/usr/bin/env bash
# netcheck — reconhecimento de rede sem root: portas, TLS e DNS seguro
# NullSec Labs · CS50 Cybersecurity Tools (Semana 2 — Securing Systems)
# Uso:
#   ./netcheck.sh ports <host> [portas]   scanner TCP (padrão: portas comuns)
#   ./netcheck.sh tls <host> [porta]      audita o certificado e protocolos TLS
#   ./netcheck.sh dns <dominio>           consulta DNS via DoH (cifrado)
#
# AVISO: escaneie apenas sistemas seus ou com autorização por escrito.

set -u
C_RESET='\033[0m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[1;31m'; C_CYAN='\033[1;36m'

banner() {
  printf "${C_CYAN}"
  cat <<'EOF'
 _   _      _    ____ _               _
| \ | | ___| |_ / ___| |__   ___  ___| | __
|  \| |/ _ \ __| |   | '_ \ / _ \/ __| |/ /
| |\  |  __/ |_| |___| | | |  __/ (__|   <
|_| \_|\___|\__|\____|_| |_|\___|\___|_|\_\
EOF
  printf "${C_RESET} NullSec Labs · rede sem root (Semana 2)\n\n"
}

service_name() {
  case "$1" in
    21) echo "FTP" ;; 22) echo "SSH" ;; 23) echo "Telnet" ;; 25) echo "SMTP" ;;
    53) echo "DNS" ;; 80) echo "HTTP" ;; 110) echo "POP3" ;; 143) echo "IMAP" ;;
    443) echo "HTTPS" ;; 445) echo "SMB" ;; 993) echo "IMAPS" ;; 995) echo "POP3S" ;;
    3306) echo "MySQL" ;; 3389) echo "RDP" ;; 5432) echo "PostgreSQL" ;;
    6379) echo "Redis" ;; 8080) echo "HTTP-alt" ;; 8443) echo "HTTPS-alt" ;;
    27017) echo "MongoDB" ;; *) echo "?" ;;
  esac
}

cmd_ports() {
  local host="$1"
  local ports="${2:-21 22 23 25 53 80 110 143 443 445 993 995 3306 3389 5432 6379 8080 8443 27017}"
  echo "Alvo: $host"
  echo "Testando portas TCP (timeout 1s cada)..."
  echo ""
  local open=0 p
  for p in $ports; do
    if timeout 1 bash -c "exec 3<>/dev/tcp/$host/$p" 2>/dev/null; then
      printf "  ${C_GREEN}%-6s ABERTA${C_RESET}  %s\n" "$p" "$(service_name "$p")"
      open=$((open+1))
    fi
  done
  echo ""
  if [ "$open" -eq 0 ]; then
    echo "Nenhuma porta da lista respondeu. Firewall bem fechado — ou host fora do ar."
  else
    echo "$open porta(s) aberta(s)."
    echo "Lição da Semana 2: cada porta aberta é uma porta de entrada."
    echo "Serviço que não precisa estar exposto = serviço desligado ou atrás de VPN."
  fi
}

cmd_tls() {
  local host="$1" port="${2:-443}"
  echo "Alvo: $host:$port"
  echo ""
  # se houver proxy HTTP no ambiente (comum em redes corporativas), usa CONNECT
  local proxy_arg=()
  local px="${https_proxy:-${HTTPS_PROXY:-${http_proxy:-}}}"
  if [ -n "$px" ]; then
    local px_hostport
    px_hostport=$(printf '%s' "$px" | sed -E 's|https?://([^/]+).*|\1|; s|^[^@]*@||')
    [ -n "$px_hostport" ] && proxy_arg=(-proxy "$px_hostport")
  fi
  local cert
  cert=$(echo | timeout 8 openssl s_client -connect "$host:$port" -servername "$host" "${proxy_arg[@]}" 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null)
  if [ -z "$cert" ]; then
    printf "${C_RED}Não consegui ler o certificado. O serviço fala TLS nessa porta?${C_RESET}\n"
    return 1
  fi
  echo "$cert"
  local enddate days_left
  enddate=$(echo | timeout 8 openssl s_client -connect "$host:$port" -servername "$host" "${proxy_arg[@]}" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  if [ -n "$enddate" ]; then
    local end_epoch now_epoch
    end_epoch=$(date -d "$enddate" +%s 2>/dev/null || echo "")
    now_epoch=$(date +%s)
    if [ -n "$end_epoch" ]; then
      days_left=$(( (end_epoch - now_epoch) / 86400 ))
      if [ "$days_left" -lt 0 ]; then
        printf "${C_RED}CERTIFICADO VENCIDO há %s dia(s)!${C_RESET}\n" "$(( -days_left ))"
      elif [ "$days_left" -lt 30 ]; then
        printf "${C_YELLOW}Vence em %s dia(s) — renove logo.${C_RESET}\n" "$days_left"
      else
        printf "${C_GREEN}Validade ok: %s dia(s) restantes.${C_RESET}\n" "$days_left"
      fi
    fi
  fi
  echo ""
  echo "Protocolos aceitos:"
  local proto flag
  for proto in "tls1_3 TLSv1.3" "tls1_2 TLSv1.2" "tls1_1 TLSv1.1" "tls1 TLSv1.0"; do
    flag="${proto%% *}"; local name="${proto##* }"
    if echo | timeout 6 openssl s_client -connect "$host:$port" -servername "$host" "${proxy_arg[@]}" "-$flag" 2>/dev/null | grep -qiE "Protocol[[:space:]]*:[[:space:]]*$name|New, $name,"; then
      case "$name" in
        TLSv1.3|TLSv1.2) printf "  ${C_GREEN}%s aceito${C_RESET}\n" "$name" ;;
        *) printf "  ${C_RED}%s aceito — protocolo fraco, desligue${C_RESET}\n" "$name" ;;
      esac
    else
      printf "  %s recusado\n" "$name"
    fi
  done
  echo ""
  echo "Lição da Semana 2: TLS moderno (1.2+) + certificado válido = conversa privada."
  echo "TLS 1.0/1.1 aberto é convite pra downgrade attack."
}

cmd_dns() {
  local domain="$1"
  echo "Domínio: $domain"
  echo "Consultando via DNS-over-HTTPS (Cloudflare) — consulta cifrada, sem vazar pra rede local."
  echo ""
  local type resp
  for type in A AAAA MX TXT; do
    resp=$(curl -s --max-time 8 -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=$domain&type=$type" 2>/dev/null)
    if [ -z "$resp" ]; then
      printf "${C_YELLOW}Sem resposta pra %s (rede?).${C_RESET}\n" "$type"
      continue
    fi
    local answers
    answers=$(printf '%s' "$resp" | sed 's/\\"/\x27/g' | grep -o '"data":"[^"]*"' | sed 's/"data":"//; s/"$//' | sort -u)
    if [ -n "$answers" ]; then
      echo "[$type]"
      printf '%s\n' "$answers" | sed 's/^/  /'
    else
      echo "[$type] (sem registros)"
    fi
  done
  echo ""
  echo "Lição da Semana 2: DNS comum viaja em texto puro — quem tá na rede vê tudo"
  echo "que você acessa. DoH/DoT cifra a consulta. E DNSSEC garante que a resposta é real."
}

usage() {
  banner
  cat <<'EOF'
Uso:
  ./netcheck.sh ports <host> [portas]   scanner TCP sem root
  ./netcheck.sh tls <host> [porta]      audita certificado e protocolos TLS
  ./netcheck.sh dns <dominio>           DNS via DoH (cifrado)

Escaneie apenas sistemas seus ou com autorização por escrito.
EOF
}

main() {
  case "${1:-}" in
    ports) if [ $# -ge 2 ]; then banner; cmd_ports "$2" "${3:-}"; else usage; fi ;;
    tls)   if [ $# -ge 2 ]; then banner; cmd_tls "$2" "${3:-443}"; else usage; fi ;;
    dns)   if [ $# -ge 2 ]; then banner; cmd_dns "$2"; else usage; fi ;;
    *) usage ;;
  esac
}
main "$@"
