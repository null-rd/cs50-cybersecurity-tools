#!/usr/bin/env bash
# privcheck — auditoria de privacidade de um site: rastreadores, terceiros e vazamentos
# NullSec Labs · CS50 Cybersecurity Tools (Semana 4 — Preserving Privacy)
# Uso:
#   ./privcheck.sh <url>
#   ./privcheck.sh <url> --md relatorio.md

set -u
C_RESET='\033[0m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[1;31m'; C_CYAN='\033[1;36m'

banner() {
  printf "${C_CYAN}"
  cat <<'EOF'
 ____       _        ____ _               _
|  _ \ _ __(_)_   __/ ___| |__   ___  ___| | __
| |_) | '__| \ \ / / |   | '_ \ / _ \/ __| |/ /
|  __/| |  | |\ V /| |___| | | |  __/ (__|   <
|_|   |_|  |_| \_/  \____|_| |_|\___|\___|_|\_\
EOF
  printf "${C_RESET} NullSec Labs · privacidade web (Semana 4)\n\n"
}

# rastreadores conhecidos: padrão -> nome
tracker_name() {
  case "$1" in
    *google-analytics*|*googletagmanager*|*gtag*) echo "Google Analytics/Tag Manager" ;;
    *doubleclick*|*googlesyndication*|*googleadservices*) echo "Google Ads (DoubleClick)" ;;
    *facebook*|*fbcdn*) echo "Meta (Facebook Pixel)" ;;
    *hotjar*) echo "Hotjar (gravação de sessão)" ;;
    *clarity.ms*) echo "Microsoft Clarity (gravação de sessão)" ;;
    *mixpanel*) echo "Mixpanel" ;;
    *segment*) echo "Segment" ;;
    *amplitude*) echo "Amplitude" ;;
    *tiktok*) echo "TikTok Pixel" ;;
    *linkedin*|*licdn*) echo "LinkedIn Insight" ;;
    *twitter*|*twimg*) echo "X/Twitter Ads" ;;
    *fullstory*) echo "FullStory (gravação de sessão)" ;;
    *mouseflow*) echo "Mouseflow (gravação de sessão)" ;;
    *plausible*) echo "Plausible (analytics respeitoso)" ;;
    *matomo*) echo "Matomo (analytics self-hosted)" ;;
    *) echo "" ;;
  esac
}

main() {
  local url="${1:-}" md_file=""
  [ "${2:-}" = "--md" ] && md_file="${3:-}"
  if [ -z "$url" ]; then
    banner
    echo "Uso: ./privcheck.sh <url> [--md relatorio.md]"
    exit 1
  fi
  case "$url" in http://*|https://*) ;; *) url="https://$url" ;; esac
  local host
  host=$(printf '%s' "$url" | sed -E 's|https?://([^/:]+).*|\1|')

  banner
  echo "Alvo: $url"
  echo "Baixando a página e os headers..."
  local tmp_h tmp_b
  tmp_h=$(mktemp); tmp_b=$(mktemp)
  curl -s --max-time 20 -D "$tmp_h" -o "$tmp_b" -A "NullSec-PrivCheck/1.0" "$url" 2>/dev/null
  if [ ! -s "$tmp_b" ]; then
    printf "${C_RED}Não consegui baixar a página. URL certa? Site no ar?${C_RESET}\n"
    rm -f "$tmp_h" "$tmp_b"; exit 1
  fi

  local report="# PrivCheck — $url"$'\n\n'
  local score=100

  # domínios externos CARREGADOS pela página (recursos, não links clicáveis)
  echo ""
  echo "Domínios de terceiros carregados pela página (scripts, imagens, frames, CSS):"
  local hosts
  hosts=$(
    {
      grep -oiE '(src|poster|data-src)="https?://[a-zA-Z0-9.-]+' "$tmp_b" | grep -oiE 'https?://[a-zA-Z0-9.-]+'
      grep -oiE '<link[^>]*href="https?://[a-zA-Z0-9.-]+' "$tmp_b" | grep -oiE 'https?://[a-zA-Z0-9.-]+'
      grep -oiE 'url\(["'"'"']?https?://[a-zA-Z0-9.-]+' "$tmp_b" | grep -oiE 'https?://[a-zA-Z0-9.-]+'
    } | sed -E 's|https?://||' | tr '[:upper:]' '[:lower:]' | sort -u | grep -v "^$host$" | grep -v "\.$host$" || true
  )
  local trackers=0 third=0 h name
  if [ -z "$hosts" ]; then
    printf "  ${C_GREEN}nenhum — a página só fala com o próprio domínio${C_RESET}\n"
    report+="- ✅ Nenhum domínio de terceiros chamado pela página"$'\n'
  else
    while IFS= read -r h; do
      [ -z "$h" ] && continue
      third=$((third+1))
      name=$(tracker_name "$h")
      if [ -n "$name" ]; then
        trackers=$((trackers+1))
        printf "  ${C_RED}%s${C_RESET}  ← %s\n" "$h" "$name"
        report+="- 🔴 \`$h\` — $name"$'\n'
      else
        printf "  %s\n" "$h"
        report+="- ⚪ \`$h\` — terceiro (não é rastreador conhecido)"$'\n'
      fi
    done <<< "$hosts"
  fi
  score=$(( score - trackers*12 - (third-trackers)*2 ))
  [ "$score" -lt 0 ] && score=0

  # cookies
  echo ""
  echo "Cookies definidos na resposta:"
  local cookies
  cookies=$(grep -i "^set-cookie:" "$tmp_h" | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' || true)
  if [ -z "$cookies" ]; then
    printf "  ${C_GREEN}nenhum cookie${C_RESET}\n"
    report+="- ✅ Nenhum cookie definido"$'\n'
  else
    local c cname
    while IFS= read -r c; do
      [ -z "$c" ] && continue
      cname="${c%%=*}"
      if printf '%s' "$c" | grep -qi "httponly"; then
        printf "  %s (HttpOnly)\n" "$cname"
      else
        printf "  ${C_YELLOW}%s (sem HttpOnly — JavaScript lê)${C_RESET}\n" "$cname"
        score=$((score-3))
      fi
      report+="- 🍪 \`$cname\`"$'\n'
    done <<< "$cookies"
  fi

  # referrer
  echo ""
  local rp meta_rp
  rp=$(grep -i "^referrer-policy:" "$tmp_h" | head -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' || true)
  meta_rp=$(grep -oiE '<meta[^>]*name="referrer"[^>]*content="[^"]*"' "$tmp_b" | head -1 | sed -E 's/.*content="([^"]*)".*/\1/' || true)
  if [ -n "$rp" ]; then
    printf "Referrer-Policy: ${C_GREEN}%s${C_RESET}\n" "$rp"
    report+="- ✅ Referrer-Policy: $rp"$'\n'
  elif [ -n "$meta_rp" ]; then
    printf "Referrer (meta): ${C_GREEN}%s${C_RESET}\n" "$meta_rp"
    report+="- ✅ Referrer via meta: $meta_rp"$'\n'
  else
    printf "Referrer-Policy: ${C_YELLOW}ausente — a URL completa pode vazar pra terceiros${C_RESET}\n"
    report+="- ⚠️ Sem Referrer-Policy — URLs podem vazar pra terceiros"$'\n'
    score=$((score-8))
  fi

  # fingerprinting heurístico
  echo ""
  local fp=0
  grep -qi "todataurl" "$tmp_b" && fp=1
  grep -qi "webgl" "$tmp_b" && fp=1
  grep -qi "audiocontext" "$tmp_b" && fp=1
  grep -qi "getclientrects" "$tmp_b" && fp=1
  if [ "$fp" -eq 1 ]; then
    printf "${C_YELLOW}Sinais de fingerprinting no código (canvas/WebGL/áudio) — heurística, confirme manualmente.${C_RESET}\n"
    report+="- ⚠️ Sinais heurísticos de fingerprinting (canvas/WebGL/áudio)"$'\n'
    score=$((score-10))
  else
    printf "${C_GREEN}Sem sinais óbvios de fingerprinting no HTML.${C_RESET}\n"
    report+="- ✅ Sem sinais óbvios de fingerprinting no HTML"$'\n'
  fi

  [ "$score" -lt 0 ] && score=0
  local grade color
  if   [ "$score" -ge 90 ]; then grade="A"; color="$C_GREEN"
  elif [ "$score" -ge 75 ]; then grade="B"; color="$C_GREEN"
  elif [ "$score" -ge 60 ]; then grade="C"; color="$C_YELLOW"
  elif [ "$score" -ge 40 ]; then grade="D"; color="$C_YELLOW"
  else grade="F"; color="$C_RED"; fi

  echo ""
  printf "Nota de privacidade: ${color}%s/100 (grau %s)${C_RESET} — %s terceiro(s), %s rastreador(es)\n" "$score" "$grade" "$third" "$trackers"
  report+=$'\n'"**Nota de privacidade: $score/100 (grau $grade)** — $third domínio(s) de terceiros, $trackers rastreador(es) conhecido(s)."$'\n'
  echo ""
  echo "Lição da Semana 4: cada terceiro na página é uma empresa recebendo"
  echo "os dados dos visitantes. Minimização é defesa: só carregue o necessário."

  if [ -n "$md_file" ]; then
    printf '%s' "$report" > "$md_file"
    echo ""
    echo "Relatório salvo em: $md_file"
  fi
  rm -f "$tmp_h" "$tmp_b"
}
main "$@"
