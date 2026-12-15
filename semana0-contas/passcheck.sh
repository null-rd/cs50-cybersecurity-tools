#!/usr/bin/env bash
# passcheck — analisador de força de senha + gerador de passphrase
# NullSec Labs · CS50 Cybersecurity Tools (Semana 0 — Securing Accounts)
# Uso:
#   ./passcheck.sh              (pede a senha sem mostrar na tela)
#   ./passcheck.sh 'minhaSenha' (analisa direto)
#   ./passcheck.sh --gen [n]    (gera passphrase com n palavras, padrão 5)

set -u

C_RESET='\033[0m'; C_GREEN='\033[1;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[1;31m'; C_CYAN='\033[1;36m'

banner() {
  printf "${C_CYAN}"
  cat <<'EOF'
 ____                     ____ _               _
|  _ \ __ _ ___ ___      / ___| |__   ___  ___| | __
| |_) / _` / __/ __|    | |   | '_ \ / _ \/ __| |/ /
|  __/ (_| \__ \__ \    | |___| | | |  __/ (__|   <
|_|   \__,_|___/___/     \____|_| |_|\___|\___|_|\_\
EOF
  printf "${C_RESET} NullSec Labs · entropia de senha (Semana 0)\n\n"
}

# ---------- gerador de passphrase ----------
gen_passphrase() {
  local n="${1:-5}"
  # lista de palavras curtas e fáceis de lembrar (pt/en misturadas)
  local words=(casa rio sol lua mar ceu terra fogo vento pedra flor noite dia estrela
    ponte torre chave livro mapa barco trem nuvem chuva neve campo monte vale lago
    praia ilha porto farol sino porta janela rua praca jardim bosque serra cachoeira
    raposa lobo aguia falcao tigre onca cobra peixe cavalo gato cachorro passaro
    azul verde preto branco dourado prata cobre ferro aco cristal vidro papel
    rapido forte calmo bravo esperto livre alto baixo novo velho grande pequeno
    alpha bravo delta eco foxtrot golf hotel india kilo lima mike november oscar
    papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu
    pixel vetor matriz nucleo orbital quantum zenith eclipse cometa meteoro aurora)
  local total=${#words[@]}
  local pass="" i idx
  for ((i=0;i<n;i++)); do
    idx=$(( $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % total ))
    [ -n "$pass" ] && pass+="-"
    pass+="${words[$idx]}"
  done
  # acrescenta um número e um símbolo pra satisfazer políticas chatas
  local num=$(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % 90 + 10 ))
  local syms='!@#$%&*?'
  local sym="${syms:$(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % ${#syms} )):1}"
  pass+="-${num}${sym}"
  local bits
  bits=$(awk -v n="$n" -v t="$total" 'BEGIN{printf "%.0f", n*(log(t)/log(2)) + 7}')
  echo "Passphrase gerada:"
  printf "  ${C_GREEN}%s${C_RESET}\n" "$pass"
  echo "  ~${bits} bits de entropia (${n} palavras de ${total} + número + símbolo)"
  echo "  Dica: memorize a cena que as palavras formam, não as letras."
}

# ---------- análise ----------
analyze() {
  local pw="$1"
  local len=${#pw}
  local charset=0 classes=""
  [[ "$pw" =~ [a-z] ]] && { charset=$((charset+26)); classes+=" minúsculas"; }
  [[ "$pw" =~ [A-Z] ]] && { charset=$((charset+26)); classes+=" maiúsculas"; }
  [[ "$pw" =~ [0-9] ]] && { charset=$((charset+10)); classes+=" números"; }
  [[ "$pw" =~ [^a-zA-Z0-9] ]] && { charset=$((charset+33)); classes+=" símbolos"; }
  [ "$charset" -eq 0 ] && charset=1

  local bits
  bits=$(awk -v l="$len" -v c="$charset" 'BEGIN{printf "%.1f", l*(log(c)/log(2))}')

  # penalidades por padrões fracos
  local penalty=0 notes=()
  local lower
  lower=$(printf '%s' "$pw" | tr '[:upper:]' '[:lower:]')
  case "$lower" in
    *senha*|*password*|*123456*|*qwerty*|*admin*|*letmein*|*futebol*|*brasil*)
      penalty=$((penalty+20)); notes+=("contém palavra/padrão muito comum") ;;
  esac
  [[ "$lower" =~ (19|20)[0-9]{2} ]] && { penalty=$((penalty+8)); notes+=("contém um ano (fácil de adivinhar)"); }
  [[ "$pw" =~ (.)\1\1 ]] && { penalty=$((penalty+6)); notes+=("tem caractere repetido 3+ vezes"); }
  [[ "$lower" =~ (abc|bcd|cde|def|123|234|345|456|567|678|789) ]] && { penalty=$((penalty+6)); notes+=("tem sequência previsível"); }

  local eff
  eff=$(awk -v b="$bits" -v p="$penalty" 'BEGIN{e=b-p; if(e<1)e=1; printf "%.1f", e}')

  # tempos de quebra: 2^(bits-1) tentativas médias
  fmt_time() {
    awk -v bits="$1" -v rate="$2" 'BEGIN{
      secs = (2^(bits-1)) / rate
      if (secs < 1) printf "instantâneo"
      else if (secs < 60) printf "%.0f segundos", secs
      else if (secs < 3600) printf "%.0f minutos", secs/60
      else if (secs < 86400) printf "%.1f horas", secs/3600
      else if (secs < 31557600) printf "%.1f dias", secs/86400
      else if (secs < 31557600*1000000) printf "%.0f anos", secs/31557600
      else if (secs < 31557600*1000000000) printf "%.1f milhões de anos", secs/31557600/1000000
      else if (secs < 31557600*1000000000000) printf "%.1f bilhões de anos", secs/31557600/1000000000
      else printf "%.1f trilhões de anos (ou mais)", secs/31557600/1000000000000
    }'
  }

  local label color
  if   awk -v e="$eff" 'BEGIN{exit !(e<28)}';  then label="MUITO FRACA"; color="$C_RED"
  elif awk -v e="$eff" 'BEGIN{exit !(e<40)}';  then label="FRACA"; color="$C_RED"
  elif awk -v e="$eff" 'BEGIN{exit !(e<60)}';  then label="RAZOÁVEL"; color="$C_YELLOW"
  elif awk -v e="$eff" 'BEGIN{exit !(e<80)}';  then label="FORTE"; color="$C_GREEN"
  else label="MUITO FORTE"; color="$C_GREEN"; fi

  echo "Comprimento.......: $len caracteres"
  echo "Classes...........:$classes (alfabeto ~$charset)"
  echo "Entropia bruta....: $bits bits"
  [ "$penalty" -gt 0 ] && echo "Penalidades.......: -$penalty bits (${notes[*]})"
  printf "Força efetiva.....: ${color}%s bits — %s${C_RESET}\n" "$eff" "$label"
  echo ""
  echo "Tempo estimado pra quebrar (força bruta):"
  echo "  Online (100/s, com limite)..: $(fmt_time "$eff" 100)"
  echo "  Offline, hash rápido (10 bi/s): $(fmt_time "$eff" 10000000000)"
  echo "  Offline, bcrypt (10 mil/s)..: $(fmt_time "$eff" 10000)"
  echo ""
  if awk -v e="$eff" 'BEGIN{exit !(e<60)}'; then
    echo "Recomendação: troque por uma passphrase longa. Rode: ./passcheck.sh --gen"
  else
    echo "Recomendação: boa senha. Ative 2FA — senha forte sem 2FA é meia defesa."
  fi
}

main() {
  banner
  if [ "${1:-}" = "--gen" ]; then
    gen_passphrase "${2:-5}"
    exit 0
  fi
  local pw="${1:-}"
  if [ -z "$pw" ]; then
    printf "Digite a senha (não aparece na tela): "
    read -rs pw; echo ""
  fi
  [ -z "$pw" ] && { echo "Senha vazia. Nada a analisar."; exit 1; }
  analyze "$pw"
}
main "$@"
