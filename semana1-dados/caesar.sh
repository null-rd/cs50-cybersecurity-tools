#!/usr/bin/env bash
# caesar.sh — quebra cifra de César por força bruta (25 deslocamentos)
# NullSec Labs · CS50 Cybersecurity Tools (Semana 1 — Securing Data)
# Nasceu na Assignment 1 do CS50: o deslocamento era 5.
# Uso:
#   ./caesar.sh "Wklv lv d whvw"        mostra todos os deslocamentos
#   ./caesar.sh -d 5 "Wklv lv d whvw"   decifra com deslocamento conhecido
#   ./caesar.sh -e 5 "This is a test"   cifra com deslocamento 5

set -u
C_CYAN='\033[1;36m'; C_RESET='\033[0m'; C_GREEN='\033[1;32m'

shift_text() {
  # $1 = texto, $2 = deslocamento (positivo cifra, negativo decifra)
  local text="$1" s="$2"
  local lower='abcdefghijklmnopqrstuvwxyz' upper='ABCDEFGHIJKLMNOPQRSTUVWXYZ'
  local s_norm=$(( ((s % 26) + 26) % 26 ))
  local l_shifted="${lower:$s_norm}${lower:0:$s_norm}"
  local u_shifted="${upper:$s_norm}${upper:0:$s_norm}"
  printf '%s' "$text" | tr "${lower}${upper}" "${l_shifted}${u_shifted}"
}

# pontua texto decifrado pela frequência de letras comuns (en+pt)
score() {
  local t
  t=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  local total=0
  # letras mais frequentes: e a o i n s r t l u (peso decrescente)
  local letters=(e a o i n s r t l u) weights=(12 11 10 9 8 7 6 5 4 3)
  local i c count
  for i in "${!letters[@]}"; do
    c="${letters[$i]}"
    count=$(printf '%s' "$t" | tr -cd "$c" | wc -c)
    total=$(( total + count * weights[$i] ))
  done
  # bônus por palavras comuns
  local w
  for w in the de que e o a para com um uma is and of to in; do
    case " $t " in *" $w "*) total=$((total+15)) ;; esac
  done
  echo "$total"
}

banner() {
  printf "${C_CYAN}caesar.sh${C_RESET} — força bruta em cifra de César (NullSec Labs)\n\n"
}

main() {
  banner
  case "${1:-}" in
    -e)
      [ $# -ge 3 ] || { echo "Uso: ./caesar.sh -e <deslocamento> \"texto\""; exit 1; }
      echo "Cifrado (deslocamento $2): $(shift_text "$3" "$2")"
      ;;
    -d)
      [ $# -ge 3 ] || { echo "Uso: ./caesar.sh -d <deslocamento> \"texto\""; exit 1; }
      echo "Decifrado (deslocamento $2): $(shift_text "$3" "-$2")"
      ;;
    "")
      echo "Uso:"
      echo "  ./caesar.sh \"texto cifrado\"          força bruta (25 tentativas)"
      echo "  ./caesar.sh -d 5 \"texto cifrado\"     decifra com deslocamento 5"
      echo "  ./caesar.sh -e 5 \"texto claro\"       cifra com deslocamento 5"
      ;;
    *)
      local cipher="$1" best_s=0 best_score=-1 s plain sc
      echo "Testando os 25 deslocamentos..."
      echo ""
      for ((s=1;s<=25;s++)); do
        plain=$(shift_text "$cipher" "-$s")
        sc=$(score "$plain")
        printf "  %2d: %s\n" "$s" "$plain"
        if [ "$sc" -gt "$best_score" ]; then best_score=$sc; best_s=$s; fi
      done
      echo ""
      printf "${C_GREEN}Mais provável: deslocamento %d${C_RESET}\n" "$best_s"
      printf "  %s\n" "$(shift_text "$cipher" "-$best_s")"
      echo ""
      echo "Lição da Semana 1: só 25 chaves possíveis = segurança zero."
      echo "Criptografia de verdade vive de espaço de chaves gigante (AES-256: 2^256)."
      ;;
  esac
}
main "$@"
