#!/usr/bin/env bash
# 이상한 소포 관리 (재시작 불필요, 다음 수신부터 적용)
#   ./scripts/gift.sh list            목록 (▶ = 지금 배포 중)
#   ./scripts/gift.sh set 21dpp.myg   이 소포만 배포
#   ./scripts/gift.sh date            DS 날짜에 따라 돌아가며 배포 (기본 동작)
#   ./scripts/gift.sh off             배포 중지
#   ./scripts/gift.sh add 파일.myg     새 소포 추가 (4세대 936바이트)
set -euo pipefail
cd "$(dirname "$0")/.."
DIR="dlc/${GAME:-ADAK}"     # 디아루가(ADAK). 펄기아(APAK)는 자동으로 같은 폴더 사용
INFO="python3 tools/gift_info.py tools/data"
CUR="$DIR/_current.txt"
mode() { [ -f "$CUR" ] && cat "$CUR" || echo "(date)"; }

case "${1:-list}" in
  list)
    m="$(mode)"; echo "배포 방식: $m"
    for f in $(ls "$DIR" | grep -v '^_' | sort); do
      mark="  "; [ "$f" = "$m" ] && mark="▶ "
      echo "$mark$($INFO "$DIR/$f")"
    done ;;
  set)
    [ -f "$DIR/${2:-}" ] || { echo "파일 없음: ${2:-}"; exit 1; }
    echo "$2" > "$CUR"; echo "배포 설정:"; $INFO "$DIR/$2" ;;
  date) rm -f "$CUR"; echo "DS 날짜 기준 순환 배포" ;;
  off)  echo none > "$CUR"; echo "배포 중지" ;;
  add)
    [ -f "${2:-}" ] || { echo "파일 없음: ${2:-}"; exit 1; }
    [ "$(stat -c %s "$2")" = 936 ] || { echo "4세대 Wi-Fi 소포(936바이트)가 아님"; exit 1; }
    cp "$2" "$DIR/"; $INFO "$DIR/$(basename "$2")" ;;
  *) sed -n 2,8p "$0"; exit 1 ;;
esac
