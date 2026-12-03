#!/usr/bin/env bash
# 서버 점검: 두 대의 가상 디아루가로 실제 흐름을 처음부터 끝까지 시험한다.
#   (DNS → 접속 테스트 → 로그인 → 친구 등록 → Wi-Fi 클럽 → NAT 연결 → 이상한 소포)
# 끝나면 시험용 계정은 지운다.
#   sudo ./scripts/check.sh
set -uo pipefail
cd "$(dirname "$0")/.."
. ./.env
echo "[컨테이너]"
docker compose ps --format '  {{.Service}}: {{.State}}'
echo
docker compose exec -T pokegateway python tools/e2e_dp.py 127.0.0.1 /app "$PUBLIC_IP"
rc=$?
docker compose exec -T pokegateway python - <<'EOF'
import sqlite3
db = sqlite3.connect("data/pokegateway.db")
ids = [r[0] for r in db.execute("SELECT profileid FROM users WHERE ingamesn IN ('DIAMOND_A','DIAMOND_B')")]
for pid in ids:
    db.execute("DELETE FROM buddies WHERE owner=? OR buddy=?", (pid, pid))
db.execute("DELETE FROM users WHERE ingamesn IN ('DIAMOND_A','DIAMOND_B')")
db.commit()
print("  (시험용 계정 %d개 삭제)" % len(ids))
EOF
echo
echo "외부 확인(다른 PC나 폰 데이터로): dig @$PUBLIC_IP nas.nintendowifi.net  →  $PUBLIC_IP 가 나오면 정상"
exit $rc
