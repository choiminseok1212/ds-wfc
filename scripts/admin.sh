#!/usr/bin/env bash
# 관리
#   ./scripts/admin.sh players        가입한 플레이어 (profileid, 이름, 마지막 접속)
#   ./scripts/admin.sh ban <profileid>
#   ./scripts/admin.sh unban <profileid>
#   ./scripts/admin.sh logs           실시간 로그
#   ./scripts/admin.sh restart        재시작
set -euo pipefail
cd "$(dirname "$0")/.."
py() { docker compose exec -T pokegateway python -c "$1"; }

case "${1:-}" in
  players) py "
import sqlite3,time
db=sqlite3.connect('data/pokegateway.db')
print('%-5s %-10s %-14s %-6s %s'%('pid','game','name','ban','last login'))
for r in db.execute('SELECT profileid,gsbrcd,ingamesn,banned,last_login FROM users ORDER BY profileid'):
    t=time.strftime('%m-%d %H:%M',time.localtime(r[4])) if r[4] else '-'
    print('%-5s %-10s %-14s %-6s %s'%(r[0],r[1],r[2] or '',r[3],t))" ;;
  ban|unban)
    [[ "${2:-}" =~ ^[0-9]+$ ]] || { echo "profileid 숫자를 줘"; exit 1; }
    v=1; [ "$1" = unban ] && v=0
    py "
import sqlite3
db=sqlite3.connect('data/pokegateway.db')
db.execute('UPDATE users SET banned=? WHERE profileid=?',($v,$2)); db.commit()
print('profile $2 banned=$v')" ;;
  logs)    docker compose logs -f --tail 100 pokegateway ;;
  restart) docker compose restart pokegateway ;;
  *) sed -n 2,7p "$0"; exit 1 ;;
esac
