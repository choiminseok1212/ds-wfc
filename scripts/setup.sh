#!/usr/bin/env bash
# 한 번만 실행하는 설치 스크립트 (Ubuntu 22.04/24.04, Oracle Cloud 포함)
#   sudo ./scripts/setup.sh [공인IP]
# 하는 일: Docker 설치, 53번 포트 비우기, 방화벽(iptables) 열기, 인증서 생성,
#          config.ini 작성, 서버 시작.
set -euo pipefail
cd "$(dirname "$0")/.."
say() { printf '\033[1;36m[setup]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[setup] %s\033[0m\n' "$*"; exit 1; }
[ "$(id -u)" = 0 ] || die "sudo로 실행해: sudo ./scripts/setup.sh"

# ---- 0. 인증서 확인 (가장 먼저: 없으면 아무것도 안 바꾸고 멈춤) -------------
if [ ! -f certs/server-chain.crt ]; then
  if ! { [ -f certs/NWC.crt ] && [ -f certs/NWC.key ]; } && [ ! -f certs/WII_NWC_1_CERT.p12 ]; then
    die "certs/ 에 NWC.crt + NWC.key (또는 WII_NWC_1_CERT.p12)를 먼저 넣어줘"
  fi
fi

# ---- 1. 공인 IP -----------------------------------------------------------
PUBLIC_IP="${1:-}"
[ -n "$PUBLIC_IP" ] || PUBLIC_IP="$(curl -fsS4 --max-time 5 https://api.ipify.org || true)"
[[ "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "공인 IP를 못 찾음. sudo ./scripts/setup.sh <공인IP>"
say "공인 IP: $PUBLIC_IP"
echo "PUBLIC_IP=$PUBLIC_IP" > .env

# ---- 2. 패키지 / Docker ---------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssl curl dnsutils iptables-persistent >/dev/null
if ! command -v docker >/dev/null; then
  say "Docker 설치"
  curl -fsSL https://get.docker.com | sh >/dev/null
fi
docker compose version >/dev/null 2>&1 || die "docker compose 플러그인이 없음"

# ---- 3. 메모리 1GB 이하면 스왑 2GB ------------------------------------------
if [ "$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)" -lt 1500 ] && ! swapon --show | grep -q .; then
  say "스왑 2GB 생성"
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# ---- 4. 53번 포트: systemd-resolved 스텁 끄기 --------------------------------
if systemctl is-active --quiet systemd-resolved && ss -lun 'sport = :53' | grep -q 127.0.0.53; then
  say "systemd-resolved의 53번 포트 점유 해제"
  mkdir -p /etc/systemd/resolved.conf.d
  printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/no-stub.conf
  ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  systemctl restart systemd-resolved
fi

# ---- 5. 방화벽 (Oracle 우분투 이미지는 기본으로 대부분 막혀 있음) -------------
say "iptables 규칙 추가"
add() { iptables -C INPUT "$@" 2>/dev/null || iptables -I INPUT 1 "$@"; }
for p in 53 80 443 6667 12400 12401 28910 29900 29901; do add -p tcp --dport "$p" -j ACCEPT; done
for p in 53 27900 27901; do add -p udp --dport "$p" -j ACCEPT; done
# NAT-negotiation relay ports (natneg_relay): forward battle/trade traffic when
# two consoles can't reach each other directly (phone emulators, carrier NAT).
add -p udp --dport 27910:27925 -j ACCEPT
netfilter-persistent save >/dev/null 2>&1 || true

# ---- 6. 인증서 ------------------------------------------------------------
if [ ! -f certs/server-chain.crt ]; then
  say "DS용 로그인 인증서 생성"
  bash deploy/sslproxy/gen-certs.sh -d certs >/dev/null
fi

# ---- 7. config.ini --------------------------------------------------------
cp config.example.ini config.ini
ADMIN_TOKEN="$(openssl rand -hex 24)"
sed -i -E \
  -e "s/^public_ip = .*/public_ip = $PUBLIC_IP/" \
  -e "s/^redirect_all = .*/redirect_all = false\nforward = false/" \
  -e "s|^token =.*|token = $ADMIN_TOKEN|" \
  config.ini
grep -q '^forward = false' config.ini || die "config.ini 작성 실패"

# ---- 8. 시작 --------------------------------------------------------------
say "서버 빌드·시작 (처음엔 몇 분)"
docker compose up -d --build
sleep 5
say "완료. 점검: sudo ./scripts/check.sh"
say "두 폰의 DNS (1차·2차 모두): $PUBLIC_IP"
say "관리자 패널: http://$PUBLIC_IP/admin  (토큰: $ADMIN_TOKEN)"
