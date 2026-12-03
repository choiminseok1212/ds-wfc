# ds-wfc v2 — 포켓몬 디아루가 전용 WFC 서버 (PokeGateway 기반)

melonDS / Delta에서 **Wi-Fi 클럽(배틀·교환)**, **GTS**, **이상한 소포**를 쓰기 위한 3~4인용 서버.

- 본체: [PokeGateway](https://github.com/ScarlettHaze/PokeGateway) 커밋 `acf6f6a` + peerchat 추가
- 추가 패치 (`PATCHES.diff`)
  1. DNS를 닌텐도 도메인에만 응답하도록 변경. 나머지는 거부 → 오픈 리졸버로 악용 불가
  2. 4세대 이상한 소포 응답을 AltWFC/Wiimmfi 방식으로 맞춤
  3. `dlc/ADAK/_current.txt`로 배포할 소포를 관리자가 지정
- 소포: `dlc/ADAK` — 한국판 디아루가용 20종. 펄기아(APAK)는 자동으로 같은 폴더 사용

## 검증 상태
작업 환경에서 **가상 DS 두 대**로 실제 소켓을 써서 전 과정을 통과함 (`tools/e2e_dp.py`):
DNS → 접속 테스트 → SSLv3/RC4 로그인 → 친구 등록(상호) → 상태 전달 → Wi-Fi 클럽 방 생성·검색·참가 요청 전달 → NAT 연결 → 이상한 소포 수신.
**실제 melonDS/Delta 접속은 아직 안 해봄**(진짜 Wii 인증서 필요).

---

## 1. Oracle 보안 목록 (포트 열기)
네트워킹 → 가상 클라우드 네트워크 → (VCN) → 보안 목록 → Default Security List → **수신 규칙 추가**
소스 CIDR은 모두 `0.0.0.0/0`.

| 프로토콜 | 대상 포트 | 용도 |
|---|---|---|
| UDP | 53 | DNS |
| TCP | 53 | DNS |
| TCP | 80 | 접속 테스트, GTS |
| TCP | 443 | 로그인, 이상한 소포 |
| TCP | 28910 | Wi-Fi 클럽 방 목록 |
| TCP | 29900 | 친구·접속 상태 |
| TCP | 29901 | 플레이어 검색 |
| TCP | 6667 | Wi-Fi 클럽 채팅(peerchat) |
| UDP | 27900 | Wi-Fi 클럽 방 등록 |
| UDP | 27901 | NAT 연결 (배틀·교환 P2P) |

(22번 SSH는 기본으로 열려 있음. 서버 안쪽 iptables는 setup이 알아서 염)

## 2. 설치 (서버에서)
```bash
git clone https://github.com/<계정>/<레포>.git ds-wfc
cd ds-wfc
# certs/ 에 NWC.crt + NWC.key (또는 WII_NWC_1_CERT.p12) 넣기
sudo ./scripts/setup.sh        # 공인 IP 자동 감지. 실패하면: sudo ./scripts/setup.sh <공인IP>
sudo ./scripts/check.sh        # ALL PASSED 나오면 끝
```
처음 실행은 Docker 설치 + 빌드로 몇 분 걸림. 재부팅해도 자동으로 다시 뜸.

## 3. 폰 설정 (두 폰 모두)
1. 타이틀 메뉴 → **Wi-Fi 설정** → 옵션 → **Wi-Fi 유저정보 삭제**
2. Wi-Fi 설정 → **Wi-Fi 접속 경로 설정** → 접속 1 → 액세스 포인트 검색 → melonAP
3. DNS 자동 취득 **아니오** → 1차·2차 DNS 모두 **서버 공인 IP** → 저장 → 접속 테스트
4. 이어하기 → 포켓몬센터 지하 Wi-Fi 클럽 → "유저정보 갱신?"에 **예** → 친구코드 발급
5. 친구수첩에 서로 코드 등록 → 둘 다 Wi-Fi 클럽 입장 → 배틀/교환
- 같은 Wi-Fi에서 안 붙으면 한쪽을 모바일 데이터로

## 4. 운영
```bash
./scripts/gift.sh list             # 소포 목록 (▶ = 배포 중)
./scripts/gift.sh set 21dpp.myg    # 지라치만 배포
./scripts/gift.sh date             # DS 날짜 기준 순환 (기본)
./scripts/gift.sh off              # 배포 중지

./scripts/admin.sh players         # 가입자
./scripts/admin.sh ban <pid>       # 밴 / unban
./scripts/admin.sh logs            # 실시간 로그
```
브라우저로 `http://<서버IP>/` 접속하면 접속자·GTS 현황 페이지가 나옴.

이상한 소포 받기: 타이틀 메뉴 `이상한 소포` → `Wi-Fi로 받기` → 프렌들리숍 배달원에게서 수령.

## 5. 문제 해결
| 증상 | 확인 |
|---|---|
| 52100 / 20110 | DNS가 안 닿음. 보안 목록 UDP 53, `dig @<서버IP> nas.nintendowifi.net` |
| 20100 / 로그인 실패 | 443 열렸는지, 인증서(NWC) 맞는지, `admin.sh logs`에 `NAS` 줄이 찍히는지 |
| 86420 | NAT 문제(폰 쪽 네트워크). 한쪽을 모바일 데이터로 |
| 방이 안 보임 | 둘 다 친구 등록했는지, UDP 27900·TCP 28910 |
| 소포 "없음" | `gift.sh list`가 배포 중지 상태인지 |
