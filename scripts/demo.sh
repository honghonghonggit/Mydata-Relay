#!/usr/bin/env bash
# GitHub Codespaces(.devcontainer)에서 준비와 실행을 한 번에 한다. Windows에서 직접 띄우는 방법은 README 참고.
#   ./scripts/demo.sh start                      서버와 화면 띄우기(이미 떠 있으면 다시 띄움)
#   ./scripts/demo.sh request <위임 id> [항목]    대리인으로 증권사(sec-a)에 요구 보내기. 항목 기본값 balance,holdings
#   ./scripts/demo.sh stop                       서버 끄기
#   ./scripts/demo.sh setup                      DB, 인증서, 빌드 준비(Codespace를 만들 때 자동 실행)
set -euo pipefail
cd "$(dirname "$0")/.."
RUN=/tmp/mydata-relay
mkdir -p "$RUN"

start_db() {
  sudo service postgresql start >/dev/null
  for _ in $(seq 30); do pg_isready -q -h localhost && return; sleep 1; done
  echo "PostgreSQL이 뜨지 않았습니다"; exit 1
}

certs_ok() {
  for c in ca relay provider agent admin; do
    openssl x509 -in "certs/$c.pem" -noout -checkend 86400 >/dev/null 2>&1 || return 1
  done
}

build() { # 모듈 폴더
  mvn -B -q -f "$1/pom.xml" package -DskipTests
}

setup() {
  start_db
  # 이 컨테이너의 sudo는 root로만 비밀번호 없이 되므로 runuser로 postgres 계정을 쓴다
  # 컨테이너를 새로 만들면 DB가 비므로, 폴더에 남은 옛 감사 앵커도 함께 비워야 검증이 어긋나지 않는다
  if ! sudo runuser -u postgres -- psql -Atc "SELECT 1 FROM pg_roles WHERE rolname='relay'" | grep -q 1; then
    sudo runuser -u postgres -- psql -qc "CREATE ROLE relay LOGIN PASSWORD 'relay'"
    sudo runuser -u postgres -- createdb -O relay -E UTF8 -T template0 relay
    rm -f relay/anchors/anchors.jsonl
  fi
  certs_ok || ./scripts/gen-dev-certs.sh
  echo "빌드 중입니다(몇 분 걸릴 수 있음)"
  build relay
  build provider-mock
  (cd web && npm ci --no-audit --no-fund)
  echo "준비 완료. 다음 명령으로 띄우세요: ./scripts/demo.sh start"
}

stop() {
  for f in "$RUN"/*.pid; do
    [ -e "$f" ] || continue
    kill -- "-$(cat "$f")" 2>/dev/null || true # 프로세스 그룹째로 끈다(npx가 띄운 자식까지)
    rm -f "$f"
  done
}

run() { # 이름, 폴더, 명령...
  local name=$1 dir=$2; shift 2
  (cd "$dir" && exec setsid nohup "$@" >"$RUN/$name.log" 2>&1 </dev/null) &
  echo $! >"$RUN/$name.pid"
}

wait_port() { # 이름, 포트
  for _ in $(seq 90); do
    (exec 3<>"/dev/tcp/localhost/$2") 2>/dev/null && return
    kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null || break
    sleep 1
  done
  echo "$1 이(가) 뜨지 않았습니다. 로그: $RUN/$1.log"; tail -n 20 "$RUN/$1.log"; exit 1
}

start() {
  [ -f relay/target/relay-0.1.0-SNAPSHOT.jar ] && [ -f provider-mock/target/provider-mock-0.1.0-SNAPSHOT.jar ] && [ -d web/node_modules ] || setup
  start_db
  stop
  sleep 1
  certs_ok || ./scripts/gen-dev-certs.sh
  run relay relay java -jar target/relay-0.1.0-SNAPSHOT.jar
  run sec-a provider-mock java -jar target/provider-mock-0.1.0-SNAPSHOT.jar
  run pub-b provider-mock env PROVIDER_ID=pub-b PROVIDER_PORT=8445 java -jar target/provider-mock-0.1.0-SNAPSHOT.jar
  wait_port relay 8443; wait_port sec-a 8444; wait_port pub-b 8445
  # 같은 인증서는 한 번만 등록된다. 두 번째 실행부터는 실패하는 것이 정상이다
  python3 agent-mock/agent.py register --agreements sec-a:balance:60,sec-a:holdings:60,sec-a:trades:60,sec-a:profile:60,pub-b:income:60,pub-b:insurance:60,pub-b:profile:60 >"$RUN/register.log" 2>&1 || true
  if [ "$(curl -s --cacert certs/ca.pem https://localhost:8443/api/agents)" = "[]" ]; then
    echo "대리인 등록에 실패했습니다"; cat "$RUN/register.log"; exit 1
  fi
  run web web npx vite --host 127.0.0.1 --strictPort
  wait_port web 5173
  echo "모두 떴습니다. 아래쪽 '포트(PORTS)' 탭에서 5173 줄의 지구본 아이콘을 눌러 화면을 여세요."
  echo "위임을 만든 뒤 요구 보내기: ./scripts/demo.sh request <위임 id>"
}

case "${1:-}" in
  setup) setup ;;
  start) start ;;
  stop) stop ;;
  request)
    [ -n "${2:-}" ] || { echo "사용법: ./scripts/demo.sh request <위임 id> [항목]"; exit 1; }
    python3 agent-mock/agent.py request --delegation "$2" --provider sec-a --fields "${3:-balance,holdings}" ;;
  *) sed -n '2,6p' "$0" ;;
esac
