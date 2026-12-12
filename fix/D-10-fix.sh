#!/usr/bin/env bash
# /fix/D-10-fix.sh
# D-10 원격 접속 허용 범위 제한 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-10
TITLE='원격 접속 허용 범위 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "허용 CIDR(기준값 D-10.allowed_cidrs) 밖 주소나 all·0.0.0.0/0을 허용하는 host 규칙, 원격 trust 규칙을 patronictl edit-config의 postgresql.pg_hba에서 허용 CIDR 안의 주소와 scram-sha-256으로 고칩니다. 먼저 sudo /opt/albatross-patroni/bin/patronictl -c /etc/albatross/db-ha/patroni.yml show-config <cluster> 출력을 <saved-config>에 저장하세요. Patroni는 pg_hba를 bootstrap.pg_hba로 처음 한 번만 만들었으므로, edit-config로 postgresql.pg_hba를 DCS에 넣으면 그 목록이 모든 노드의 pg_hba.conf 전체를 대체합니다. 지금 규칙(SELECT * FROM pg_hba_file_rules)을 빠짐없이 옮긴 뒤 고칠 줄만 바꾸세요. 특히 local all postgres peer, 복제(albatross_replicator), 노드 간 postgres, 앱(albatross_app) 규칙을 지우면 Patroni·복제·서비스가 끊깁니다. listen_addresses는 Patroni가 patroni.yml의 postgresql.listen으로 기동 인자에 넣으므로 ALTER SYSTEM으로 바꿔도 적용되지 않습니다. 바꾸려면 배포 설정(patroni.yml)을 고치고 Patroni 재시작 계획을 따로 세우세요.",
  "impact": "앱 서버 대역(db_app_networks)과 DB 노드 간 복제 주소를 빼면 서비스 접속과 복제가 끊깁니다. edit-config 저장 후 Patroni가 모든 노드에서 pg_hba를 다시 읽습니다. albatross-mgmt의 cce_remediation_requirements.json은 D-10에 postgresql_setting과 managed_block을 허용하지만 Patroni 환경에서는 둘 다 쓸 수 없어 이 스크립트는 수동 안내로 둡니다.",
  "consent_flag": null,
  "inputs": [
    {
      "name": "cluster",
      "format": "Patroni scope",
      "description": "patronictl list에 나오는 클러스터 이름(albatross-<클러스터>)",
      "example": "albatross-main",
      "required": true
    },
    {
      "name": "saved-config",
      "format": "절대 경로",
      "description": "변경 전에 patronictl show-config 출력을 저장한 파일",
      "example": "/root/patroni-config-before.yml",
      "required": true
    }
  ],
  "command_template": [
    "sudo",
    "/opt/albatross-patroni/bin/patronictl",
    "-c",
    "/etc/albatross/db-ha/patroni.yml",
    "edit-config",
    "<cluster>"
  ],
  "rollback_command": [
    "sudo",
    "/opt/albatross-patroni/bin/patronictl",
    "-c",
    "/etc/albatross/db-ha/patroni.yml",
    "edit-config",
    "<cluster>",
    "--replace",
    "<saved-config>"
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
