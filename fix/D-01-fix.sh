#!/usr/bin/env bash
# /fix/D-01-fix.sh
# D-01 기본 계정 비밀번호와 인증 규칙 정비 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-01
TITLE='기본 계정 비밀번호와 인증 규칙 정비'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "postgres 역할에 비밀번호를 설정하고 trust 인증 규칙을 없앱니다. 비밀번호는 명령 인자에 넣지 않고 psql의 \\password로 입력합니다. trust 규칙은 pg_hba.conf를 직접 고치지 않고 patronictl edit-config의 postgresql.pg_hba에서 trust를 scram-sha-256(원격) 또는 peer(로컬)로 바꿉니다. 먼저 sudo /opt/albatross-patroni/bin/patronictl -c /etc/albatross/db-ha/patroni.yml show-config <cluster> 출력을 <saved-config>에 저장하세요. Patroni는 pg_hba를 bootstrap.pg_hba로 처음 한 번만 만들었으므로, edit-config로 postgresql.pg_hba를 DCS에 넣으면 그 목록이 모든 노드의 pg_hba.conf 전체를 대체합니다. 지금 규칙(SELECT * FROM pg_hba_file_rules)을 빠짐없이 옮긴 뒤 고칠 줄만 바꾸세요. 특히 local all postgres peer, 복제(albatross_replicator), 노드 간 postgres, 앱(albatross_app) 규칙을 지우면 Patroni·복제·서비스가 끊깁니다.",
  "impact": "postgres를 NOLOGIN으로 바꾸면 Patroni가 슈퍼유저로 접속하지 못해 멈추므로 잠그지 마세요. postgres 비밀번호를 바꾸면 Patroni 설정의 superuser 비밀번호(postgresql.authentication.superuser, albatross-mgmt의 albatross_pg_admin_password)도 모든 노드에서 같은 값으로 맞추고 patronictl reload를 해야 합니다. 맞추지 않으면 pg_rewind와 노드 복구가 실패합니다. 역할 변경은 복제되므로 \\password는 primary에서 한 번만 실행합니다. standby는 읽기 전용이라 실패합니다. 비밀번호 변경은 되돌릴 수 없으므로 롤백은 새 비밀번호를 다시 정하는 것입니다.",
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
    "runuser",
    "-u",
    "postgres",
    "--",
    "psql",
    "-h",
    "/var/run/postgresql",
    "-c",
    "\\password postgres"
  ],
  "rollback_command": [
    "sudo",
    "runuser",
    "-u",
    "postgres",
    "--",
    "psql",
    "-h",
    "/var/run/postgresql",
    "-c",
    "\\password postgres"
  ],
  "platform_commands": [
    {
      "platform": "trust 규칙 제거(Patroni DCS pg_hba)",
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
    },
    {
      "platform": "Patroni superuser 비밀번호 동기화 후 설정 다시 읽기",
      "command_template": [
        "sudo",
        "/opt/albatross-patroni/bin/patronictl",
        "-c",
        "/etc/albatross/db-ha/patroni.yml",
        "reload",
        "<cluster>"
      ],
      "rollback_command": [
        "sudo",
        "/opt/albatross-patroni/bin/patronictl",
        "-c",
        "/etc/albatross/db-ha/patroni.yml",
        "reload",
        "<cluster>"
      ]
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
