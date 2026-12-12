#!/usr/bin/env bash
# /fix/D-06-fix.sh
# D-06 공용 계정을 개인 계정으로 분리 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-06
TITLE='공용 계정을 개인 계정으로 분리'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "여러 사람이 함께 쓰는 역할 대신 사람마다 개인 로그인 역할을 만들고, 필요한 권한은 공용 역할을 GRANT로 물려받게 합니다. 비밀번호는 명령 인자에 넣지 않고 \\password로 입력합니다. 모두 옮긴 뒤 공용 역할의 로그인을 막고, 기준값 D-06.account_owners에 역할마다 사용 주체를 적습니다. 앱 계정 albatross_app은 서비스 계정이므로 공용 계정으로 보지 않고 사용 주체만 적습니다. pg_hba의 노드 간 postgres 규칙은 Patroni(pg_rewind)용이므로 지우지 마세요.",
  "impact": "공용 역할로 접속하던 사람·스크립트는 개인 역할로 바꿀 때까지 접속이나 권한이 달라질 수 있습니다. 새 역할로 원격 접속하려면 pg_hba(Patroni) 규칙도 필요합니다. 역할 변경은 복제되므로 primary에서 한 번만 실행합니다.",
  "consent_flag": null,
  "inputs": [
    {
      "name": "person",
      "format": "역할 이름",
      "description": "새로 만들 개인 로그인 역할",
      "example": "dba_kim",
      "required": true
    },
    {
      "name": "shared-role",
      "format": "역할 이름",
      "description": "권한을 물려줄 공용(그룹) 역할",
      "example": "dba_group",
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
    "GRANT <shared-role> TO <person>"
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
    "REVOKE <shared-role> FROM <person>"
  ],
  "platform_commands": [
    {
      "platform": "개인 역할 생성",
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
        "CREATE ROLE <person> LOGIN"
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
        "DROP ROLE <person>"
      ]
    },
    {
      "platform": "개인 역할 비밀번호 설정",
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
        "\\password <person>"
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
        "ALTER ROLE <person> PASSWORD NULL"
      ]
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
