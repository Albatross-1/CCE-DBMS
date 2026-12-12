#!/usr/bin/env bash
# /fix/D-04-fix.sh
# D-04 관리 권한 회수 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-04
TITLE='관리 권한 회수'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "허용 목록에 없는 역할에서 관리 특성을 하나씩 회수합니다. 점검 결과에서 역할과 특성을 확인하고, 되돌릴 때를 위해 SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles 결과를 먼저 저장하세요. postgres와 albatross_replicator는 대상이 아닙니다. 허용이 필요하면 기준값 D-04.allowed에 넣으세요.",
  "impact": "postgres의 SUPERUSER를 회수하면 Patroni가 클러스터를 관리하지 못하고, albatross_replicator의 REPLICATION을 회수하면 복제가 끊깁니다. 그 밖의 역할도 권한을 회수하면 그 역할로 하던 역할·DB 생성과 배포 작업이 실패합니다. 역할 변경은 복제되므로 primary에서 한 번만 실행합니다.",
  "consent_flag": null,
  "inputs": [
    {
      "name": "role",
      "format": "역할 이름",
      "description": "관리 특성을 회수할 역할(대소문자·특수문자가 있으면 큰따옴표로 감쌈)",
      "example": "old_admin",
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
    "ALTER ROLE <role> NOSUPERUSER"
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
    "ALTER ROLE <role> SUPERUSER"
  ],
  "platform_commands": [
    {
      "platform": "CREATEROLE 회수",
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
        "ALTER ROLE <role> NOCREATEROLE"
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
        "ALTER ROLE <role> CREATEROLE"
      ]
    },
    {
      "platform": "CREATEDB 회수",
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
        "ALTER ROLE <role> NOCREATEDB"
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
        "ALTER ROLE <role> CREATEDB"
      ]
    },
    {
      "platform": "REPLICATION 회수",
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
        "ALTER ROLE <role> NOREPLICATION"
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
        "ALTER ROLE <role> REPLICATION"
      ]
    },
    {
      "platform": "BYPASSRLS 회수",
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
        "ALTER ROLE <role> NOBYPASSRLS"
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
        "ALTER ROLE <role> BYPASSRLS"
      ]
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
