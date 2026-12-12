#!/usr/bin/env bash
# /fix/D-11-fix.sh
# D-11 시스템 테이블 접근 권한 회수 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-11
TITLE='시스템 테이블 접근 권한 회수'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "점검 결과에서 확인한 DB·민감 시스템 테이블(pg_authid, pg_shadow, pg_user_mapping, pg_subscription)·역할마다 SELECT 권한을 회수합니다. PUBLIC에서 회수할 때는 <role>에 PUBLIC을 씁니다. 되돌릴 때를 위해 회수 전 권한(\\dp pg_catalog.<table>)을 저장하세요. DBA 역할이면 회수 대신 기준값 D-11.dba_roles에 넣으세요.",
  "impact": "[주의] 그 테이블을 읽는 앱, 모니터링(Telegraf 등), 백업 도구가 깨질 수 있습니다. 어떤 도구가 그 역할로 시스템 테이블을 읽는지 먼저 확인한 뒤 실행하세요. 권한은 DB마다 따로 있으므로 점검에서 보고한 DB마다 실행합니다. primary에서 실행합니다.",
  "consent_flag": null,
  "inputs": [
    {
      "name": "database",
      "format": "DB 이름",
      "description": "점검 결과에서 보고한 DB",
      "example": "postgres",
      "required": true
    },
    {
      "name": "table",
      "format": "시스템 테이블 이름",
      "description": "pg_authid, pg_shadow, pg_user_mapping, pg_subscription 중 보고된 것",
      "example": "pg_shadow",
      "required": true
    },
    {
      "name": "role",
      "format": "역할 이름 또는 PUBLIC",
      "description": "SELECT 권한을 회수할 역할",
      "example": "PUBLIC",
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
    "-d",
    "<database>",
    "-c",
    "REVOKE SELECT ON pg_catalog.<table> FROM <role>"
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
    "-d",
    "<database>",
    "-c",
    "GRANT SELECT ON pg_catalog.<table> TO <role>"
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
