#!/usr/bin/env bash
# /fix/D-20-fix.sh
# D-20 객체 소유자 정리 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-20
TITLE='객체 소유자 정리'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "일반 역할이 소유한 객체의 소유자를 허용된 관리 역할로 바꿉니다. 되돌릴 때를 위해 바꾸기 전에 대상 객체와 원래 소유자 목록을 저장하세요. 한 역할의 객체를 한꺼번에 옮기려면 REASSIGN OWNED를 쓰지만, 반대 방향 REASSIGN은 새 소유자의 다른 객체까지 옮기므로 롤백은 저장한 목록의 객체마다 ALTER ... OWNER TO로 합니다. 앱 계정(albatross_app)이 앱 DB 객체를 소유하는 것이 정상이면 소유자를 바꾸지 말고 기준값 D-20.allowed_owners에 넣으세요.",
  "impact": "[주의] 되돌리기 어렵습니다. 소유자가 바뀌면 원래 소유 역할의 ALTER·DROP과 앱 마이그레이션(스키마 변경)이 권한 부족으로 실패할 수 있고, postgres_recovery.py 복원도 앱 역할 소유를 전제로 합니다. 앱 영향을 확인한 뒤 DB마다 primary에서 실행하세요.",
  "consent_flag": null,
  "inputs": [
    {
      "name": "database",
      "format": "DB 이름",
      "description": "객체가 있는 DB",
      "example": "albatross",
      "required": true
    },
    {
      "name": "object-type",
      "format": "객체 종류",
      "description": "TABLE, SEQUENCE, VIEW, FUNCTION, SCHEMA 등",
      "example": "TABLE",
      "required": true
    },
    {
      "name": "object",
      "format": "객체 이름",
      "description": "스키마를 붙인 객체 이름",
      "example": "public.orders",
      "required": true
    },
    {
      "name": "role",
      "format": "역할 이름",
      "description": "지금 객체를 소유한 일반 역할",
      "example": "old_owner",
      "required": true
    },
    {
      "name": "owner",
      "format": "역할 이름",
      "description": "새 소유자(슈퍼유저 또는 허용된 관리 역할)",
      "example": "postgres",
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
    "ALTER <object-type> <object> OWNER TO <owner>"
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
    "ALTER <object-type> <object> OWNER TO <role>"
  ],
  "platform_commands": [
    {
      "platform": "역할의 객체 일괄 이전(REASSIGN OWNED, DB마다)",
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
        "REASSIGN OWNED BY <role> TO <owner>"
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
        "ALTER <object-type> <object> OWNER TO <role>"
      ]
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
