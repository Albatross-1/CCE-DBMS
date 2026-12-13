#!/usr/bin/env bash
CODE=D-23
TITLE='xp_cmdshell 사용 제한'
REASON='xp_cmdshell은 SQL Server 전용 기능입니다. PostgreSQL에는 해당 기능이 없어 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
