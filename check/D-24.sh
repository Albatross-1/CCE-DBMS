#!/usr/bin/env bash
CODE=D-24
TITLE='Registry Procedure 권한 제한'
REASON='Registry Procedure 권한은 Oracle 전용 항목입니다. PostgreSQL에는 해당 기능이 없어 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
