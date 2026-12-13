#!/usr/bin/env bash
CODE=D-18
TITLE='응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정'
REASON='PostgreSQL의 PUBLIC은 개별 Role 계정이 아니라 특수 권한 주체입니다. Oracle식 Role 매핑 기준은 PostgreSQL 범위에 적용되지 않습니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
