#!/usr/bin/env bash
CODE=D-12
TITLE='안전한 리스너 비밀번호 설정 및 사용'
REASON='Oracle Listener 인증 항목입니다. PostgreSQL 로컬 점검에는 Oracle Listener가 없어 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
