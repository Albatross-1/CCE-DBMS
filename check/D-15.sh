#!/usr/bin/env bash
CODE=D-15
TITLE='관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한'
REASON='Oracle Listener 로그·trace 접근 항목입니다. PostgreSQL 로컬 점검에는 Oracle Listener가 없어 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
