#!/usr/bin/env bash
CODE=D-17
TITLE='Audit Table은 데이터베이스 관리자 계정에 접근하도록 제한'
REASON='감사 테이블의 실제 목록과 DBA 역할은 기관별로 다릅니다. 감사 테이블과 GRANT를 운영자가 대조하세요.'
exec python3 "$(dirname -- "$0")/manual_check.py" "$CODE" "$TITLE" "$REASON"
