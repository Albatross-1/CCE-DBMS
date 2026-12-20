# CCE-DBMS 구현 현황

2026-12-18 기준. 이 저장소가 지원하는 DBMS는 PostgreSQL이며, 통합 테스트는 PostgreSQL 16을 사용합니다. 체크리스트의 Oracle·SQL Server·Windows 전용 항목은 PostgreSQL 대상일 때만 적용 제외로 표시합니다. 해당 제품의 실제 점검 기능은 제공하지 않습니다.

중요도는 KISA 점검 목록이나 저장소의 기관 기준에서 확인되지 않아 모든 항목에 미지정으로 표시합니다. 운영 기관의 위험평가 결과로 등급을 정해야 합니다.

| ID / 항목 | 점검 스크립트·판정 | 판정 근거·기준값 | 조치 가이드·스크립트 | 보고서 연동·테스트 | 남은 제한 |
|---|---|---|---|---|---|
| D-01 기본 계정 | `check/D-01.sh`; PostgreSQL 기본 관리자 로그인·비밀번호·trust 규칙 검사 | 역할 설정과 pg_hba 규칙 관찰; 기준값 불필요 | `fix/remediation_guides.json`; `fix/D-01-fix.sh` 수동 안내 | 공통 JSON/HTML/XLSX; `test_check_observations.py`, `test_fix_snippet.py`, `test_fix_coverage.py` | Patroni와 비밀번호 동기화, pg_hba 변경은 승인된 수동 절차 필요 |
| D-02 불필요 계정 | `check/D-02.sh`; 허용 목록 밖 로그인 역할 검사 | `allowed_roles`, 역할별 근거·보호 역할 표시 | `fix/D-02-fix.sh` 자동 `NOLOGIN`; primary 전용, 동의·백업·롤백 | 공통 보고서; observations/fix 조각 테스트와 `run_d02_integration.sh` | 허용 역할 기준은 기관이 제공해야 함 |
| D-03 비밀번호 기간·복잡도 | `check/D-03.sh`; 만료 기간·복잡도 모듈 검사 | `max_password_days`, `complexity`; 대상 역할 행별 결과 | `fix/D-03-fix.sh` 대상 역할 만료일 자동 적용; 복잡도는 수동 | 공통 보고서; observations/fix 조각 테스트와 `run_d03_integration.sh`; 역할·클러스터 식별자 포함 | 비밀번호 만료 대상 역할 선택과 복잡도 정책은 기관 검토 필요 |
| D-04 DBA 권한 | `check/D-04.sh`; 관리자 속성별 허용 역할 검사 | `allowed` 아래 속성별 허용 목록·위반 역할 | `fix/D-04-fix.sh` 수동 권한 변경 가이드 | 공통 보고서; logic/observations 테스트, describe 계약 | 필수 관리자·복제 역할은 기준값에 반영해야 함 |
| D-05 비밀번호 재사용 | `check/D-05.sh`; 외부 인증 이력 정책을 수동 확인 | PostgreSQL 단독으로 재사용 이력을 판정하지 않음 | `fix/D-05-fix.sh` 수동 안내 | 공통 보고서; 수동 unknown 및 describe 계약 테스트 | PAM·LDAP·IdP 정책과 시험 증적이 필요 |
| D-06 개별 사용자 계정 | `check/D-06.sh`; 역할 소유자 기준 및 원격 세션 확인 | `account_owners`; 원격 접속 주소는 숨기고 세션 수만 제공 | `fix/D-06-fix.sh` 계정 분리 수동 가이드 | 공통 보고서; observations/세션 보호 테스트 | 역할 소유자 목록과 애플리케이션 의존성 확인 필요 |
| D-07 root 서비스 제한 | `check/D-07.sh`; systemd 서비스와 실제 master 프로세스 UID 검사 | PID·UID 판정 근거; 조회 실패·다중 클러스터는 unknown | `fix/D-07-fix.sh` 서비스 계정 변경 수동 가이드 | 공통 보고서; root/non-root/모호한 클러스터 단위 테스트 | systemd 및 로컬 PostgreSQL 운영 환경을 전제로 함 |
| D-08 암호화 알고리즘 | `check/D-08.sh`; password_encryption·저장 해시 알고리즘 확인 | 설정과 해시 유형·역할별 상태; 비밀번호 해시 출력 금지 | `fix/D-08-fix.sh` 노드별 SCRAM 설정 자동 적용; 기존 비밀번호 재설정은 수동 | 공통 보고서; observations/fix 조각 테스트와 `run_d08_integration.sh` | 비 SCRAM 역할은 애플리케이션 영향 확인 후 비밀번호 재설정 |
| D-09 로그인 실패 잠금 | `check/D-09.sh`; 외부 인증 잠금 정책 수동 확인 | 인증 프록시/PAM/IdP 정책이 필요 | `fix/D-09-fix.sh` 수동 안내 | 공통 보고서; 수동 unknown 및 describe 계약 테스트 | PostgreSQL 단독으로 잠금 정책 판정 불가 |
| D-10 원격 접속 제한 | `check/D-10.sh`; listen 주소·pg_hba 허용 CIDR 검사 | `allowed_cidrs`; 규칙별 관찰과 loopback 주의 | `fix/D-10-fix.sh` Patroni/네트워크 수동 변경 가이드 | 공통 보고서; observations/fix 조각 테스트 | Patroni 관리 pg_hba, 방화벽 및 복제 대역 확인 필요 |
| D-11 시스템 테이블 권한 | `check/D-11.sh`; DB별 민감 카탈로그 접근 권한 검사 | `dba_roles`; DB별 권한 행 | `fix/D-11-fix.sh` 수동 권한 가이드 | 공통 보고서; DB별 observations 테스트 | 기관별 민감 객체·DBA 목록 및 앱 영향 검토 필요 |
| D-12 Listener 비밀번호 | `check/D-12.sh`; PostgreSQL에서 Oracle Listener 항목 N/A | Oracle 전용 항목 근거 | `fix/D-12-fix.sh` Oracle 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Oracle Listener 점검은 구현 범위 밖 |
| D-13 ODBC/OLE-DB | `check/D-13.sh`; ODBC 도구·드라이버·DSN 인벤토리 | 설치 여부 자동 수집; 사용 여부는 수동 확인 | `fix/D-13-fix.sh` 사용 여부 검토 후 수동 제거 | 공통 보고서; 미설치·빈 목록·사용 후보 케이스 테스트 | 드라이버/DSN의 업무 소유자와 사용 여부는 OS 인벤토리로 확인 |
| D-14 주요 파일 권한 | `check/D-14.sh`; PostgreSQL 설정·로그·히스토리 파일 권한 검사 | 경로별 현재/기준 권한, 링크·소유자 예외 | `fix/D-14-fix.sh` 안전 조건 파일만 권한 자동 축소; 예외는 수동 | 공통 보고서; 파일 observations/fix 조각 테스트와 `run_d14_integration.sh` | 외부 data_directory, 링크·소유자 예외 및 Patroni 재생성 후 재점검 |
| D-15 Listener 로그·trace | `check/D-15.sh`; PostgreSQL에서 Oracle Listener 항목 N/A | Oracle 전용 항목 근거 | `fix/D-15-fix.sh` Oracle 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Oracle Listener 점검은 구현 범위 밖 |
| D-16 Windows 인증 | `check/D-16.sh`; Linux PostgreSQL에서 Windows 항목 N/A | Windows DBMS 전용 항목 근거 | `fix/D-16-fix.sh` Windows 제품별 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Windows DBMS 점검은 구현 범위 밖 |
| D-17 Audit Table 권한 | `check/D-17.sh`; 기관 감사 테이블·DBA 목록 수동 확인 | 실제 감사 객체와 역할의 외부 인벤토리 필요 | `fix/D-17-fix.sh` 승인 목록 기준 수동 권한 가이드 | 공통 보고서; 수동 unknown 및 describe 계약 테스트 | 기본 제공 PostgreSQL 감사 테이블은 없으며 기관 기준 필요 |
| D-18 PUBLIC Role | `check/D-18.sh`; Oracle 의미의 PUBLIC Role 항목 PostgreSQL에서 N/A | PostgreSQL PUBLIC 권한 주체와 Oracle role 계정 구분 | `fix/D-18-fix.sh` Oracle 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Oracle Role 점검은 구현 범위 밖 |
| D-19 OS 인증 파라미터 | `check/D-19.sh`; Oracle 전용 파라미터 PostgreSQL에서 N/A | OS_ROLES·REMOTE_OS_*는 PostgreSQL 설정 아님 | `fix/D-19-fix.sh` Oracle 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Oracle 파라미터 점검은 구현 범위 밖 |
| D-20 객체 소유자 | `check/D-20.sh`; DB별 객체 owner 허용 기준 검사 | `allowed_owners`; DB별 위반 owner | `fix/D-20-fix.sh` 수동 owner 변경 가이드 | 공통 보고서; observations/fix 조각 테스트 | 소유자 일괄 변경은 앱·배포 의존성 검토 필요 |
| D-21 GRANT OPTION | `check/D-21.sh`; DB별 소유자 외 위임 권한 검사 | `allowed_grant_roles`; 없는 기준은 unknown | `fix/D-21-fix.sh` 수동 GRANT OPTION 회수 가이드 | 공통 보고서; 기준 없음/pass/fail 단위 테스트 | 인가된 위임 역할 기준은 기관이 제공해야 함 |
| D-22 자원 제한 | `check/D-22.sh`; 승인한 설정값과 현재값 비교 | `required_settings`; 실제값별 차이 | `fix/D-22-fix.sh` 영향 검토 후 수동 설정 가이드 | 공통 보고서; 기준 없음/pass/fail 단위 테스트 | 자원 제한값은 워크로드별 기관 정책으로 정해야 함 |
| D-23 xp_cmdshell | `check/D-23.sh`; SQL Server 전용 항목 PostgreSQL에서 N/A | PostgreSQL에 해당 기능 없음 | `fix/D-23-fix.sh` SQL Server 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | SQL Server 점검은 구현 범위 밖 |
| D-24 Registry Procedure | `check/D-24.sh`; Oracle 전용 항목 PostgreSQL에서 N/A | PostgreSQL에 해당 기능 없음 | `fix/D-24-fix.sh` Oracle 대상 수동 설명 | 공통 보고서; N/A 출력·describe 계약 테스트 | Oracle 점검은 구현 범위 밖 |
| D-25 보안 패치 | `check/D-25.sh`; 서버 버전과 기관 최소 버전 비교 | `minimum_version_num`의 메이저별 기준 | `fix/D-25-fix.sh` 수동 롤링 패치·복구 절차 | 공통 보고서; observations/fix 조각 테스트 | OS 패키지 보안 권고와 기준값을 기관이 갱신해야 함 |
| D-26 감사 기록 | `check/D-26.sh`; 감사 설정값과 logging_collector 기준 검사 | `required_settings`; 민감 설정값 마스킹 | `fix/D-26-fix.sh` reload 가능한 값 자동 적용, 재시작 값 수동 | 공통 보고서; observations/fix 조각 테스트와 `run_d26_integration.sh` | logging_collector 전환, 로그 저장·수집 경로는 기관 승인 필요 |

## 결과 데이터와 통합 범위

- `check/run_all.py`는 모든 점검의 기존 `schema_version: 1` JSON을 보존하며, 공통 `schema_version: 2` 결과 객체로 묶습니다. HTML과 XLSX도 같은 객체에서 생성합니다.
- 단일 노드에서는 로컬 DB 역할·클러스터 ID·버전을 조회합니다. 노드 비교는 자동으로 다른 호스트를 탐색하지 않습니다. 각 노드 결과를 `--merge`에 넘겨야 실제 차이를 비교합니다.
- 12개 세부 점검은 `observations`별 현재값/기준값/판정 행을 제공합니다. 나머지는 고유 로직의 evidence와 함께 표준 필드를 제공하며, 해당 스크립트가 구조화된 관찰 행을 제공하지 않는 항목은 `observations: []`로 표시합니다.
- 정적 웹 애플리케이션과 HTML/Excel 보고서를 소비하는 별도 mgmt 저장소는 이 저장소에 없습니다. 이 저장소에서는 모든 항목을 렌더링할 수 있는 일반 HTML/XLSX 결과와 JSON 인터페이스를 제공하며, 외부 웹앱 연동은 그 저장소에서 진행해야 합니다.
- 중요도는 기준 출처에서 확인하지 못해 `null`입니다. 점검 기준 문서의 페이지 번호도 원 스크립트에 기재된 항목만 채워지며, 나머지는 원문 대조 후 보완해야 합니다.
