#!/usr/bin/env bash
# /fix/D-25-fix.sh
# D-25 PostgreSQL 보안 패치 적용 — 수동 안내
#
# 자동으로 바꾸지 않습니다. --describe로 조치·복구 명령을 확인합니다. --apply·--dry-run은 DB에 접속하지 않고 종료 코드 2입니다.
CODE=D-25
TITLE='PostgreSQL 보안 패치 적용'
FIX_GUIDE_ONLY=1
FIX_METADATA='{
  "mode": "manual",
  "guide_only": true,
  "description": "standby부터 순서대로 마이너 버전을 올립니다. 1) standby마다 패키지 업데이트 후 patronictl restart <cluster> <member>로 그 노드만 재시작 2) patronictl switchover로 업데이트한 standby를 primary로 전환 3) 남은 노드(이전 primary) 업데이트와 재시작 4) 모든 노드에서 check/D-25.sh로 확인. 업데이트 전에 patronictl list로 모든 노드가 streaming 상태이고 지연이 없는지 확인하세요. Ubuntu는 apt-get update를 먼저 실행합니다. Amazon Linux 2023은 저장소가 릴리스 버전에 고정되어 있어, 새 마이너 버전이 안 보이면 dnf check-release-update로 확인한 뒤 dnf upgrade --releasever=latest로 올립니다. 배포가 꺼 둔 OS의 postgresql 서비스는 업데이트 뒤에도 비활성 상태여야 합니다. 이 스크립트는 재시작하지 않습니다.",
  "impact": "재시작하는 노드의 접속이 잠시 끊기고, switchover 때 primary 쓰기가 수 초 멈춥니다. 앱은 다시 연결해야 합니다. 롤백은 이전 버전 패키지로 내리고 같은 순서로 재시작합니다. 저장소에 이전 버전이 남아 있지 않으면 다운그레이드 롤백이 안 될 수 있으니, 업데이트 전에 현재 패키지 파일을 보관하세요(apt: /var/cache/apt/archives, dnf: dnf download).",
  "consent_flag": null,
  "inputs": [
    {
      "name": "cluster",
      "format": "Patroni scope",
      "description": "patronictl list에 나오는 클러스터 이름(albatross-<클러스터>)",
      "example": "albatross-main",
      "required": true
    },
    {
      "name": "member",
      "format": "Patroni 멤버 이름",
      "description": "업데이트 후 재시작할 노드(patronictl list의 Member)",
      "example": "db-2",
      "required": true
    },
    {
      "name": "primary",
      "format": "Patroni 멤버 이름",
      "description": "지금 primary(Leader)인 노드",
      "example": "db-1",
      "required": true
    },
    {
      "name": "candidate",
      "format": "Patroni 멤버 이름",
      "description": "먼저 업데이트해 primary로 바꿀 standby",
      "example": "db-2",
      "required": true
    },
    {
      "name": "previous-version",
      "format": "패키지 버전",
      "description": "업데이트 전 패키지 버전(apt-cache policy 또는 dnf list installed로 확인)",
      "example": "16.9-1",
      "required": true
    }
  ],
  "command_template": [
    "sudo",
    "/opt/albatross-patroni/bin/patronictl",
    "-c",
    "/etc/albatross/db-ha/patroni.yml",
    "switchover",
    "<cluster>",
    "--leader",
    "<primary>",
    "--candidate",
    "<candidate>"
  ],
  "rollback_command": [
    "sudo",
    "/opt/albatross-patroni/bin/patronictl",
    "-c",
    "/etc/albatross/db-ha/patroni.yml",
    "switchover",
    "<cluster>",
    "--leader",
    "<candidate>",
    "--candidate",
    "<primary>"
  ],
  "platform_commands": [
    {
      "platform": "Ubuntu (apt)",
      "command_template": [
        "sudo",
        "apt-get",
        "install",
        "--only-upgrade",
        "postgresql-16",
        "postgresql-client-16"
      ],
      "rollback_command": [
        "sudo",
        "apt-get",
        "install",
        "--allow-downgrades",
        "postgresql-16=<previous-version>",
        "postgresql-client-16=<previous-version>"
      ]
    },
    {
      "platform": "Amazon Linux 2023 (dnf)",
      "command_template": [
        "sudo",
        "dnf",
        "upgrade",
        "postgresql16",
        "postgresql16-server"
      ],
      "rollback_command": [
        "sudo",
        "dnf",
        "downgrade",
        "postgresql16-<previous-version>",
        "postgresql16-server-<previous-version>"
      ]
    },
    {
      "platform": "Amazon Linux 2023 (dnf, 최신 릴리스 저장소)",
      "command_template": [
        "sudo",
        "dnf",
        "upgrade",
        "--releasever=latest",
        "postgresql16",
        "postgresql16-server"
      ],
      "rollback_command": [
        "sudo",
        "dnf",
        "downgrade",
        "postgresql16-<previous-version>",
        "postgresql16-server-<previous-version>"
      ]
    },
    {
      "platform": "업데이트한 노드 재시작(Patroni, 노드마다)",
      "command_template": [
        "sudo",
        "/opt/albatross-patroni/bin/patronictl",
        "-c",
        "/etc/albatross/db-ha/patroni.yml",
        "restart",
        "<cluster>",
        "<member>"
      ],
      "rollback_command": [
        "sudo",
        "/opt/albatross-patroni/bin/patronictl",
        "-c",
        "/etc/albatross/db-ha/patroni.yml",
        "restart",
        "<cluster>",
        "<member>"
      ]
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
