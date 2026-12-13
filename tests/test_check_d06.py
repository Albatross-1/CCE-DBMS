"""check/D-06.sh의 postgres 원격 접속 판정을 확인한다 (DB 접속 없음)."""
import json
import os
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BASELINE = json.dumps({"D-06": {"account_owners": {"postgres": "DBA 로컬 관리"}}})


def load_check():
    """셸 스크립트 안의 파이썬 본문을 마지막 실행 줄만 빼고 불러온다."""
    text = (ROOT / "check" / "D-06.sh").read_text(encoding="utf-8")
    body = text.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    source, separator, rest = body.rpartition("sys.exit(report())")
    assert separator and not rest.strip()
    namespace = {"__name__": "check_d06"}
    exec(compile(source, "check/D-06.sh", "exec"), namespace)
    return namespace


class RemotePostgresTest(unittest.TestCase):
    def verdict(self, clients):
        check = load_check()
        check["query_json"] = lambda statement: {"roles": ["postgres"], "postgres_clients": clients}
        with mock.patch.dict(os.environ, {"ALBATROSS_CCE_BASELINE": BASELINE}):
            return check["collect_evidence"]()

    def test_loopback_is_not_remote(self):
        for address in ("127.0.0.1", "127.8.9.10", "::1"):
            with self.subTest(address=address):
                self.assertEqual(self.verdict([address])[0], 0)

    def test_no_tcp_client_is_not_remote(self):
        self.assertEqual(self.verdict([])[0], 0)

    def test_other_addresses_are_remote(self):
        for address in ("10.40.1.15", "fd00::15"):
            with self.subTest(address=address):
                self.assertEqual(self.verdict([address])[0], 1)

    def test_only_remote_sessions_are_counted(self):
        verdict, evidence = self.verdict(["127.0.0.1", "10.40.1.15", "::1", "10.40.2.15", "127.0.0.1"])
        self.assertEqual(verdict, 1)
        self.assertIn("원격 접속한 세션 2개", evidence)


if __name__ == "__main__":
    unittest.main()
