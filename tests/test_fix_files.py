"""D-14 파일 권한 계획(fix_pg.plan_files)과 mode 백업·복구(fix_state)를 임시 디렉터리에서 확인한다 (DB·root 없음)."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location("files_" + name, str(ROOT / "fix" / (name + ".py")))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fix_pg = load("fix_pg")
fix_state = fix_pg.fix_state
ME = os.getuid()


def mode(path):
    return stat.S_IMODE(os.lstat(str(path)).st_mode)


class Cluster:
    """data_directory, 설정 파일, 로그, 홈의 .psql_history를 임시 디렉터리에 만든다."""

    def __init__(self, base):
        self.base = Path(os.path.realpath(base))
        self.data = self.base / "data"
        self.home = self.base / "home"
        (self.data / "log").mkdir(parents=True)
        self.home.mkdir()
        os.chmod(str(self.data), 0o750)
        self.files = {}
        for name in ("postgresql.conf", "pg_hba.conf", "pg_ident.conf", "postgresql.auto.conf", "log/a.log"):
            path = self.data / name
            path.write_text("x\n")
            os.chmod(str(path), 0o644)
            self.files[name] = path
        self.history = self.home / ".psql_history"
        self.history.write_text("SELECT 1;\n")
        os.chmod(str(self.history), 0o644)

    def info(self, **changes):
        info = {"config": str(self.files["postgresql.conf"]), "hba": str(self.files["pg_hba.conf"]),
                "ident": str(self.files["pg_ident.conf"]),
                "included": [str(self.files["postgresql.conf"]), str(self.files["postgresql.auto.conf"])],
                "config_error": False, "data": str(self.data), "log_dir": "log", "collector": "on"}
        info.update(changes)
        return info

    def plan(self, postgres_uid=ME, **changes):
        rows = fix_pg.plan_files(self.info(**changes), postgres_uid, str(self.home))
        return {row["path"]: row for row in rows}


class PlanFilesTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.cluster = Cluster(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def test_masks_only_reduce_bits(self):
        rows = self.cluster.plan()
        c = self.cluster
        self.assertEqual((rows[str(c.data)]["status"], rows[str(c.data)]["new_mode"]), ("change", 0o700))
        for name in ("postgresql.conf", "pg_hba.conf", "pg_ident.conf", "postgresql.auto.conf", "log/a.log"):
            row = rows[str(c.files[name])]
            self.assertEqual((row["status"], row["new_mode"], row["uid"]), ("change", 0o640, ME), name)
        self.assertEqual(rows[str(c.history)]["new_mode"], 0o600)
        os.chmod(str(c.files["pg_hba.conf"]), 0o600)
        row = self.cluster.plan()[str(c.files["pg_hba.conf"])]
        self.assertEqual((row["status"], row["new_mode"]), ("ok", 0o600))

    def test_setuid_and_sticky_bits_are_removed(self):
        os.chmod(str(self.cluster.files["pg_hba.conf"]), 0o4664)
        self.assertEqual(self.cluster.plan()[str(self.cluster.files["pg_hba.conf"])]["new_mode"], 0o640)

    def test_foreign_owner_is_left_for_manual_action(self):
        rows = self.cluster.plan(postgres_uid=ME + 4242 if ME else 4242)
        if ME == 0:
            self.skipTest("root로 실행하면 임시 파일 소유자가 root라 허용 소유자가 됩니다.")
        row = rows[str(self.cluster.files["pg_hba.conf"])]
        self.assertEqual(row["status"], "manual")
        self.assertIn("소유자 UID", row["reason"])
        self.assertIsNone(row["new_mode"])

    def test_symlink_is_not_touched(self):
        target = self.cluster.base / "outside.conf"
        target.write_text("x\n")
        link = self.cluster.data / "linked.conf"
        link.symlink_to(target)
        rows = self.cluster.plan(included=[str(link)])
        self.assertEqual(rows[str(link)]["status"], "manual")
        self.assertIn("심볼릭 링크", rows[str(link)]["reason"])

    def test_hardlinked_file_is_not_touched(self):
        os.link(str(self.cluster.files["pg_ident.conf"]), str(self.cluster.data / "copy.conf"))
        row = self.cluster.plan()[str(self.cluster.files["pg_ident.conf"])]
        self.assertEqual(row["status"], "manual")
        self.assertIn("하드링크가 2개", row["reason"])

    def test_paths_outside_data_directory_are_not_touched(self):
        outside = self.cluster.base / "etc" / "postgresql.conf"
        outside.parent.mkdir()
        outside.write_text("x\n")
        rows = self.cluster.plan(config=str(outside))
        self.assertEqual(rows[str(outside)]["status"], "manual")
        self.assertIn("data_directory 밖", rows[str(outside)]["reason"])
        dotted = str(self.cluster.data) + "/../etc/postgresql.conf"
        row = self.cluster.plan(hba=dotted)[dotted]
        self.assertEqual(row["status"], "manual")

    def test_parent_symlink_is_not_followed(self):
        (self.cluster.base / "conf").mkdir()
        real = self.cluster.base / "conf" / "pg_hba.conf"
        real.write_text("x\n")
        (self.cluster.data / "confdir").symlink_to(self.cluster.base / "conf")
        path = str(self.cluster.data / "confdir" / "pg_hba.conf")
        self.assertIn("상위 경로", self.cluster.plan(hba=path)[path]["reason"])

    def test_history_outside_data_directory_is_allowed(self):
        self.assertEqual(self.cluster.plan()[str(self.cluster.history)]["status"], "change")
        self.cluster.history.unlink()
        self.assertNotIn(str(self.cluster.history), self.cluster.plan())

    def test_log_directory_rules(self):
        c = self.cluster
        self.assertNotIn(str(c.files["log/a.log"]), c.plan(collector="off"))
        (c.data / "log" / "link.log").symlink_to(c.base / "nowhere.log")
        self.assertEqual(c.plan()[str(c.data / "log" / "link.log")]["status"], "manual")
        outside = c.base / "varlog"
        outside.mkdir()
        rows = c.plan(log_dir=str(outside))
        self.assertEqual(rows[str(outside)]["status"], "manual")

    def test_missing_file_is_reported(self):
        self.cluster.files["pg_ident.conf"].unlink()
        self.assertEqual(self.cluster.plan()[str(self.cluster.files["pg_ident.conf"])]["status"], "missing")

    def test_duplicate_paths_are_planned_once(self):
        rows = fix_pg.plan_files(self.cluster.info(), ME, str(self.cluster.home))
        paths = [row["path"] for row in rows]
        self.assertEqual(len(paths), len(set(paths)))

    def test_file_line_columns(self):
        row = self.cluster.plan()[str(self.cluster.files["pg_hba.conf"])]
        self.assertEqual(fix_pg.file_line(row).split("\t"),
                         ["change", "file", str(self.cluster.files["pg_hba.conf"]), str(ME), "0644", "0640", "-"])
        bad = fix_pg.file_row(Path("/tmp/a\tb"), "file", 0o640, {ME})
        self.assertEqual(bad["status"], "manual")
        self.assertEqual(len(fix_pg.file_line(bad).split("\t")), 7)


class ModeBackupTest(unittest.TestCase):
    """권한만 기록하는 mode 백업은 계속 기록되는 파일도 복구할 수 있어야 한다."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.base = Path(os.path.realpath(self.directory.name))
        self.log = self.base / "a.log"
        self.log.write_text("one\n")
        os.chmod(str(self.log), 0o644)

    def tearDown(self):
        self.directory.cleanup()

    def entry(self, path):
        entry = {"path": str(path), "payload": "mode-0", "metadata_only": True, "ignore_content": True}
        entry["before"] = fix_state.entry_fingerprint(path, entry)
        return entry

    def test_content_changes_do_not_change_mode_fingerprint(self):
        entry = self.entry(self.log)
        with self.log.open("a") as stream:
            stream.write("two\n")
        self.assertEqual(fix_state.entry_fingerprint(self.log, entry), entry["before"])
        os.chmod(str(self.log), 0o640)
        self.assertNotEqual(fix_state.entry_fingerprint(self.log, entry), entry["before"])

    def test_content_fingerprint_still_detects_changes_for_other_kinds(self):
        entry = {"path": str(self.log), "payload": "m", "metadata_only": True}
        before = fix_state.entry_fingerprint(self.log, entry)
        with self.log.open("a") as stream:
            stream.write("two\n")
        self.assertNotEqual(fix_state.entry_fingerprint(self.log, entry), before)

    def test_restore_returns_mode_after_log_grew(self):
        entry = self.entry(self.log)
        os.chmod(str(self.log), 0o640)
        with self.log.open("a") as stream:
            stream.write("two\n")
        fix_state.restore(self.base, [entry])
        self.assertEqual(mode(self.log), 0o644)
        self.assertEqual(self.log.read_text(), "one\ntwo\n")

    def test_restore_refuses_replaced_file(self):
        entry = self.entry(self.log)
        # 원래 파일이 남아 있는 동안 새 파일을 만들어 inode 번호가 재사용되지 않게 한다(Patroni의 파일 재생성과 같음).
        replacement = self.base / "a.log.new"
        replacement.write_text("new\n")
        os.chmod(str(replacement), 0o640)
        os.replace(str(replacement), str(self.log))
        with self.assertRaises(ValueError):
            fix_state.restore(self.base, [entry])

    def test_directory_mode_restore(self):
        data = self.base / "data"
        data.mkdir()
        os.chmod(str(data), 0o750)
        entry = self.entry(data)
        os.chmod(str(data), 0o700)
        fix_state.restore(self.base, [entry])
        self.assertEqual(mode(data), 0o750)

    def test_hardlinked_file_cannot_be_backed_up(self):
        os.link(str(self.log), str(self.base / "b.log"))
        with self.assertRaises(ValueError):
            self.entry(self.log)


class FileRollbackNodeTest(unittest.TestCase):
    """파일 권한 백업은 다른 노드에서 롤백할 수 없다."""

    def test_other_host_is_refused_for_file_records(self):
        test_pg = load("fix_pg")

        class Db:
            def node(self):
                return {"role": "primary", "system_identifier": "7000"}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            test_pg.fix_state.save(root, {"contract_version": 2, "code": "D-14", "state": "applied",
                                          "files": [{"path": "/x"}],
                                          "pg": {"node": {"hostname": "db-a", "machine_id": None,
                                                          "role": "primary", "system_identifier": "7000"},
                                                 "settings": [], "roles": []}})
            with self.assertRaisesRegex(test_pg.FixError, "백업한 노드"):
                test_pg.validate(root, "D-14", Db(), {"hostname": "db-b", "machine_id": None})
            test_pg.validate(root, "D-14", Db(), {"hostname": "db-a", "machine_id": None})


if __name__ == "__main__":
    unittest.main()
