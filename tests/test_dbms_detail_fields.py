"""No live database or service required."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch, Mock

CHECK = Path(__file__).resolve().parents[1] / "check"


def run_check(code, policy=None, **overrides):
    source = (CHECK / (code + ".sh")).read_text(encoding="utf8")
    script = source.split("<<'PY'\n", 1)[1].split("sys.exit(report())")[0]
    env = {}
    exec(compile(script, code, "exec"), env)
    env.update(overrides)
    buf = io.StringIO()
    with patch.dict(os.environ, ALBATROSS_CCE_BASELINE=json.dumps({code: policy or {}})), contextlib.redirect_stdout(buf):
        rc = env['report']()
    return rc, json.loads(buf.getvalue())


class DetailTests(unittest.TestCase):
    def verify(self, pair, status):
        rc, item = pair
        self.assertEqual(item['status'], status)
        self.assertEqual(rc, {'pass':0,'fail':1,'unknown':2,'not_applicable':0}[status])
        self.assertTrue(item['verdict_reason'])
        self.assertTrue(item['observations'])
        for row in item['observations']:
            self.assertTrue({'target','current','expected','note','ok','decisive'} <= set(row))
        snip = item['fix_snippet']
        if status in ('pass','not_applicable'):
            self.assertIsNone(snip)
        else:
            self.assertIsNotNone(snip)
            self.assertTrue(snip["title"])
            self.assertIn(snip["language"], ("shell", "ini", "sql"))
            self.assertTrue(2 <= len(snip["lines"]) <= 20)
            self.assertTrue(all(len(line) <= 200 and not line.splitlines()[1:] for line in snip["lines"]))
            self.assertTrue(all(x.startswith(('#','--')) for x in snip['lines']))

    def test_common(self):
        for n in (5,9,17,12,15,16,18,19,23,24):
            code = 'D-%02d' % n
            manual = n in (5,9,17)
            name = 'manual_check.py' if manual else 'not_applicable.py'
            p = subprocess.run([sys.executable,str(CHECK/name),code,'title','reason'],stdout=subprocess.PIPE,
                               env=dict(os.environ, PYTHONIOENCODING='utf-8'))
            self.verify((p.returncode,json.loads(p.stdout)), 'unknown' if manual else 'not_applicable')

    def test_process(self):
        for uid,expected in [(0,'fail'),(100,'pass')]:
            files = [io.StringIO("91\n"),io.StringIO("Uid: "+" ".join([str(uid)]*4)+"\n")]
            self.verify(run_check('D-07',command=Mock(side_effect=['postgresql.service active','/example']),open=Mock(side_effect=files)),expected)
        self.verify(run_check('D-07',command=Mock(return_value='')), 'unknown')

    def test_odbc(self):
        for result,status in [(1,'pass'),(0,'unknown'),(3,'unknown'),(OSError(),'unknown')]:
            fake = Mock()
            if isinstance(result,Exception):
                fake.side_effect=result
            else:
                fake.return_value=subprocess.CompletedProcess([],result,'demo','')
            with patch('shutil.which',return_value='example'),patch('subprocess.run',fake):
                self.verify(run_check('D-13'),status)

    def test_grants(self):
        for policy,status in [({},'unknown'),({'allowed_grant_roles':[]},'fail'),({'allowed_grant_roles':['demo']},'pass')]:
            self.verify(run_check('D-21',policy,query=Mock(side_effect=[['db'],['demo']])),status)

    def test_settings(self):
        self.verify(run_check('D-22'),'unknown')
        for value,status in [('1s','pass'),('2s','fail')]:
            self.verify(run_check('D-22',{'required_settings':{'statement_timeout':'1s'}},query=lambda sql:{'statement_timeout':value}),status)


if __name__ == '__main__':
    unittest.main()
