# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ADMIT = os.path.join(HERE, "..", "m2play-admit")
SCHEMAS = os.path.join(HERE, "..", "schemas")
TIERU = os.path.join(SCHEMAS, "tieru-2.2.16.sql.txt")
STACKCTL = os.path.join(HERE, "..", "..", "..", "m2native", "server-native", "stack", "stackctl")
GUEST_PW = "Zq7Kx2mPw9RtYb"
HASH = "*" + hashlib.sha1(hashlib.sha1(GUEST_PW.encode()).digest()).hexdigest().upper()

FAKE_RUNNER = """#!/bin/sh
# stands in for the SQL runner: records its arguments and the SQL, answers like a database
echo "ARGS $*" >> "$FAKE_LOG"
cat >> "$FAKE_LOG"
echo "-----" >> "$FAKE_LOG"
[ -n "$FAKE_FAIL" ] && exit 3
echo "${FAKE_ANSWER:-1}"
exit 0
"""


FAKE_RUNNER_PY = """import os, sys
with open(os.environ["FAKE_LOG"], "ab") as log:
    log.write(("ARGS " + " ".join(sys.argv[1:]) + "\\n").encode())
    log.write(sys.stdin.buffer.read())
    log.write(b"-----\\n")
if os.environ.get("FAKE_FAIL"):
    sys.exit(3)
print(os.environ.get("FAKE_ANSWER", "1"))
"""
WINDOWS = os.name == "nt"


class AdmitTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.runner = self.fake("runner.sh")
        self.log = os.path.join(self.dir, "sql.log")
        self.guests = os.path.join(self.dir, "guests.txt")

    def fake(self, name, folder=None):
        folder = folder or self.dir
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, name)
        if WINDOWS:   # no #! lines: a Python script behind a .cmd wrapper stands in for the shell script
            with open(path + ".py", "w") as f:
                f.write(FAKE_RUNNER_PY)
            path += ".cmd"
            with open(path, "w") as f:
                f.write('@"%s" "%s.py" %%*\r\n' % (sys.executable, path[:-4]))
            return path
        with open(path, "w") as f:
            f.write(FAKE_RUNNER)
        os.chmod(path, 0o755)
        return path

    def run_admit(self, *args, stdin="", env=None, schema=TIERU):
        e = dict(os.environ, FAKE_LOG=self.log, **(env or {}))
        cmd = [sys.executable, ADMIT, "--via", "cmd:" + ('"%s"' % self.runner if WINDOWS else self.runner), "--schema", schema, "--guests", self.guests, *args]
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=e, timeout=60)

    def guest_list(self):
        with open(self.guests) as f:
            return f.read()

    def logged(self):
        try:
            with open(self.log) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def test_admit_creates_then_renews(self):
        r = self.run_admit("admit", "oabc1234", stdin=GUEST_PW + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        sql = self.logged()
        self.assertIn("INSERT INTO account.account", sql)
        self.assertIn("'oabc1234'", sql)
        self.assertIn(HASH, sql)
        self.assertEqual(self.guest_list(), "oabc1234\n")
        if not WINDOWS:
            self.assertEqual(stat.S_IMODE(os.stat(self.guests).st_mode), 0o600)
        open(self.log, "w").close()
        r = self.run_admit("admit", "oabc1234", stdin=GUEST_PW + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        sql = self.logged()
        self.assertIn("UPDATE account.account SET `password`", sql)
        self.assertNotIn("INSERT", sql)
        self.assertEqual(self.guest_list(), "oabc1234\n")

    def test_password_is_neither_in_argv_nor_in_sql_nor_in_output(self):
        r = self.run_admit("admit", "oabc1234", stdin=GUEST_PW + "\n")
        self.assertEqual(r.returncode, 0)
        for text in (self.logged(), r.stdout, r.stderr):
            self.assertNotIn(GUEST_PW, text)
        bad = self.run_admit("admit", "oabc9999", stdin=GUEST_PW + "\n", env={"FAKE_FAIL": "1"})
        self.assertEqual(bad.returncode, 1)
        self.assertNotIn(GUEST_PW, bad.stdout + bad.stderr)
        self.assertNotIn(HASH, bad.stdout + bad.stderr)

    def test_revoke_blocks_only_our_guests(self):
        self.run_admit("admit", "oabc1234", stdin=GUEST_PW + "\n")
        open(self.log, "w").close()
        self.assertEqual(self.run_admit("revoke", "oother99").returncode, 0)
        self.assertEqual(self.logged(), "")      # not ours: nothing sent
        self.assertEqual(self.run_admit("revoke", "oabc1234").returncode, 0)
        self.assertIn("SET status = 'BLOCK' WHERE login = 'oabc1234'", self.logged())

    def test_taken_login_fails_and_is_not_listed(self):
        r = self.run_admit("admit", "oabc1234", stdin=GUEST_PW + "\n", env={"FAKE_ANSWER": "0"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("login taken", r.stderr)
        self.assertFalse(os.path.exists(self.guests))

    def test_bad_names_and_passwords_reach_no_database(self):
        for login in ("", "abc1234", "oAbc", "o", "o'; DROP TABLE x;--", "oabc 123", "o" + "a" * 15, "../etc"):
            with self.subTest(login=login):
                self.assertNotEqual(self.run_admit("admit", login, stdin=GUEST_PW + "\n").returncode, 0)
                self.assertNotEqual(self.run_admit("revoke", login).returncode, 0)
        for pw in ("", "short", "has space 1234", "quo'te12345", "x" * 65):
            with self.subTest(password=pw):
                self.assertEqual(self.run_admit("admit", "oabc1234", stdin=pw + "\n").returncode, 1)
        self.assertEqual(self.logged(), "")

    def test_usage_and_schema_errors(self):
        self.assertEqual(self.run_admit("frobnicate", "oabc1234").returncode, 2)
        bad = os.path.join(self.dir, "bad.sql")
        with open(bad, "w") as f:
            f.write("-- @create\nSELECT '{{nope}}';\n-- @renew\nSELECT 1;\n-- @revoke\nSELECT 1;\n")
        r = self.run_admit("admit", "oabc1234", stdin=GUEST_PW, schema=bad)
        self.assertEqual(r.returncode, 1)
        self.assertIn("unknown placeholder {{nope}}", r.stderr)

    def test_environment_replaces_arguments_and_generic_schema_works(self):
        env = dict(os.environ, FAKE_LOG=self.log, M2PLAY_ADMIT_VIA="cmd:" + ('"%s"' % self.runner if WINDOWS else self.runner),
                   M2PLAY_ADMIT_SCHEMA=os.path.join(SCHEMAS, "generic-example.sql.txt"), M2PLAY_ADMIT_GUESTS=self.guests)
        r = subprocess.run([sys.executable, ADMIT, "admit", "oabc1234"], input=GUEST_PW, capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("INSERT INTO mygame.users", self.logged())
        self.assertIn(hashlib.sha256(GUEST_PW.encode()).hexdigest(), self.logged())

    def test_stackctl_and_docker_runners_get_the_sql_on_stdin_only(self):
        env = dict(os.environ, FAKE_LOG=self.log, M2PLAY_STACKCTL=self.fake("stackctl"))
        base = [sys.executable, ADMIT, "--schema", TIERU, "--guests", self.guests]
        r = subprocess.run(base + ["--via", "stackctl:/x/stack.toml", "admit", "oabc1234"], input=GUEST_PW, capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ARGS -c /x/stack.toml db sql", self.logged())
        if WINDOWS:   # a docker stand-in needs to be found by name on PATH: only .exe files are, so this part runs on POSIX only
            return
        self.fake("docker", os.path.join(self.dir, "bin"))
        env["PATH"] = os.path.join(self.dir, "bin") + os.pathsep + env["PATH"]
        r = subprocess.run(base + ["--via", "docker:db-1", "revoke", "oabc1234"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ARGS exec -i db-1 sh -c", self.logged())
        r = subprocess.run(base + ["--via", "docker:bad name;", "revoke", "oabc1234"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(GUEST_PW, self.logged())


def mariadb_basedir():
    d = os.environ.get("M2NATIVE_MARIADB_BASEDIR", "")
    return d if d and os.path.isfile(os.path.join(d, "bin", "mariadbd")) else ""


@unittest.skipUnless(mariadb_basedir() and os.path.isfile(STACKCTL), "no MariaDB (set M2NATIVE_MARIADB_BASEDIR) or no stackctl")
class RealDatabaseTests(unittest.TestCase):
    """A throwaway private MariaDB made by stackctl in a temp folder; never a shared stack."""

    def test_guest_lifecycle_through_stackctl(self):
        d = tempfile.mkdtemp()
        toml = os.path.join(d, "stack.toml")
        with open(toml, "w") as f:
            f.write('[stack]\nname = "admittest"\ndir = "%s"\n[database]\nenabled = true\nport = 23417\n'
                    'options = ["innodb_buffer_pool_size=64M", "innodb_log_file_size=16M"]\n' % os.path.join(d, "state"))
        env = dict(os.environ, M2PLAY_STACKCTL=STACKCTL, M2NATIVE_MARIADB_BASEDIR=mariadb_basedir())

        def stackctl(*a, stdin=""):
            return subprocess.run([sys.executable, STACKCTL, "-c", toml, *a], input=stdin, capture_output=True, text=True, env=env, timeout=180)

        def admit(*a, stdin=""):
            return subprocess.run([sys.executable, ADMIT, "--via", "stackctl:" + toml, "--schema", TIERU,
                                   "--guests", os.path.join(d, "guests.txt"), *a], input=stdin, capture_output=True, text=True, env=env, timeout=60)

        def rows(q):
            return stackctl("db", "sql", stdin=q).stdout.strip()
        try:
            started = stackctl("start")
            self.assertEqual(started.returncode, 0, started.stderr)
            ddl = ("CREATE DATABASE account; CREATE TABLE account.account (login VARCHAR(30) PRIMARY KEY, password VARCHAR(45), "
                   "social_id VARCHAR(7), status VARCHAR(8) DEFAULT 'OK'); INSERT INTO account.account VALUES ('oplayer1', 'x', '0', 'OK');")
            self.assertEqual(stackctl("db", "sql", stdin=ddl).returncode, 0)
            self.assertEqual(admit("admit", "oguest01", stdin=GUEST_PW + "\n").returncode, 0)
            self.assertEqual(rows("SELECT password, status FROM account.account WHERE login='oguest01'"), HASH + "\tOK")
            self.assertEqual(admit("admit", "oplayer1", stdin=GUEST_PW + "\n").returncode, 1)   # a player's login is taken
            self.assertEqual(rows("SELECT password FROM account.account WHERE login='oplayer1'"), "x")
            self.assertEqual(admit("revoke", "oguest01").returncode, 0)
            self.assertEqual(rows("SELECT status FROM account.account WHERE login='oguest01'"), "BLOCK")
            self.assertEqual(admit("revoke", "oplayer1").returncode, 0)
            self.assertEqual(rows("SELECT status FROM account.account WHERE login='oplayer1'"), "OK")
            self.assertEqual(admit("admit", "oguest01", stdin="Another1Pass\n").returncode, 0)   # renew unlocks
            self.assertEqual(rows("SELECT status FROM account.account WHERE login='oguest01'"), "OK")
        finally:
            stackctl("stop")
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
