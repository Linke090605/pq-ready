"""数据库规则（supabase/schema.sql）的测试：在一个真的 PostgreSQL 上逐条试行级安全策略。

要本机装了 PostgreSQL（找得到 initdb、pg_ctl、psql）才跑，没装就整个跳过。
测试自己起一个临时数据库，按 Supabase 的样子建好角色和 auth 这一套，再把 schema.sql 跑进去。
"""

import json
import os
import pwd
import shutil
import subprocess
import tempfile
from glob import glob
from pathlib import Path

import pytest

SCHEMA = Path(__file__).parent.parent / "supabase" / "schema.sql"

ALICE = "11111111-1111-1111-1111-111111111111"  # 在名单里
BOB = "22222222-2222-2222-2222-222222222222"  # 在名单里
CAROL = "33333333-3333-3333-3333-333333333333"  # 不在名单里
DAVE = "44444444-4444-4444-4444-444444444444"  # 在名单里，但邮箱没验证过

# Supabase 项目里本来就有的东西：三个角色、auth.users、auth.uid()，
# 还有它那套很宽的默认授权（public 里新建的表和函数，匿名访客和登录用户默认都能用）。
SUPABASE = """
create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;
create schema auth;
create table auth.users (id uuid primary key, email text, email_confirmed_at timestamptz);
create function auth.uid() returns uuid language sql stable as $f$
  select (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid
$f$;
grant usage on schema auth to anon, authenticated, service_role;
grant usage on schema public to anon, authenticated, service_role;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
"""

PEOPLE = f"""
insert into auth.users values
  ('{ALICE}', 'Alice@Example.com', now()), ('{BOB}', 'bob@example.com', now()),
  ('{CAROL}', 'carol@example.com', now()), ('{DAVE}', 'dave@example.com', null);
insert into public.invites (email) values ('alice@example.com'), ('bob@example.com'), ('dave@example.com');
"""


def _find(name):
    """找 PostgreSQL 的程序：先看 PATH，再看几个常见的安装位置。"""
    found = shutil.which(name)
    places = ["/usr/lib/postgresql/*/bin", "/opt/homebrew/opt/postgresql*/bin", "/usr/local/opt/postgresql*/bin", "/Applications/Postgres.app/Contents/Versions/*/bin"]
    for place in ([] if found else places):
        hits = sorted(glob(os.path.join(place, name)))
        if hits:
            return hits[-1]
    return found


class Database:
    def __init__(self, psql, sockdir, port):
        self.base = [psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-h", sockdir, "-p", str(port), "-U", "postgres", "-d", "postgres"]

    def run(self, sql, user=None, role="authenticated"):
        """跑一段 SQL，返回 (输出的各行, 错误码)。user 给了就以这个登录用户的身份跑；role="anon" 是匿名访客。

        做法和 Supabase 的接口一样：切到对应的数据库角色，把登录信息放进 request.jwt.claims。
        每次都在一个事务里跑，跑完提交。
        """
        who = ""
        if user or role == "anon":
            claims = json.dumps({"sub": user, "role": role}) if user else ""
            who = f"set local role {role}; set local \"request.jwt.claims\" = '{claims}';"
        done = subprocess.run(self.base + ["-c", f"begin; {who} {sql}; commit;"], capture_output=True, text=True)
        if done.returncode == 0:
            return [line for line in done.stdout.splitlines() if line], None
        for line in done.stderr.splitlines():
            if line.startswith("ERROR:"):
                return [], line.split()[1].rstrip(":")  # "ERROR:  42501: permission denied ..." → 42501
        raise AssertionError(done.stderr)

    def ok(self, sql, user=None, role="authenticated"):
        rows, error = self.run(sql, user, role)
        assert error is None, f"{sql} → {error}"
        return rows

    def error(self, sql, user=None, role="authenticated"):
        return self.run(sql, user, role)[1]


@pytest.fixture(scope="module")
def db():
    initdb, pg_ctl, psql = _find("initdb"), _find("pg_ctl"), _find("psql")
    if not (initdb and pg_ctl and psql):
        pytest.skip("这台机器没装 PostgreSQL")
    as_postgres = []
    if os.geteuid() == 0:  # PostgreSQL 不肯以 root 身份运行，换成 postgres 这个系统用户
        try:
            pwd.getpwnam("postgres")
        except KeyError:
            pytest.skip("以 root 身份运行，又没有 postgres 这个系统用户")
        as_postgres = ["runuser", "-u", "postgres", "--"]
    home = tempfile.mkdtemp(prefix="pq")  # 路径要短：套接字文件的路径有长度上限
    if as_postgres:
        shutil.chown(home, "postgres")
        os.chmod(home, 0o755)
    data, port = os.path.join(home, "data"), 54329
    quiet = dict(check=True, capture_output=True, cwd=home)
    subprocess.run(as_postgres + [initdb, "-D", data, "-U", "postgres", "-A", "trust", "--no-sync"], **quiet)
    options = f"-c listen_addresses='' -c unix_socket_directories='{home}' -p {port} -c fsync=off"
    subprocess.run(as_postgres + [pg_ctl, "-D", data, "-o", options, "-l", os.path.join(home, "log"), "-w", "start"], **quiet)
    try:
        database = Database(psql, home, port)
        database.ok(SUPABASE)
        schema = SCHEMA.read_text(encoding="utf-8")
        for _ in range(2):  # 跑两遍：这个文件要能重复运行
            done = subprocess.run(database.base, input=schema, capture_output=True, text=True)
            assert done.returncode == 0, done.stderr
        database.ok(PEOPLE)
        yield database
    finally:
        subprocess.run(as_postgres + [pg_ctl, "-D", data, "-m", "immediate", "stop"], capture_output=True, cwd=home)
        shutil.rmtree(home, ignore_errors=True)


@pytest.fixture(autouse=True)
def clean(request):
    """每个测试开始前把域名表清空。"""
    if "db" in request.fixturenames:
        request.getfixturevalue("db").ok("delete from public.domains")


DENIED = "42501"  # 没有权限，或者被行级安全策略拦下
BAD_HOST = "23514"  # 不符合域名格式的约束
DUPLICATE = "23505"
TOO_MANY = "PQ001"


def add(host, owner=None):
    owner = f"'{owner}'" if owner else "default"
    return f"insert into public.domains (user_id, host) values ({owner}, '{host}')"


def test_invited_user_adds_and_sees_only_their_own(db):
    db.ok(add("example.com"), ALICE)
    db.ok(add("bob.example.org"), BOB)
    assert db.ok("select host from public.domains", ALICE) == ["example.com"]
    assert db.ok("select host from public.domains", BOB) == ["bob.example.org"]
    assert db.ok("select user_id from public.domains", ALICE) == [ALICE]  # user_id 默认填的就是自己


def test_same_host_can_belong_to_two_people_but_not_twice_to_one(db):
    db.ok(add("example.com"), ALICE)
    db.ok(add("example.com"), BOB)
    assert db.error(add("example.com"), ALICE) == DUPLICATE


def test_cannot_add_a_row_for_someone_else(db):
    assert db.error(add("example.com", owner=BOB), ALICE) == DENIED
    assert db.ok("select count(*) from public.domains") == ["0"]


def test_cannot_delete_or_change_someone_elses_rows(db):
    db.ok(add("example.com"), BOB)
    db.ok("delete from public.domains", ALICE)  # 不报错，但一行也删不到：别人的行对她根本不可见
    assert db.ok("select count(*) from public.domains") == ["1"]
    assert db.error("update public.domains set host = 'evil.example.com'", ALICE) == DENIED
    assert db.error("update public.domains set host = 'other.example.com'", BOB) == DENIED  # 自己的也不能改，只能删了重加


def test_owner_can_delete(db):
    db.ok(add("example.com"), ALICE)
    db.ok("delete from public.domains where host = 'example.com'", ALICE)
    assert db.ok("select count(*) from public.domains") == ["0"]


def test_people_not_on_the_list_cannot_add(db):
    assert db.ok("select public.is_invited()", CAROL) == ["f"]
    assert db.error(add("example.com"), CAROL) == DENIED
    assert db.ok("select public.is_invited()", ALICE) == ["t"]  # 名单里是小写，账号邮箱是 Alice@Example.com，也算


def test_unverified_email_does_not_count(db):
    assert db.ok("select public.is_invited()", DAVE) == ["f"]
    assert db.error(add("example.com"), DAVE) == DENIED


def test_removed_from_the_list_keeps_read_and_delete(db):
    db.ok(add("example.com"), BOB)
    db.ok("delete from public.invites where email = 'bob@example.com'")
    try:
        assert db.error(add("second.example.com"), BOB) == DENIED
        assert db.ok("select host from public.domains", BOB) == ["example.com"]
        db.ok("delete from public.domains", BOB)
        assert db.ok("select count(*) from public.domains") == ["0"]
    finally:
        db.ok("insert into public.invites (email) values ('bob@example.com')")


def test_invite_list_is_closed_to_users(db):
    for user in (ALICE, CAROL):
        assert db.error("select * from public.invites", user) == DENIED
        assert db.error("insert into public.invites (email) values ('carol@example.com')", user) == DENIED
        assert db.error("delete from public.invites", user) == DENIED
    assert db.ok("select public.is_invited()", CAROL) == ["f"]


def test_anonymous_visitors_get_nothing(db):
    db.ok(add("example.com"), ALICE)
    for sql in ("select * from public.domains", add("example.com", owner=ALICE), "delete from public.domains",
                "select * from public.invites", "select public.is_invited()"):
        assert db.error(sql, role="anon") == DENIED, sql


@pytest.mark.parametrize("host", ["example.com", "www.example.co.uk", "a-b.example.org", "xn--fsq.xn--fiqs8s", "1password.com", "a.b.c.d.example.io"])
def test_good_hosts_are_accepted(db, host):
    db.ok(add(host), ALICE)


@pytest.mark.parametrize("host", [
    "Example.com", "localhost", "example", "192.168.1.1", "10.0.0.1", "https://example.com", "example.com/path", "example.com:8443",
    "example.com.", ".example.com", "-bad.example.com", "bad-.example.com", "a..example.com", "exa mple.com", "example.c",
    "printer.local", "db.internal", "router.lan", "x.home.arpa", "server.corp", "", "a" * 64 + ".com", ".".join(["a" * 60] * 5) + ".com",
])
def test_bad_hosts_are_rejected(db, host):
    assert db.error(add(host), ALICE) == BAD_HOST


def test_at_most_twenty_per_account(db):
    db.ok("; ".join(add(f"site{i}.example.com") for i in range(20)), ALICE)
    assert db.error(add("one-too-many.example.com"), ALICE) == TOO_MANY
    db.ok(add("bob.example.com"), BOB)  # 别人不受影响
    db.ok("delete from public.domains where host = 'site0.example.com'", ALICE)
    db.ok(add("fits-again.example.com"), ALICE)  # 删掉一个就又能加


def test_deleting_the_account_deletes_its_domains(db):
    eve = "55555555-5555-5555-5555-555555555555"
    db.ok(f"insert into auth.users values ('{eve}', 'eve@example.com', now()); insert into public.invites (email) values ('eve@example.com')")
    db.ok(add("example.com"), eve)
    db.ok(f"delete from auth.users where id = '{eve}'; delete from public.invites where email = 'eve@example.com'")
    assert db.ok("select count(*) from public.domains") == ["0"]


def test_invite_emails_are_stored_lowercase(db):
    assert db.error("insert into public.invites (email) values ('Mixed@Example.com')") == BAD_HOST  # 同一种错：不符合约束
    assert db.error("insert into public.invites (email) values ('not-an-email')") == BAD_HOST
