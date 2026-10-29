"""`protego-cps roles`: applying roles.sql and managing service login roles (issue #51)."""

import os
import stat

import psycopg2
import pytest

from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.storage import roles
from protego_cps.storage.postgres import PostgresStorage

# Parsing and password files


def test_parse_login():
    spec = roles.parse_login("protego_detector=detect:/run/secrets/detector")
    assert spec == roles.LoginSpec("protego_detector", "protego_detect", "/run/secrets/detector")
    assert roles.parse_login("m=migrate:C:/x").password_file == "C:/x"


@pytest.mark.parametrize(
    "text",
    [
        "protego_detector",
        "protego_detector=detect",
        "protego_detector=detect:",
        "=detect:/x",
        "Detector=detect:/x",
        "a-b=detect:/x",
        "protego_detect=detect:/x",
        "x=admin:/x",
        "x" * 64 + "=detect:/x",
    ],
)
def test_parse_login_rejects(text):
    with pytest.raises(ConfigError, match="--login"):
        roles.parse_login(text)


def test_missing_password_is_created_once_with_mode_0600(tmp_path):
    path = tmp_path / "password"
    with pytest.raises(ConfigError, match="--create-passwords"):
        roles.read_password(str(path), create=False)
    password = roles.read_password(str(path), create=True)
    assert len(password) >= 40
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    # Never overwritten: the same password comes back.
    assert roles.read_password(str(path), create=True) == password
    assert path.read_text() == password + "\n"


@pytest.mark.parametrize(
    ("content", "message"),
    [(b"short\n", "at least 16"), (b"\xff" * 20, "UTF-8"), (b"x" * 1025, "larger than")],
)
def test_bad_password_files_are_refused(tmp_path, content, message):
    path = tmp_path / "password"
    path.write_bytes(content)
    with pytest.raises(ConfigError, match=message):
        roles.read_password(str(path), create=True)


def test_login_never_shows_its_password():
    login = roles.Login("protego_detector", "protego_detect", "a-secret-password-value")
    assert "a-secret-password-value" not in repr(login)
    assert "a-secret-password-value" not in str(login)


# The command


@pytest.mark.usefixtures("restore_root_logging")
def test_roles_print(capsys):
    assert main.main(["roles", "--print"]) == 0
    assert capsys.readouterr().out == roles.roles_sql()
    assert "GRANT SELECT, INSERT, UPDATE ON cps_data.anomalies" in roles.roles_sql()


@pytest.mark.usefixtures("restore_root_logging")
def test_roles_needs_postgresql(capsys):
    assert main.main(["roles"]) == 2
    assert "needs PostgreSQL" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_roles_refuses_a_login_named_twice(monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(main.DATABASE, "mock", False)
    login = f"x=detect:{tmp_path / 'p'}"
    assert main.main(["roles", "--login", login, "--login", login]) == 2
    assert "more than once" in capsys.readouterr().err


# PostgreSQL


def _admin():
    from test_database_roles import _admin as admin

    return admin()


def _connect(database, user=None, password=None):
    return psycopg2.connect(
        host=database["host"],
        port=database["port"],
        user=user or database["user"],
        password=password or database["password"],
        dbname=database["db_name"],
    )


def _query(database, statement, params=None):
    conn = _connect(database)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(statement, params)
            return cur.fetchall() if cur.description else None
    finally:
        conn.close()


NAMES = ("protego_test_cli_detector", "protego_test_cli_extra")


@pytest.fixture
def owner():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    from test_database_roles import _drop_test_roles

    database = _admin()
    _drop_test_roles(database)
    store = PostgresStorage(database)
    store.migrate()
    yield database, store
    store.close()
    for name in NAMES:
        _query(database, f"DROP ROLE IF EXISTS {name}")
    _drop_test_roles(database)


def _memberships(database, name):
    rows = _query(
        database,
        "SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
        "JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = %s",
        [name],
    )
    return sorted(row[0] for row in rows)


@pytest.mark.integration
def test_logins_get_a_hashed_password_and_exactly_one_group(owner):
    database, store = owner
    name, password = NAMES[0], "first-password-of-the-detector"
    store.apply_roles([roles.Login(name, "protego_detect", password)])
    assert _memberships(database, name) == ["protego_detect"]
    # Only the SCRAM hash reached the server.
    (stored,) = _query(database, "SELECT rolpassword FROM pg_authid WHERE rolname = %s", [name])[0]
    assert stored.startswith("SCRAM-SHA-256$") and password not in stored
    conn = _connect(database, name, password)
    with conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM cps_data.sensor_data")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute("INSERT INTO cps_data.sensor_data (timestamp) VALUES (now())")
    conn.close()


@pytest.mark.integration
def test_reapplying_rotates_the_password_and_moves_the_group(owner):
    database, store = owner
    name = NAMES[0]
    store.apply_roles([roles.Login(name, "protego_detect", "first-password-of-the-detector")])
    store.apply_roles([roles.Login(name, "protego_train", "second-password-of-the-detector")])
    assert _memberships(database, name) == ["protego_train"]
    with pytest.raises(psycopg2.OperationalError):
        _connect(database, name, "first-password-of-the-detector")
    _connect(database, name, "second-password-of-the-detector").close()


@pytest.mark.integration
def test_an_existing_role_loses_extra_powers_and_memberships(owner):
    database, store = owner
    name = NAMES[1]
    _query(database, f"CREATE ROLE {name} LOGIN SUPERUSER CREATEROLE CREATEDB PASSWORD 'x'")
    store.apply_roles()
    _query(database, f"GRANT protego_prune, pg_read_all_data TO {name}")
    store.apply_roles([roles.Login(name, "protego_ingest", "the-ingester-password-1")])
    (row,) = _query(
        database,
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolcanlogin FROM pg_roles WHERE rolname = %s",
        [name],
    )
    assert row == (False, False, False, True)
    assert _memberships(database, name) == ["protego_ingest"]


@pytest.mark.integration
def test_privileges_granted_to_a_login_directly_are_revoked(owner):
    database, store = owner
    name = NAMES[0]
    store.apply_roles([roles.Login(name, "protego_detect", "first-password-of-the-detector")])
    _query(database, f"GRANT INSERT, DELETE ON cps_data.sensor_data TO {name}")
    _query(database, f"GRANT CREATE ON SCHEMA cps_data TO {name}")
    store.apply_roles([roles.Login(name, "protego_detect", "first-password-of-the-detector")])
    conn = _connect(database, name, "first-password-of-the-detector")
    for statement in (
        "INSERT INTO cps_data.sensor_data (timestamp) VALUES (now())",
        "DELETE FROM cps_data.sensor_data",
        "CREATE TABLE cps_data.extra (x int)",
    ):
        with conn, conn.cursor() as cur, pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(statement)
    conn.close()


@pytest.mark.integration
def test_a_migrate_login_acts_as_the_group(owner):
    database, store = owner
    name = NAMES[1]
    store.apply_roles([roles.Login(name, "protego_migrate", "the-migrator-password-1")])
    (settings,) = _query(
        database,
        "SELECT s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
        "WHERE r.rolname = %s",
        [name],
    )[0]
    assert settings == ["role=protego_migrate"]
    # Moved to another service, the setting goes.
    store.apply_roles([roles.Login(name, "protego_train", "the-migrator-password-1")])
    assert not _query(
        database,
        "SELECT 1 FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
        "WHERE r.rolname = %s",
        [name],
    )


@pytest.mark.integration
def test_the_applying_role_cannot_be_managed(owner):
    database, store = owner
    with pytest.raises(ValueError, match="applying the roles"):
        store.apply_roles([roles.Login(database["user"], "protego_detect", "x" * 20)])
