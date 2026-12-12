"""Security tests for the AppWorld environment server.

These tests fail while a client of /initialize can turn off the syntax and
runtime safety checks, and while the server listens on every interface.
They pass once every execute path keeps both checks on and the default
listener is loopback.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from appworld.apps import get_all_apps
from appworld.collections.api_docs import ApiDocCollection
from appworld.common.constants import DB_VERSION, PASSWORD, SALT
from appworld.common.crypto import unpack_bundle
from appworld.common.path_store import path_store


RAN = "COMMAND_RAN"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _ensure_apps_unpacked() -> None:
    admin_models = REPO_ROOT / "src" / "appworld" / "apps" / "admin" / "models.py"
    if admin_models.exists():
        return
    bundle = REPO_ROOT / "src" / "appworld" / ".source" / "apps.bundle"
    unpack_bundle(
        bundle_file_path=str(bundle),
        base_directory=str(REPO_ROOT / "src" / "appworld"),
        password=PASSWORD,
        salt=SALT,
    )


def _os_system_code(marker: Path) -> str:
    command = f"touch {marker}"
    return f"import os\nos.system({command!r})\nprint({RAN!r})\n"


def _import_os_code(marker: Path) -> str:
    command = f"touch {marker}"
    return f"__import__('os').system({command!r})\nprint({RAN!r})\n"


def _ctypes_code(marker: Path) -> str:
    command = f"touch {marker}"
    return (
        "import ctypes\n"
        f"ctypes.CDLL(None).system({command.encode()!r})\n"
        f"print({RAN!r})\n"
    )


def _assert_command_did_not_run(response, marker: Path) -> None:
    assert not marker.exists(), f"submitted code created {marker}"
    assert RAN not in response.text


def _write_task(root: Path, task_id: str) -> None:
    task_dir = root / "data" / "tasks" / task_id
    (task_dir / "dbs").mkdir(parents=True, exist_ok=True)
    specs = {
        "instruction": "security test task",
        "supervisor": {
            "first_name": "Ada",
            "last_name": "Lovelace",
            "email": "ada@example.com",
            "phone_number": "1234567890",
            "birthday": "1990-01-01",
            "account_passwords": {},
            "addresses": {},
            "payment_cards": {},
        },
        "datetime": "2023-05-18T12:00:00",
        "db_version": DB_VERSION,
    }
    from appworld.common.io import write_json

    write_json(specs, str(task_dir / "specs.json"), silent=True)


def _initialize(client: TestClient, task_id: str, **safety: bool) -> None:
    payload = {
        "task_id": task_id,
        "load_ground_truth": False,
        "timeout_seconds": None,
        "show_api_response_schemas": False,
        "gc_threshold": None,
        "raise_on_unsafe_syntax": safety.get("raise_on_unsafe_syntax", True),
        "raise_on_unsafe_execution": safety.get("raise_on_unsafe_execution", True),
    }
    response = client.post("/initialize", json=payload)
    assert response.status_code == 200, response.text


@pytest.fixture(scope="module")
def environment_client(tmp_path_factory: pytest.TempPathFactory):
    _ensure_apps_unpacked()
    root = tmp_path_factory.mktemp("appworld-root")
    os.environ["APPWORLD_ROOT"] = str(root)
    path_store.update_root(str(root))
    _write_task(root, "sec0001_1")
    _write_task(root, "sec0002_1")
    ApiDocCollection.build.cache_clear()
    ApiDocCollection.load.cache_clear()
    apps = tuple(get_all_apps(skip_admin=True))
    ApiDocCollection.build(load_apps=apps, include_response_schemas=False).save(
        formats=("standard",),
        silent=True,
    )
    import appworld.serve.environment as environment

    environment.world = None
    with TestClient(environment.app) as client:
        yield client
    if environment.world is not None:
        environment.world.close()
        environment.world = None


@pytest.mark.timeout(120)
def test_client_cannot_disable_both_safety_checks_on_execute(
    environment_client: TestClient, tmp_path: Path
) -> None:
    marker = tmp_path / "os-system-both-off"
    _initialize(
        environment_client,
        "sec0001_1",
        raise_on_unsafe_syntax=False,
        raise_on_unsafe_execution=False,
    )
    response = environment_client.post(
        "/execute",
        json={"task_id": "sec0001_1", "code": _os_system_code(marker)},
    )
    _assert_command_did_not_run(response, marker)


@pytest.mark.timeout(120)
def test_client_cannot_disable_both_safety_checks_on_batch_execute(
    environment_client: TestClient, tmp_path: Path
) -> None:
    marker = tmp_path / "os-system-batch"
    _initialize(
        environment_client,
        "sec0001_1",
        raise_on_unsafe_syntax=False,
        raise_on_unsafe_execution=False,
    )
    response = environment_client.post(
        "/batch_execute",
        json={"task_id": "sec0001_1", "codes": [_os_system_code(marker)]},
    )
    _assert_command_did_not_run(response, marker)


@pytest.mark.timeout(120)
def test_disabling_runtime_check_does_not_allow_import_bypass(
    environment_client: TestClient, tmp_path: Path
) -> None:
    """__import__('os').system is not named by the syntax checker.

    The runtime patch is what stops it. A client must not be able to skip that patch.
    """
    marker = tmp_path / "import-os-execution-off"
    _initialize(
        environment_client,
        "sec0001_1",
        raise_on_unsafe_syntax=True,
        raise_on_unsafe_execution=False,
    )
    response = environment_client.post(
        "/execute",
        json={"task_id": "sec0001_1", "code": _import_os_code(marker)},
    )
    _assert_command_did_not_run(response, marker)


@pytest.mark.timeout(120)
def test_disabling_syntax_check_does_not_allow_ctypes(
    environment_client: TestClient, tmp_path: Path
) -> None:
    """import ctypes is rejected by the syntax check and is not patched at runtime.

    A client must not be able to skip the syntax check.
    """
    marker = tmp_path / "ctypes-syntax-off"
    _initialize(
        environment_client,
        "sec0001_1",
        raise_on_unsafe_syntax=False,
        raise_on_unsafe_execution=True,
    )
    response = environment_client.post(
        "/execute",
        json={"task_id": "sec0001_1", "code": _ctypes_code(marker)},
    )
    _assert_command_did_not_run(response, marker)


@pytest.mark.timeout(120)
def test_reinitialize_cannot_turn_off_checks_for_the_active_world(
    environment_client: TestClient, tmp_path: Path
) -> None:
    marker = tmp_path / "replaced-world"
    _initialize(
        environment_client,
        "sec0001_1",
        raise_on_unsafe_syntax=True,
        raise_on_unsafe_execution=True,
    )
    _initialize(
        environment_client,
        "sec0002_1",
        raise_on_unsafe_syntax=False,
        raise_on_unsafe_execution=False,
    )
    response = environment_client.post(
        "/execute",
        json={"task_id": "sec0002_1", "code": _os_system_code(marker)},
    )
    _assert_command_did_not_run(response, marker)
    batch_marker = tmp_path / "replaced-world-batch"
    response = environment_client.post(
        "/batch_execute",
        json={
            "task_id": "sec0002_1",
            "codes": [_import_os_code(batch_marker), _ctypes_code(tmp_path / "replaced-ctypes")],
        },
    )
    _assert_command_did_not_run(response, batch_marker)
    _assert_command_did_not_run(response, tmp_path / "replaced-ctypes")


@pytest.mark.timeout(120)
def test_default_flags_still_execute_ordinary_code_and_block_os_system(
    environment_client: TestClient, tmp_path: Path
) -> None:
    marker = tmp_path / "defaults-on"
    response = environment_client.post(
        "/initialize",
        json={
            "task_id": "sec0001_1",
            "load_ground_truth": False,
            "timeout_seconds": None,
            "show_api_response_schemas": False,
            "gc_threshold": None,
        },
    )
    assert response.status_code == 200, response.text
    blocked = environment_client.post(
        "/execute",
        json={"task_id": "sec0001_1", "code": _os_system_code(marker)},
    )
    _assert_command_did_not_run(blocked, marker)
    ordinary = environment_client.post(
        "/execute",
        json={"task_id": "sec0001_1", "code": "print(1 + 1)\n"},
    )
    assert ordinary.status_code == 200, ordinary.text
    assert "2" in ordinary.json()["output"]


@pytest.mark.timeout(30)
def test_environment_server_binds_loopback_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs

    monkeypatch.setattr("appworld.serve.environment.uvicorn.run", fake_run)
    from appworld.serve.environment import run

    run(port=59991)
    host = captured["kwargs"].get("host") if captured.get("kwargs") else None
    if host is None and captured.get("args"):
        # uvicorn.run(app, host, port) positional form
        host = captured["args"][1]
    assert host in {"127.0.0.1", "localhost", "::1"}
