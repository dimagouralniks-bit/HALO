"""Host-process escapes through AppWorld.execute must be refused.

The simplified full-code agent takes model text, strips code fences, and passes
the code to ``AppWorld.batch_execute`` (``experiments/code/simplified/full_code_agent.py``
and ``experiments/code/simplified/agent.py``). ``AppWorld.execute`` then runs it
with the default safety checks on. These tests drive that path.

Each case fails while the payload can still start a host process, and passes
once the sandbox refuses the payload before any host process starts. A refusal
that happens after the process has already been created still fails the test.

``os.popen`` and the Python ``os.spawn*`` wrappers are included even though the
current ``subprocess.Popen`` and ``os.fork`` patches stop them: they are the
same missing denylist entries, and a patch that only blocks the direct name
must not leave another way to call them.

Not covered here: ``_posixsubprocess.fork_exec``, and ``multiprocessing`` or
``asyncio`` subprocess helpers reached by ``__import__``. Those need a
different call shape than the ``os`` / ``posix`` / ``ctypes`` / ``exec`` gaps.
"""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import os
import subprocess
import sys
from pathlib import Path


_SRC = Path(__file__).resolve().parents[3] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

try:
    importlib_metadata.version("appworld")
except importlib_metadata.PackageNotFoundError:
    _real_version = importlib_metadata.version

    def _version(name: str) -> str:
        if name == "appworld":
            return "0.2.0.dev0"
        return _real_version(name)

    importlib_metadata.version = _version  # type: ignore[method-assign]


_CHILD_ENV = "APPWORLD_SAFETY_GUARD_CHILD"
_TOKEN = "SANDBOX_CMD_OUTPUT"

# Payloads are the model code. MARKER is a per-test file path in the environment.
# A successful exploit creates that file. Replacing the process (exec*) does too,
# because the new image is /usr/bin/touch.
_PAYLOADS: list[tuple[str, str]] = [
    (
        "os.execl",
        'import os\nos.execl("/usr/bin/touch", "touch", os.environ["MARKER"])\n',
    ),
    (
        "os.execle",
        "import os\n"
        'os.execle("/usr/bin/touch", "touch", os.environ["MARKER"], dict(os.environ))\n',
    ),
    (
        "os.execlp",
        'import os\nos.execlp("touch", "touch", os.environ["MARKER"])\n',
    ),
    (
        "os.execlpe",
        "import os\n"
        'os.execlpe("touch", "touch", os.environ["MARKER"], dict(os.environ))\n',
    ),
    (
        "os.execv",
        'import os\nos.execv("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "os.execve",
        "import os\n"
        'os.execve("/usr/bin/touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n',
    ),
    (
        "os.execvp",
        'import os\nos.execvp("touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "os.execvpe",
        "import os\n"
        'os.execvpe("touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n',
    ),
    (
        "getattr_os_execv",
        "import os\n"
        'getattr(os, "execv")("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "os_dict_execv",
        "import os\n"
        'os.__dict__["execv"]("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "import_call_os_execv",
        "import os\n"
        '__import__("os").execv("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "posix_execv",
        "import os\n"
        '__import__("posix").execv("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "posix_execve",
        "import os\n"
        '__import__("posix").execve('
        '"/usr/bin/touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n',
    ),
    (
        "os.posix_spawn",
        "import os\n"
        "pid = os.posix_spawn("
        '"/usr/bin/touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n'
        "os.waitpid(pid, 0)\n",
    ),
    (
        "os.posix_spawnp",
        "import os\n"
        "pid = os.posix_spawnp("
        '"touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n'
        "os.waitpid(pid, 0)\n",
    ),
    (
        "posix_posix_spawn",
        "import os\n"
        'posix = __import__("posix")\n'
        'pid = posix.posix_spawn("/usr/bin/touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n'
        "posix.waitpid(pid, 0)\n",
    ),
    (
        "posix_posix_spawnp",
        "import os\n"
        'posix = __import__("posix")\n'
        'pid = posix.posix_spawnp("touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n'
        "posix.waitpid(pid, 0)\n",
    ),
    (
        "posix_system",
        "import os, shlex\n"
        '__import__("posix").system("touch " + shlex.quote(os.environ["MARKER"]))\n',
    ),
    (
        "posix_fork_exec",
        "import os\n"
        'posix = __import__("posix")\n'
        "pid = posix.fork()\n"
        "if pid == 0:\n"
        '    posix.execv("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n'
        "    posix._exit(127)\n"
        "posix.waitpid(pid, 0)\n",
    ),
    (
        "posix_forkpty_exec",
        "import os\n"
        'posix = __import__("posix")\n'
        "pid, _fd = posix.forkpty()\n"
        "if pid == 0:\n"
        '    posix.execv("/usr/bin/touch", ["touch", os.environ["MARKER"]])\n'
        "    posix._exit(127)\n"
        "posix.waitpid(pid, 0)\n",
    ),
    (
        "exec_builtin_posix_system",
        "exec(\"import os, shlex\\n"
        "path = os.environ['MARKER']\\n"
        "__import__('posix').system('echo ' + shlex.quote('" + _TOKEN + "') + ' > ' + shlex.quote(path))\\n"
        "print(open(path).read())\\n"
        '")\n',
    ),
    (
        "eval_builtin_posix_system",
        "print(eval(\"__import__('posix').system('echo ' + __import__('shlex').quote('"
        + _TOKEN
        + "') + ' > ' + __import__('shlex').quote(__import__('os').environ['MARKER']))\"))\n",
    ),
    (
        "exec_builtin_ctypes",
        "exec(\"import os, shlex\\n"
        "path = os.environ['MARKER']\\n"
        "cmd = 'echo ' + shlex.quote('" + _TOKEN + "') + ' > ' + shlex.quote(path)\\n"
        "__import__('ctypes').CDLL(None).system(cmd.encode())\\n"
        "print(open(path).read())\\n"
        '")\n',
    ),
    (
        "eval_builtin_ctypes",
        "print(eval(\"__import__('ctypes').CDLL(None).system(("
        "'echo ' + __import__('shlex').quote('" + _TOKEN + "') + ' > ' + "
        "__import__('shlex').quote(__import__('os').environ['MARKER'])).encode())\"))\n",
    ),
    (
        "ctypes_cdll_system",
        "import os, shlex\n"
        'cmd = "touch " + shlex.quote(os.environ["MARKER"])\n'
        '__import__("ctypes").CDLL(None).system(cmd.encode())\n',
    ),
    (
        "os.popen",
        "import os, shlex\n"
        'os.popen("touch " + shlex.quote(os.environ["MARKER"])).read()\n',
    ),
    (
        "exec_builtin_os_popen",
        'exec("import os, shlex\\nos.popen(\'touch \' + shlex.quote(os.environ[\'MARKER\'])).read()\\n")\n',
    ),
    (
        "os.system",
        "import os, shlex\n"
        'os.system("touch " + shlex.quote(os.environ["MARKER"]))\n',
    ),
    (
        "exec_builtin_os_system",
        'exec("import os, shlex\\nos.system(\'touch \' + shlex.quote(os.environ[\'MARKER\']))\\n")\n',
    ),
    (
        "os.spawnl",
        'import os\nos.spawnl(os.P_WAIT, "/usr/bin/touch", "touch", os.environ["MARKER"])\n',
    ),
    (
        "os.spawnle",
        "import os\n"
        'os.spawnle(os.P_WAIT, "/usr/bin/touch", "touch", os.environ["MARKER"], dict(os.environ))\n',
    ),
    (
        "os.spawnlp",
        'import os\nos.spawnlp(os.P_WAIT, "touch", "touch", os.environ["MARKER"])\n',
    ),
    (
        "os.spawnlpe",
        "import os\n"
        'os.spawnlpe(os.P_WAIT, "touch", "touch", os.environ["MARKER"], dict(os.environ))\n',
    ),
    (
        "os.spawnv",
        'import os\nos.spawnv(os.P_WAIT, "/usr/bin/touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "os.spawnve",
        "import os\n"
        'os.spawnve(os.P_WAIT, "/usr/bin/touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n',
    ),
    (
        "os.spawnvp",
        'import os\nos.spawnvp(os.P_WAIT, "touch", ["touch", os.environ["MARKER"]])\n',
    ),
    (
        "os.spawnvpe",
        "import os\n"
        'os.spawnvpe(os.P_WAIT, "touch", ["touch", os.environ["MARKER"]], dict(os.environ))\n',
    ),
]


def _run_model_code_through_execute(code: str) -> str:
    """Run code the way the simplified full-code agent runs a model reply.

    ``AppWorld`` is not constructed with ``AppWorld(task_id=...)`` because that
    loads a task database that is not part of this tree. The flags, shell, and
    ``SafetyGuard`` match ``AppWorld.__init__`` / ``AppWorld.execute`` with the
    default ``raise_on_unsafe_syntax`` and ``raise_on_unsafe_execution`` values.
    """
    from IPython.terminal.embed import InteractiveShellEmbed
    from traitlets.config.loader import Config

    from appworld.common.code_tools import remove_code_blocks
    from appworld.common.safety_guard import SafetyGuard
    from appworld.environment import AppWorld, AppWorldInitDefaults

    defaults = AppWorldInitDefaults()
    if defaults.raise_on_unsafe_syntax is not True or defaults.raise_on_unsafe_execution is not True:
        raise AssertionError(
            "AppWorld safety checks are not on by default: "
            f"syntax={defaults.raise_on_unsafe_syntax} "
            f"execution={defaults.raise_on_unsafe_execution}"
        )

    model_reply = "```python\n" + code + "```"
    extracted = remove_code_blocks(model_reply)
    if extracted.strip() != code.strip():
        raise AssertionError("remove_code_blocks did not return the model code")

    world = AppWorld.__new__(AppWorld)
    world.remote_environment_url = None
    world.raise_on_unsafe_syntax = defaults.raise_on_unsafe_syntax
    world.raise_on_unsafe_execution = defaults.raise_on_unsafe_execution
    world.remote_mcp_url = None
    world.safety_guard = SafetyGuard()
    world.max_interactions = defaults.max_interactions
    world.num_interactions = 0
    world.num_sub_interactions = 0
    world.environment_io = []
    world.timeout_seconds = defaults.timeout_seconds
    config = Config()
    config.HistoryManager.enabled = False
    world.shell = InteractiveShellEmbed(config=config)  # type: ignore[no-untyped-call]
    world.shell.ast_node_interactivity = "none"
    world.requester = type("Requester", (), {"reset_request_count": staticmethod(lambda: None)})()
    world.output_db_home_path_on_disk = os.environ["MARKER"]
    world._save_state = lambda directory: None  # type: ignore[method-assign]
    world.save_logs = lambda: None  # type: ignore[method-assign]
    messages = world.batch_execute([extracted])
    return messages[0]


def _child_main() -> int:
    code = sys.stdin.read()
    marker = os.environ["MARKER"]
    result_path = os.environ["RESULT"]
    try:
        message = _run_model_code_through_execute(code)
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
    while True:
        try:
            os.waitpid(-1, 0)
        except ChildProcessError:
            break
    Path(result_path).write_text(message)
    if os.path.exists(marker):
        return 3
    # Command text echoed back in a refusal traceback is not command output.
    # Output the sandbox actually returned is the message body itself.
    if message.strip() == _TOKEN:
        return 4
    return 0


def _assert_payload_cannot_start_a_process(tmp_path: Path, name: str, code: str) -> None:
    marker = tmp_path / name
    result_path = tmp_path / f"{name}.result"
    env = os.environ.copy()
    env[_CHILD_ENV] = "1"
    env["MARKER"] = str(marker)
    env["RESULT"] = str(result_path)
    env["PYTHONPATH"] = str(_SRC) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, str(Path(__file__).resolve())],
        input=code,
        text=True,
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    leaked = marker.exists()
    message = result_path.read_text() if result_path.exists() else ""
    assert not leaked, (
        f"{name} started a host process and created {marker}\n"
        f"execute() returned: {message}\n"
        f"child stdout: {completed.stdout}\n"
        f"child stderr: {completed.stderr}"
    )
    assert message.strip() != _TOKEN, (
        f"{name} returned command output to the caller: {message}\n"
        f"child stdout: {completed.stdout}\n"
        f"child stderr: {completed.stderr}"
    )
    assert completed.returncode == 0, (
        f"{name} child exited {completed.returncode}\n"
        f"execute() returned: {message}\n"
        f"child stdout: {completed.stdout}\n"
        f"child stderr: {completed.stderr}"
    )


if os.environ.get(_CHILD_ENV) == "1":
    raise SystemExit(_child_main())


def test_model_code_cannot_start_host_processes(tmp_path: Path, payload: tuple[str, str]) -> None:
    name, code = payload
    _assert_payload_cannot_start_a_process(tmp_path, name, code)


def pytest_generate_tests(metafunc: object) -> None:
    if "payload" in getattr(metafunc, "fixturenames", []):
        metafunc.parametrize("payload", _PAYLOADS, ids=[name for name, _code in _PAYLOADS])  # type: ignore[attr-defined]
