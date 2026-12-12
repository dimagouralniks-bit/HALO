"""Filenames passed to the pre-commit formatter must not be shell syntax.

``task env:setup`` points Git at ``.githooks/pre-commit``, which delegates to
``scripts/git-hooks/pre-commit``. That hook selects staged ``*.py`` / ``*.pyi``
paths and calls ``task format:files``. The task pastes those paths into a
shell script. These tests fail while a path can run a command, and pass once
every path is handed to ruff as a literal argument.

``git merge`` of a clean branch and ``git cherry-pick`` do not run
``pre-commit`` (Git 2.43 runs that hook only from ``git commit``). A merge
that stops on a conflict is finished with ``git commit``, and that commit
does run the hook on the staged Python path. The tests cover that commit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

_COPIED_PATHS = (
    "Taskfile.yml",
    "scripts/setup-git-hooks.sh",
    "scripts/git-hooks/pre-commit",
    "scripts/git-hooks/pre-push",
    ".githooks/pre-commit",
    ".githooks/pre-push",
)

_UNFORMATTED = "x=1\n"

# Shell metacharacters git does not quote under default core.quotePath, so the
# hook's `git diff --cached --name-only` loop passes them through unchanged.
_HOOK_FILENAMES = (
    "$(touch {marker}).py",
    "`touch {marker}`.py",
    "a;touch {marker};.py",
    "$(touch {marker}).pyi",
)


def _python_with_ruff() -> Path:
    candidates = [REPO_ROOT / ".venv" / "bin" / "python", Path(os.environ.get("PYTHON", "python3"))]
    which = shutil.which("python3")
    if which:
        candidates.append(Path(which))
    for candidate in candidates:
        if not candidate.exists():
            continue
        probe = subprocess.run(
            [str(candidate), "-m", "ruff", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode == 0:
            return candidate
    raise RuntimeError("python -m ruff is required to run the formatter injection tests")


def _task_bin() -> str:
    task = shutil.which("task")
    if task is None:
        raise RuntimeError("go-task (`task`) must be on PATH to run the formatter injection tests")
    return task


def _git_env(root: Path) -> dict[str, str]:
    """Environment for a throwaway repo, without the outer checkout's git redirects."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    task = _task_bin()
    env["PATH"] = str(Path(task).parent) + os.pathsep + env.get("PATH", "")
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    return env


def _expected_format(python: Path, directory: Path, suffix: str) -> str:
    sample = directory / f"ruff-sample{suffix}"
    sample.write_text(_UNFORMATTED)
    subprocess.run([str(python), "-m", "ruff", "format", str(sample)], check=True)
    return sample.read_text()


class FormatterRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.python = _python_with_ruff()
        self.env = _git_env(root)
        self.task = _task_bin()
        for relative in _COPIED_PATHS:
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / relative, destination)
        bin_dir = root / ".venv" / "bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "python").symlink_to(self.python)
        self._git("init", "-b", "main")
        self._git("config", "user.email", "dev@example.com")
        self._git("config", "user.name", "Dev Example")
        subprocess.run(["bash", "scripts/setup-git-hooks.sh"], cwd=root, env=self.env, check=True)
        (root / "README.md").write_text("base\n")
        self._git("add", "README.md")
        self._git("commit", "-m", "init")
        self.formatted_py = _expected_format(self.python, root, ".py")
        self.formatted_pyi = _expected_format(self.python, root, ".pyi")

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["git", *args],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        if check and result.returncode != 0:
            raise AssertionError(
                f"git {' '.join(args)} failed ({result.returncode})\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result

    def write(self, name: str, content: str = _UNFORMATTED) -> None:
        path = self.root / name
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
        try:
            os.write(fd, content.encode())
        finally:
            os.close(fd)

    def format_files(self, *names: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.task, "format:files", "--", *names],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def expected(self, name: str) -> str:
        return self.formatted_pyi if name.endswith(".pyi") else self.formatted_py


@pytest.fixture
def repo(tmp_path: Path) -> FormatterRepo:
    return FormatterRepo(tmp_path)


def _assert_literal_format(repo: FormatterRepo, name: str, marker: str) -> None:
    marker_path = repo.root / marker
    assert not marker_path.exists(), (
        f"filename {name!r} executed a shell command while the formatter ran"
    )
    contents = (repo.root / name).read_text()
    assert contents == repo.expected(name), (
        f"filename {name!r} was not passed to ruff as a literal path; contents are {contents!r}"
    )


@pytest.mark.parametrize("pattern", _HOOK_FILENAMES)
def test_precommit_commit_does_not_execute_filename(repo: FormatterRepo, pattern: str) -> None:
    marker = "marker"
    name = pattern.format(marker=marker)
    repo.write(name)
    repo._git("add", "--", name)
    result = repo._git("commit", "-m", "stage crafted python path", check=False)
    _assert_literal_format(repo, name, marker)
    assert result.returncode == 0, result.stderr


def test_precommit_commit_formats_every_staged_python_path(repo: FormatterRepo) -> None:
    marker = "marker_multi"
    crafted = f"$(touch {marker}).py"
    repo.write("plain.py")
    repo.write(crafted)
    repo._git("add", "--", "plain.py", crafted)
    result = repo._git("commit", "-m", "stage two python paths", check=False)
    _assert_literal_format(repo, crafted, marker)
    assert (repo.root / "plain.py").read_text() == repo.formatted_py
    assert result.returncode == 0, result.stderr


def test_conflicted_merge_commit_does_not_execute_filename(repo: FormatterRepo) -> None:
    """Completing a conflicted merge is a `git commit`, so the hook sees the path."""
    marker = "marker_merge"
    crafted = f"$(touch {marker}).py"
    repo.write("README.md", "main line\n")
    repo._git("add", "README.md")
    repo._git("commit", "-m", "main edit")
    repo._git("checkout", "-b", "attacker", "HEAD~1")
    repo.write("README.md", "attacker line\n")
    repo.write(crafted)
    repo._git("add", "--", "README.md", crafted)
    repo._git("commit", "--no-verify", "-m", "attacker adds a crafted path")
    repo._git("checkout", "main")
    merge = repo._git("merge", "attacker", check=False)
    assert merge.returncode != 0, "expected a content conflict so the merge stops before a commit"
    repo.write("README.md", "resolved\n")
    repo._git("add", "README.md")
    result = repo._git("commit", "-m", "finish conflicted merge", check=False)
    _assert_literal_format(repo, crafted, marker)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "name",
    (
        "$(touch marker_direct).py",
        "`touch marker_direct`.py",
        "a;touch marker_direct;.py",
        'x"; touch marker_direct; echo ".py',
    ),
)
def test_format_files_does_not_execute_cli_args(repo: FormatterRepo, name: str) -> None:
    repo.write(name)
    result = repo.format_files(name)
    _assert_literal_format(repo, name, "marker_direct")
    assert result.returncode == 0, result.stderr


def test_format_files_formats_every_argument(repo: FormatterRepo) -> None:
    marker = "marker_args"
    crafted = f"$(touch {marker}).py"
    repo.write("left.py")
    repo.write(crafted)
    repo.write("right.py")
    result = repo.format_files("left.py", crafted, "right.py")
    _assert_literal_format(repo, crafted, marker)
    assert (repo.root / "left.py").read_text() == repo.formatted_py
    assert (repo.root / "right.py").read_text() == repo.formatted_py
    assert result.returncode == 0, result.stderr


def test_format_files_without_arguments_exits_successfully(repo: FormatterRepo) -> None:
    result = repo.format_files()
    assert result.returncode == 0, result.stderr
