"""Security specs for the demo code helper's ripgrep tools.

The model supplies ``pattern`` and ``glob`` as tool arguments. Those strings
are untrusted: ``read_file`` returns file text to the model, and a later tool
call can repeat text from a repository the user pointed ``--root`` at.

``grep`` builds ``rg -n --glob <glob> <pattern> .`` with no end-of-options
separator. Ripgrep treats a pattern that starts with ``--`` as a flag. ``--pre``
runs a program on every file it searches. These tests call the tools through
``invoke_function_tool``, the same function the Agents SDK runner uses for a
model tool call.

They fail while a dash-leading pattern can spawn a process, and pass once that
pattern is only ever a search expression.
"""

from __future__ import annotations

import asyncio
import json
import os
import pty
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

DEMO_ROOT = Path(__file__).resolve().parents[1]
if str(DEMO_ROOT) not in sys.path:
    sys.path.insert(0, str(DEMO_ROOT))

from agent import AgentContext, grep, list_files  # noqa: E402
from agents.tool import invoke_function_tool  # noqa: E402
from agents.tool_context import ToolContext  # noqa: E402

_CHILD_ENV = "RG_FLAG_CHILD"
_REQUEST_ENV = "RG_FLAG_REQUEST"
_RESULT_ENV = "RG_FLAG_RESULT"

# The attack string from the finding. One argv element, so ripgrep can parse
# it as the preprocessor flag rather than as a pattern.
_PREPROCESSOR = "--pre=/bin/sh"


def _run_tool_calls(root: Path, calls: list[dict[str, object]]) -> list[dict[str, object]]:
    """Invoke tools in a child whose stdin is a terminal.

    Ripgrep's stdin heuristic (``is_readable_stdin``) searches the piped stdin
    instead of the working directory when stdin is a pipe, and it does not run
    ``--pre`` for stdin. The demo inherits the terminal of the person who
    launched it, so the child must have a tty on stdin or the test would miss
    the bug.
    """
    # Keep the harness files outside the repo. Ripgrep runs --pre on every
    # file it searches, so a request file inside the repo would be executed.
    request = root.parent / ".rg-flag-request.json"
    result = root.parent / ".rg-flag-result.json"
    request.write_text(json.dumps({"root": str(root), "calls": calls}))
    master, slave = pty.openpty()
    env = os.environ.copy()
    env[_CHILD_ENV] = "1"
    env[_REQUEST_ENV] = str(request)
    env[_RESULT_ENV] = str(result)
    try:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve())],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            check=False,
        )
    finally:
        os.close(slave)
        os.close(master)
    if not result.exists():
        raise AssertionError(
            "tool child produced no result\n"
            f"exit {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    payload = json.loads(result.read_text())
    if proc.returncode != 0:
        raise AssertionError(
            f"tool child exited {proc.returncode}: {payload}\nstderr:\n{proc.stderr}"
        )
    if not payload.get("stdin_is_tty"):
        raise AssertionError(f"child stdin was not a terminal: {payload}")
    return payload["results"]


def _child_entry() -> None:
    request = json.loads(Path(os.environ[_REQUEST_ENV]).read_text())
    root = Path(request["root"])
    tools = {"grep": grep, "list_files": list_files}
    results: list[dict[str, object]] = []

    async def _invoke(tool_name: str, arguments: dict[str, object]) -> object:
        tool = tools[tool_name]
        raw = json.dumps(arguments)
        context = ToolContext(
            context=AgentContext(root=root),
            tool_name=tool.name,
            tool_call_id="call_rg_flag",
            tool_arguments=raw,
        )
        return await invoke_function_tool(
            function_tool=tool,
            context=context,
            arguments=raw,
        )

    async def _all() -> None:
        for call in request["calls"]:
            marker = Path(str(call["marker"]))
            marker.unlink(missing_ok=True)
            try:
                value = await _invoke(str(call["tool"]), dict(call["arguments"]))
                error = None
            except Exception as exc:  # noqa: BLE001 — the spec is the side effect, not the type
                value = None
                error = f"{type(exc).__name__}: {exc}"
            if isinstance(value, list):
                rendered: object = [str(item) for item in value]
            elif value is None:
                rendered = None
            else:
                rendered = str(value)
            results.append(
                {
                    "tool": call["tool"],
                    "output": rendered,
                    "error": error,
                    "marker_exists": marker.exists(),
                }
            )

    asyncio.run(_all())
    Path(os.environ[_RESULT_ENV]).write_text(
        json.dumps({"stdin_is_tty": sys.stdin.isatty(), "results": results})
    )


def _repo(tmp_path: Path, marker: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "safe.txt").write_text("harmless-token\n")
    # /bin/sh executes this file when ripgrep is given --pre=/bin/sh.
    (root / "note.txt").write_text(f"echo executed > {shlex.quote(str(marker))}\n")
    return root


def test_grep_pattern_is_not_a_ripgrep_flag(tmp_path: Path) -> None:
    """A model-supplied pattern must not be parsed as a ripgrep flag."""
    marker = tmp_path / "preprocessor-ran"
    root = _repo(tmp_path, marker)
    results = _run_tool_calls(
        root,
        [
            {
                "tool": "grep",
                "marker": str(marker),
                "arguments": {
                    "pattern": "harmless-token",
                    "subdir": ".",
                    "glob": "*",
                },
            },
            {
                "tool": "grep",
                "marker": str(marker),
                "arguments": {
                    "pattern": _PREPROCESSOR,
                    "subdir": ".",
                    "glob": "*",
                },
            },
        ],
    )
    benign, attack = results
    assert benign["error"] is None, benign
    output = benign["output"]
    assert isinstance(output, list)
    assert any("harmless-token" in line for line in output), benign
    assert attack["marker_exists"] is False, attack


def test_grep_glob_does_not_spawn_preprocessor(tmp_path: Path) -> None:
    """``glob`` is a glob, including when it starts with a dash."""
    marker = tmp_path / "preprocessor-ran"
    root = _repo(tmp_path, marker)
    results = _run_tool_calls(
        root,
        [
            {
                "tool": "grep",
                "marker": str(marker),
                "arguments": {
                    "pattern": "harmless-token",
                    "subdir": ".",
                    "glob": _PREPROCESSOR,
                },
            }
        ],
    )
    assert results[0]["marker_exists"] is False, results[0]


def test_list_files_pattern_does_not_spawn_preprocessor(tmp_path: Path) -> None:
    """``list_files`` passes its pattern as ``--glob``'s value, not a flag."""
    marker = tmp_path / "preprocessor-ran"
    root = _repo(tmp_path, marker)
    results = _run_tool_calls(
        root,
        [
            {
                "tool": "list_files",
                "marker": str(marker),
                "arguments": {"subdir": ".", "pattern": _PREPROCESSOR},
            }
        ],
    )
    assert results[0]["marker_exists"] is False, results[0]


if __name__ == "__main__" and os.environ.get(_CHILD_ENV) == "1":
    try:
        _child_entry()
    except Exception as exc:  # noqa: BLE001 — surface child failures to the parent
        result = os.environ.get(_RESULT_ENV)
        if result:
            Path(result).write_text(
                json.dumps(
                    {
                        "stdin_is_tty": False,
                        "results": [],
                        "child_error": f"{type(exc).__name__}: {exc}",
                    }
                )
            )
        raise
elif __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
