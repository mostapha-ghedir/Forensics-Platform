"""Deep extractor: Windows scheduled tasks (Task Scheduler XML definitions).

Provided artifacts: task_entry. Requires file_record (to locate the files).

Task definitions live as XML files under \\Windows\\System32\\Tasks (the file
name IS the task path, no extension). Persistence via a task that launches a
user-writable executable is T1053.005. XML is parsed defensively: evidence
content is untrusted, so no DTD resolution and no exceptions on malformed
files (invariant 7).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_TASK_BYTES = 4 * 1024 * 1024


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_all(root: ET.Element, name: str) -> list[ET.Element]:
    return [e for e in root.iter() if _local(e.tag) == name]


def _find_one(root: ET.Element, name: str) -> ET.Element | None:
    for e in root.iter():
        if _local(e.tag) == name:
            return e
    return None


def parse_task_xml(blob: bytes) -> dict | None:
    """Parse one Task Scheduler XML into task_entry fields (or None)."""
    try:
        root = ET.fromstring(blob)
    except ET.ParseError:
        return None
    actions = _find_one(root, "Actions")
    command = arguments = action_type = None
    if actions is not None:
        for child in actions:
            tag = _local(child.tag)
            if tag == "Exec":
                cmd_el = _find_one(child, "Command")
                command = cmd_el.text if cmd_el is not None and cmd_el.text else None
                arg_el = _find_one(child, "Arguments")
                arguments = arg_el.text if arg_el is not None and arg_el.text else None
                action_type = "exec"
                break
            if tag == "ComHandler":
                cls_el = _find_one(child, "ClassId")
                command = cls_el.text if cls_el is not None and cls_el.text else None
                data_el = _find_one(child, "Data")
                arguments = data_el.text if data_el is not None and data_el.text else None
                action_type = "comhandler"
                break
    if command is None and arguments is None:
        return None
    author = run_level = None
    author_el = _find_one(root, "Author")
    if author_el is not None and author_el.text:
        author = author_el.text
    level_el = _find_one(root, "RunLevel")
    if level_el is not None and level_el.text:
        run_level = level_el.text
    return {
        "action_type": action_type,
        "command": command,
        "arguments": arguments,
        "author": author,
        "run_level": run_level,
    }


class DiskTasks:
    """Parse every task XML under \\Windows\\System32\\Tasks from the listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if "\\windows\\system32\\tasks\\" in (r.get("path") or "").lower()
            and not r.get("is_dir")
            and not r.get("snapshot_id")
            and not (r.get("extension") or "")
        ]
        if not candidates:
            return
        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in candidates:
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_TASK_BYTES)
                if not blob:
                    continue
                parsed = parse_task_xml(blob)
                if parsed is None:
                    continue
                rows.append(
                    {
                        **parsed,
                        "name": frow["path"],
                        "source_path": frow["path"],
                        "source_ref": f"task:{frow['path']}",
                    }
                )
        finally:
            img.close()
        yield ExtractionResult(
            "task_entry",
            build_table(
                "task_entry",
                rows,
                evidence_key=ek,
                extractor_id="disk.tasks",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
