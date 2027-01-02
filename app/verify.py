#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency verifier for Common Ground."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from html.parser import HTMLParser
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
ROOT = APP_DIR.parent


class StrictHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.dup_attrs: list[tuple[str, str]] = []
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self._in_script = False
        self._attrs: dict[str, str | None] = {}
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        seen: dict[str, str | None] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl in seen:
                self.dup_attrs.append((t, kl))
            else:
                seen[kl] = v
        if t == "script":
            self._in_script = True
            self._attrs = seen
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._attrs, "".join(self._buf)))
            self._in_script = False


def main() -> int:
    node = shutil.which("node")
    if not node:
        raise SystemExit("ERROR: `node` (18+) not found on PATH.")

    app_dir = APP_DIR
    for req_path in (
        ROOT / "Start Common Ground.command",
        ROOT / "Start Common Ground.bat",
        ROOT / "drop-files-here" / "README.txt",
        ROOT / "index.html",
    ):
        if not req_path.is_file():
            raise SystemExit(f"FAILED: missing {req_path.relative_to(ROOT)}")
    idx_text = (ROOT / "index.html").read_text(encoding="utf-8")
    if re.findall(r"https?://", idx_text, flags=re.IGNORECASE):
        raise SystemExit("FAILED: index.html contains external URLs")
    if "app/common-ground-portable.html" not in idx_text:
        raise SystemExit("FAILED: index.html must redirect to app/common-ground-portable.html")
    for name in ("core.mjs", "view.mjs", "deconstruct_view.mjs", "server.mjs", "workspace_worker.mjs", "mcp.mjs", "demo.mjs", "smoke_test.mjs", "mcp_smoke_test.mjs"):
        fp = app_dir / name
        if not fp.is_file():
            raise SystemExit(f"FAILED: missing app/{name}")
        if subprocess.run([node, "--check", str(fp)]).returncode != 0:
            raise SystemExit(f"FAILED: app/{name} failed node --check")

    ui = app_dir / "ui.html"
    if not ui.is_file():
        raise SystemExit("FAILED: missing app/ui.html")
    ui_text = ui.read_text(encoding="utf-8")
    urls = re.findall(r"https?://[^\s\"'<>`)]+", ui_text, flags=re.IGNORECASE)
    bad_urls = [u for u in urls if not u.startswith(("http://127.0.0.1", "http://localhost"))]
    if bad_urls:
        raise SystemExit(f"FAILED: app/ui.html contains external URLs: {bad_urls[:5]}")

    parser = StrictHTMLParser()
    parser.feed(ui_text)
    parser.close()
    if parser.dup_attrs:
        raise SystemExit(f"FAILED: app/ui.html duplicate attrs: {parser.dup_attrs[:5]}")

    with tempfile.TemporaryDirectory() as tmp:
        for idx, (attrs, body) in enumerate(parser.scripts, start=1):
            if "src" in attrs:
                raise SystemExit(f"FAILED: app/ui.html script #{idx} must not load external src")
            js_file = Path(tmp) / f"ui_{idx}.js"
            js_file.write_text(body, encoding="utf-8")
            if subprocess.run([node, "--check", str(js_file)]).returncode != 0:
                raise SystemExit(f"FAILED: app/ui.html inline script #{idx} failed node --check")

    if subprocess.run([node, str(app_dir / "smoke_test.mjs")]).returncode != 0:
        raise SystemExit("FAILED: app/smoke_test.mjs failed")

    if subprocess.run([node, str(app_dir / "mcp_smoke_test.mjs")]).returncode != 0:
        raise SystemExit("FAILED: app/mcp_smoke_test.mjs failed")

    with tempfile.TemporaryDirectory() as tmp_demo:
        demo_html = Path(tmp_demo) / "demo-report.html"
        map_html = Path(tmp_demo) / "demo-map.html"
        demo_run = subprocess.run([node, str(app_dir / "demo.mjs"), "--save-view", str(demo_html), "--save-map", str(map_html)], capture_output=True, text=True)
        if demo_run.returncode != 0:
            raise SystemExit(f"FAILED: app/demo.mjs failed:\n{demo_run.stdout}\n{demo_run.stderr}")
        for label, hpath in (("demo --save-view", demo_html), ("demo --save-map", map_html), ("app/common-ground-portable.html", app_dir / "common-ground-portable.html")):
            if not hpath.is_file():
                raise SystemExit(f"FAILED: missing {label} HTML file at {hpath}")
            htext = hpath.read_text(encoding="utf-8")
            if re.findall(r"https?://", htext, flags=re.IGNORECASE):
                raise SystemExit(f"FAILED: {label} contains external URLs")
            dp = StrictHTMLParser()
            dp.feed(htext)
            dp.close()
            if dp.dup_attrs:
                raise SystemExit(f"FAILED: {label} duplicate attrs: {dp.dup_attrs[:5]}")
            for idx, (attrs, body) in enumerate(dp.scripts, start=1):
                if attrs.get("type") == "application/json":
                    continue
                js_f = Path(tmp_demo) / f"{hpath.stem}_{idx}.js"
                js_f.write_text(body, encoding="utf-8")
                if subprocess.run([node, "--check", str(js_f)]).returncode != 0:
                    raise SystemExit(f"FAILED: {label} script #{idx} failed node --check")

    print("OK: app/demo.mjs + portable Deconstruction Interface HTML verified (0 external URLs, JS syntax valid)")
    print("OK: app/core.mjs + app/view.mjs + app/deconstruct_view.mjs + app/server.mjs + app/mcp.mjs + app/ui.html verified (0 external deps, 0 external UI URLs)")
    print("ALL COMMON GROUND CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
