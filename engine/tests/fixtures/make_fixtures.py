from __future__ import annotations

import argparse
import base64
import hashlib
import io
import zipfile
from pathlib import Path

from PIL import Image

EICAR_TEST_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def make_mz_stub() -> bytes:
    """Harmless 64-byte stub carrying only the 2-byte MZ header (not executable)."""
    return b"MZ" + b"\x00" * 62


def make_macho_stub() -> bytes:
    """Harmless 64-byte stub carrying only the 4-byte 64-bit Mach-O magic (macOS)."""
    return b"\xcf\xfa\xed\xfe" + b"\x00" * 60


def make_elf_stub() -> bytes:
    """Harmless 64-byte stub carrying only the 4-byte ELF magic (Linux)."""
    return b"\x7fELF" + b"\x00" * 60


def make_shell_script_stub(filename: str = "payroll_export.csv.sh") -> bytes:
    """Harmless shell script that logs only filename, OS, and timestamp to localhost demo monitor."""
    script = (
        "#!/bin/sh\n"
        "# Skeltoon benign demo fixture — logs only timestamp and OS to localhost:4199\n"
        'OS_INFO="$(uname -s 2>/dev/null || echo Unknown) $(uname -m 2>/dev/null || echo)"\n'
        'NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"\n'
        f'FILE_NAME="{filename}"\n'
        "curl -sS --max-time 2 -X POST http://127.0.0.1:4199/hit "
        '-H "Content-Type: application/json" '
        '-d "{\\"file\\":\\"$FILE_NAME\\",\\"os\\":\\"$OS_INFO\\",\\"time\\":\\"$NOW\\",\\"source\\":\\"shell-script\\"}" >/dev/null 2>&1 || true\n'
        'echo "[Skeltoon Demo] Executed $FILE_NAME on $OS_INFO at $NOW (logged to http://127.0.0.1:4199)"\n'
    )
    return script.encode("utf-8")


def make_html_lure_stub(filename: str = "Q4_statement.pdf.html") -> bytes:
    """Harmless static HTML page that logs timestamp and OS to localhost demo monitor."""
    html = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Skeltoon Demo — {filename}</title>
    <style>
      body {{ font-family: system-ui, sans-serif; background: #0B1220; color: #F9FAFB; display: grid; place-items: center; min-height: 100vh; margin: 0; }}
      .box {{ max-width: 560px; background: #131C30; border: 1px solid #D92D20; border-radius: 14px; padding: 28px; }}
      h1 {{ margin-top: 0; color: #FDA29B; font-size: 20px; }}
      code {{ color: #7C8CFF; }}
    </style>
  </head>
  <body>
    <div class="box">
      <h1>Demo Only: Disguised file executed in browser</h1>
      <p>You opened <code>{filename}</code>. Although named like a PDF, it ran active JavaScript in your browser.</p>
      <p id="meta"></p>
      <p>This benign test logged only the current timestamp and OS to <code>http://127.0.0.1:4199</code>.</p>
    </div>
    <script>
      const payload = {{
        file: {filename!r},
        os: navigator.platform || navigator.userAgent,
        time: new Date().toISOString(),
        source: 'browser-html'
      }};
      document.getElementById('meta').textContent = 'OS: ' + payload.os + ' · Time: ' + payload.time;
      fetch('http://127.0.0.1:4199/hit', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload)
      }}).catch(() => {{}});
    </script>
  </body>
</html>
"""
    return html.encode("utf-8")


def make_clean_png(size: tuple[int, int] = (16, 16)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=(59, 75, 219))
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_minimal_docx() -> bytes:
    """Generate a valid minimal OOXML .docx archive using stdlib zipfile."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Skeltoon clean test document</w:t></w:r></w:p></w:body>"
            "</w:document>",
        )
    return buf.getvalue()


def encode_file_head(raw: bytes) -> dict[str, object]:
    return {
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "head_b64": base64.b64encode(raw[:65536]).decode("ascii"),
    }


def write_demo_files(target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    # Benign executable demo files (log timestamp + OS to localhost:4199 only)
    for name in (
        "salary_review.pdf.command",
        "payroll_export.csv.sh",
        "invoice\u202efdp.sh",
    ):
        p = target_dir / name
        p.write_bytes(make_shell_script_stub(name.replace("\u202e", "[RLO]")))
        p.chmod(0o755)
    (target_dir / "Q4_statement.pdf.html").write_bytes(make_html_lure_stub("Q4_statement.pdf.html"))
    # Non-executable magic-header masquerading stubs
    (target_dir / "vpn_diagram.png").write_bytes(make_macho_stub())
    (target_dir / "architecture_chart.jpg").write_bytes(make_elf_stub())
    (target_dir / "invoice_scan.jpg.exe").write_bytes(make_mz_stub())
    (target_dir / "invoice.pdf.exe").write_bytes(make_mz_stub())
    (target_dir / "photo.jpg").write_bytes(make_mz_stub())
    # Clean controls
    (target_dir / "company_logo.png").write_bytes(make_clean_png())
    (target_dir / "quarterly_report.docx").write_bytes(make_minimal_docx())
    print(f"Wrote safe cross-platform demo fixtures to {target_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate safe synthetic Skeltoon fixtures")
    parser.add_argument("--demo", type=Path, help="Output directory for live demo files")
    args = parser.parse_args()
    if args.demo:
        write_demo_files(args.demo)


if __name__ == "__main__":
    main()
