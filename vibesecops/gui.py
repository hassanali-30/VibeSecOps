"""Local browser UI for running bounded VibeSecOps reviews."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email import policy
from email.parser import BytesParser
import json
from io import BytesIO
from pathlib import Path
from pathlib import PurePosixPath, PureWindowsPath
import subprocess
import sys
import tempfile
import webbrowser
from zipfile import ZIP_DEFLATED, ZipFile
from .fixer import apply_safe_fixes

PAGE = (Path(__file__).with_name("static") / "index.html").read_text(encoding="utf-8")


def safe_upload_path(filename):
    # Apply both POSIX and Windows filename restrictions before joining a temporary root.
    if not filename or "\\" in filename or any(ord(char) < 32 for char in filename):
        raise ValueError("Uploaded files must use safe relative paths")
    pieces = filename.split("/")
    if any(not piece or piece in {".", ".."} or piece.endswith((" ", "."))
           or any(char in piece for char in ':*?"<>|')
           or PureWindowsPath(piece).is_reserved() for piece in pieces):
        raise ValueError("Uploaded files must use safe relative paths")
    return PurePosixPath(*pieces)


class Handler(BaseHTTPRequestHandler):
    def local_request(self):
        expected = f"127.0.0.1:{self.server.server_port}"
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        if hosts != [expected] or (origins and origins != [f"http://{expected}"]):
            self.send_error(403, "Only the local application origin is allowed")
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.send_error(403, "Cross-site requests are not allowed")
            return False
        return True

    def body_length(self, limit):
        values = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") is not None or len(values) != 1:
            raise ValueError("Expected a single Content-Length")
        value = values[0]
        if not value.isascii() or not value.isdecimal() or len(value) > 10:
            raise ValueError("Invalid Content-Length")
        length = int(value)
        if not 0 < length <= limit:
            raise ValueError("Request size is outside the allowed limit")
        return length

    def do_GET(self):
        if not self.local_request(): return
        if self.path == "/favicon.svg":
            data = (Path(__file__).with_name("static") / "icon.svg").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path not in ("/", "/index.html"):
            self.send_error(404); return
        data = PAGE.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data))); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers(); self.wfile.write(data)

    def do_POST(self):
        if not self.local_request(): return
        if self.path == "/scan-upload":
            self.scan_upload()
            return
        if self.path == "/fix-upload":
            self.fix_upload()
            return
        if self.path != "/scan":
            self.send_error(404); return
        try:
            data = json.loads(self.rfile.read(self.body_length(8192)))
            mode = data.get("mode")
            if mode == "source":
                directory = data.get("directory", "").strip()
                if not directory:
                    raise ValueError("Enter a project folder path first")
                args = ["source", str(Path(directory).expanduser())]
            elif mode == "web": args = ["web", data.get("url", "")]
            elif mode == "checklist":
                directory = data.get("directory", "").strip()
                if not directory:
                    raise ValueError("Enter a project folder path first")
                args = ["checklist", str(Path(directory).expanduser())]
                if data.get("history"): args.append("--history")
            else: raise ValueError("Unsupported scan mode")
            result = subprocess.run([sys.executable, "-m", "vibesecops", *args, "--fail-on", "none"],
                                    capture_output=True, text=True, timeout=30, check=False)
            try: payload = json.loads(result.stdout)
            except json.JSONDecodeError: raise ValueError(result.stderr.strip() or "Scan failed")
            if result.returncode not in (0, 1): raise ValueError(result.stderr.strip() or "Scan could not complete")
            body = json.dumps(payload).encode(); self.send_response(200)
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode(); self.send_response(400)
        self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body)

    def scan_upload(self):
        try:
            length = self.body_length(30 * 1024 * 1024)
            content_type = self.headers.get("Content-Type", "").encode("ascii", "strict")
            raw = self.rfile.read(length)
            message = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
            if not message.is_multipart():
                raise ValueError("Expected a folder or file selection")
            mode, history, files = "", False, []
            total = 0
            for part in message.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name == "mode":
                    mode = part.get_content().strip()
                elif name == "history":
                    history = part.get_content().strip().lower() == "yes"
                elif name == "files" and part.get_filename() is not None:
                    filename = part.get_filename()
                    relative = safe_upload_path(filename)
                    data = part.get_payload(decode=True) or b""
                    if len(data) > 1024 * 1024:
                        raise ValueError(f"{filename}: file exceeds the 1 MiB scan limit")
                    total += len(data)
                    if total > 25 * 1024 * 1024:
                        raise ValueError("Selected files exceed the 25 MiB total upload limit")
                    files.append((relative, data))
                    if len(files) > 5000:
                        raise ValueError("Selected folder contains more than 5,000 files")
            if mode not in {"source", "checklist"}:
                raise ValueError("Unsupported upload scan mode")
            if not files:
                raise ValueError("Choose a folder or files first")
            with tempfile.TemporaryDirectory(prefix="vibesecops-upload-") as temporary:
                root = Path(temporary)
                seen = set()
                for relative, data in files:
                    if relative in seen:
                        raise ValueError(f"Duplicate uploaded path: {relative}")
                    seen.add(relative)
                    target = root.joinpath(*relative.parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                args = [mode, str(root)]
                if mode == "checklist" and history:
                    args.append("--history")
                result = subprocess.run([sys.executable, "-m", "vibesecops", *args, "--fail-on", "none"],
                                        capture_output=True, text=True, timeout=30, check=False)
                payload = json.loads(result.stdout) if result.stdout else {}
                if result.returncode not in (0, 1):
                    raise ValueError(result.stderr.strip() or "Scan could not complete")
            body = json.dumps(payload).encode(); status = 200
        except Exception as error:
            body = json.dumps({"error": str(error)}).encode(); status = 400
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(body)

    def fix_upload(self):
        fix_count = 0
        remaining_count = 0
        try:
            length = self.body_length(30 * 1024 * 1024)
            content_type = self.headers.get("Content-Type", "").encode("ascii", "strict")
            message = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type + b"\r\nMIME-Version: 1.0\r\n\r\n" + self.rfile.read(length))
            files, total = [], 0
            if not message.is_multipart():
                raise ValueError("Choose a folder or files first")
            for part in message.iter_parts():
                if part.get_param("name", header="content-disposition") != "files" or part.get_filename() is None:
                    continue
                filename = part.get_filename()
                relative = safe_upload_path(filename)
                data = part.get_payload(decode=True) or b""
                if len(data) > 1024 * 1024:
                    raise ValueError(f"{filename}: file exceeds the 1 MiB limit")
                total += len(data)
                if total > 25 * 1024 * 1024:
                    raise ValueError("Selected files exceed the 25 MiB total limit")
                files.append((relative, data))
                if len(files) > 5000:
                    raise ValueError("Selected folder contains more than 5,000 files")
            if not files:
                raise ValueError("Choose a folder or files first")
            with tempfile.TemporaryDirectory(prefix="vibesecops-fix-") as temporary:
                root = Path(temporary)
                seen = set()
                for relative, data in files:
                    if relative in seen:
                        raise ValueError(f"Duplicate selected path: {relative}")
                    seen.add(relative)
                    target = root.joinpath(*relative.parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                before = subprocess.run([sys.executable, "-m", "vibesecops", "source", str(root), "--fail-on", "none"],
                                        capture_output=True, text=True, timeout=30, check=False)
                if before.returncode not in (0, 1):
                    raise ValueError(before.stderr.strip() or "Initial source review could not complete")
                before_report = json.loads(before.stdout)
                coverage = before_report.get("coverage", {})
                if coverage.get("files_scanned", 0) == 0:
                    raise ValueError("No supported source files were found. Choose the project source folder or select files such as .py, .js, .ts, .tsx, .vue, .svelte, .astro or .html.")
                if coverage.get("truncated") or coverage.get("files_skipped", 0) or coverage.get("linked_directories_skipped", 0):
                    raise ValueError("The source review was incomplete because files were skipped or a scan limit was reached. Narrow the selection and retry so the fixed copy can be checked completely.")
                applied = apply_safe_fixes(root, before_report.get("findings", []))
                after = subprocess.run([sys.executable, "-m", "vibesecops", "source", str(root), "--fail-on", "none"],
                                       capture_output=True, text=True, timeout=30, check=False)
                if after.returncode not in (0, 1):
                    raise ValueError(after.stderr.strip() or "Verification review could not complete")
                after_report = json.loads(after.stdout)
                after_coverage = after_report.get("coverage", {})
                if after_coverage.get("truncated") or after_coverage.get("files_skipped", 0) or after_coverage.get("linked_directories_skipped", 0):
                    raise ValueError("The post-fix verification review was incomplete. No result package was created.")
                remaining = after_report.get("findings", [])
                verified = sum(not any(item.get("rule") == change["rule"] and
                                       item.get("location") == change["file"] and
                                       item.get("line") == change["line"] for item in remaining)
                               for change in applied)
                fix_count = len(applied)
                remaining_count = len(remaining)
                manifest = {"kind": "vibesecops_review_report", "safe_fixes_applied": applied,
                            "safe_fix_summary": {"applied": fix_count, "verified": verified,
                                                 "verification": "passed" if verified == fix_count else "review_required",
                                                 "findings_before": len(before_report.get("findings", [])),
                                                 "findings_after": remaining_count},
                            "before": before_report, "after": after_report,
                            "note": "Fixes use exact supported patterns on a temporary copy. Review each listed change and the complete before/after reports; findings outside supported patterns need manual work."}
                archive = BytesIO()
                with ZipFile(archive, "w", ZIP_DEFLATED) as package:
                    for relative, _ in files:
                        path = root.joinpath(*relative.parts)
                        if path.is_file():
                            package.write(path, relative.as_posix())
                    package.writestr("VIBESECOPS_REVIEW_REPORT.json", json.dumps(manifest, indent=2))
            body = archive.getvalue(); status = 200
        except Exception as error:
            body = json.dumps({"error": str(error)}).encode(); status = 400
        self.send_response(status)
        self.send_header("Content-Type", "application/zip" if status == 200 else "application/json; charset=utf-8")
        if status == 200:
            self.send_header("Content-Disposition", "attachment; filename=VibeSecOps-fixed-copy.zip")
            self.send_header("X-VibeSecOps-Fixes", str(fix_count))
            self.send_header("X-VibeSecOps-Verified", str(verified))
            self.send_header("X-VibeSecOps-Remaining", str(remaining_count))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(body)

    def log_message(self, *_): pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("VibeSecOps Security Review: http://127.0.0.1:8765", flush=True)
    webbrowser.open("http://127.0.0.1:8765")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


if __name__ == "__main__": main()
