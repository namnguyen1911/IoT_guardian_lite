"""Loopback-only, dependency-free web server for the offline interface."""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import json
from pathlib import Path
import secrets
import threading
import traceback
from urllib.parse import parse_qs, urlparse
import uuid
import webbrowser

from iot_guardian.pcap_reader import CaptureError
from .service import RULES, digest, execute


STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}
EXTENSIONS = {".pcap", ".pcapng", ".csv", ".json"}


class Application:
    def __init__(self, workspace):
        self.workspace = Path(workspace).resolve()
        self.token = secrets.token_urlsafe(32)
        self.jobs = {}
        self.lock = threading.Lock()

    def browse(self, relative="."):
        path = (self.workspace / relative).resolve()
        if not path.is_relative_to(self.workspace) or not path.is_dir():
            raise CaptureError("Choose a folder inside the project.")
        entries = []
        for entry in sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if entry.name.startswith(".") or entry.name in ("__pycache__", "node_modules"):
                continue
            if not entry.resolve().is_relative_to(self.workspace):
                continue
            if entry.is_dir() or entry.suffix.lower() in EXTENSIONS:
                entries.append({"name": entry.name, "path": entry.relative_to(self.workspace).as_posix(),
                                "directory": entry.is_dir(), "size": None if entry.is_dir() else entry.stat().st_size})
        return {"path": path.relative_to(self.workspace).as_posix(),
                "parent": path.parent.relative_to(self.workspace).as_posix() if path != self.workspace else None,
                "entries": entries}

    def demo(self):
        resource = files("iot_guardian_ui").joinpath("demo/evaluation.json")
        return json.loads(resource.read_text(encoding="utf-8"))

    def config(self):
        reference = json.loads(files("iot_guardian_ui").joinpath("demo/provenance.json").read_text(encoding="utf-8"))
        import iot_guardian
        core = Path(iot_guardian.__file__).parent
        expected_sources = reference["detector_source_sha256"]
        unchanged = (set(Path(name).name for name in expected_sources) == {p.name for p in core.glob("*.py")}
                     and all(digest(core / Path(name).name) == expected
                             for name, expected in expected_sources.items()))
        example_dir = self.workspace / "outputs" / "ui" / "example_inputs" / reference["source_baseline_sha256"][:12]
        example_dir.mkdir(parents=True, exist_ok=True)
        for name in ("evaluation_features.csv", "labels.csv", "baseline.json", "normal_training.csv"):
            data = files("iot_guardian_ui").joinpath("demo/" + name).read_bytes()
            target = example_dir / name
            if target.exists():
                if target.read_bytes() != data:
                    raise CaptureError("An example input was modified. Preserve it elsewhere and remove the modified example copy before reloading.")
            else:
                with target.open("xb") as output:
                    output.write(data)
        relative = example_dir.relative_to(self.workspace).as_posix()
        return {"token": self.token, "workspace": str(self.workspace),
                "rules": {k: {"name": v[0], "description": v[1]} for k, v in RULES.items()},
                "engine_unchanged": unchanged, "demo_name": "Wemo motion sensor",
                "demo_features": relative + "/evaluation_features.csv",
                "demo_labels": relative + "/labels.csv",
                "demo_baseline": relative + "/baseline.json",
                "demo_training": relative + "/normal_training.csv"}

    def start(self, options):
        if not isinstance(options, dict):
            raise CaptureError("Expected an analysis form.")
        with self.lock:
            if any(j["status"] == "running" for j in self.jobs.values()):
                raise CaptureError("An operation is already running. Wait for it to finish.")
            identifier = uuid.uuid4().hex
            out = self.workspace / "outputs" / "ui" / "runs" / identifier
            out.mkdir(parents=True)
            job = {"id": identifier, "status": "running", "message": "Preparing your analysis",
                   "created_utc": datetime.now(timezone.utc).isoformat(), "directory": out,
                   "result": None, "error": None}
            self.jobs[identifier] = job

        def run():
            try:
                result = execute(self.workspace, out, options, lambda msg: self.update(identifier, message=msg))
                self.update(identifier, status="complete", message="Analysis complete", result=result)
            except Exception as exc:
                (out / "error.log").write_text(traceback.format_exc(), encoding="utf-8")
                message = str(exc) if isinstance(exc, (CaptureError, OSError, ValueError)) else "The operation could not finish. See error.log in this run's output folder."
                self.update(identifier, status="failed", message="Operation stopped", error=message)

        threading.Thread(target=run, name="guardian-analysis", daemon=True).start()
        return {"id": identifier}

    def update(self, identifier, **values):
        with self.lock:
            self.jobs[identifier].update(values)

    def job(self, identifier):
        with self.lock:
            if identifier not in self.jobs:
                raise CaptureError("This run is not available in the current session.")
            job = self.jobs[identifier]
            data = {k: v for k, v in job.items() if k not in ("directory", "result")}
            if job["status"] == "complete":
                data["result"] = job["result"]
                data["downloads"] = [p.name for p in job["directory"].iterdir()
                                     if p.is_file() and p.suffix in (".json", ".csv")]
            return data


def make_server(workspace, port=8765):
    app = Application(workspace)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def send(self, status, data, content_type="application/json; charset=utf-8", download=None):
            if not isinstance(data, bytes):
                data = json.dumps(data, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            if download:
                self.send_header("Content-Disposition", f'attachment; filename="{download}"')
            self.end_headers()
            self.wfile.write(data)

        def valid_host(self):
            return self.headers.get("Host", "") in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}

        def do_GET(self):
            if not self.valid_host():
                self.send(403, {"error": "Open the local app address shown in the terminal."})
                return
            url = urlparse(self.path)
            try:
                if url.path in STATIC:
                    name, kind = STATIC[url.path]
                    self.send(200, files("iot_guardian_ui").joinpath("static/" + name).read_bytes(), kind)
                elif url.path == "/api/config":
                    self.send(200, app.config())
                elif url.path == "/api/files":
                    self.send(200, app.browse(parse_qs(url.query).get("path", ["."])[0]))
                elif url.path == "/api/demo":
                    self.send(200, app.demo())
                elif url.path.startswith("/api/jobs/"):
                    parts = url.path.strip("/").split("/")
                    identifier = parts[2]
                    job = app.job(identifier)
                    if len(parts) == 3:
                        self.send(200, job)
                    elif len(parts) == 5 and parts[3] == "download" and parts[4] in job.get("downloads", []):
                        path = app.jobs[identifier]["directory"] / parts[4]
                        self.send(200, path.read_bytes(), "application/octet-stream", parts[4])
                    else:
                        self.send(404, {"error": "File not found."})
                else:
                    self.send(404, {"error": "Page not found."})
            except (CaptureError, OSError, ValueError, KeyError) as exc:
                self.send(400, {"error": str(exc)})

        def do_POST(self):
            expected_origin = {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}
            if (not self.valid_host() or self.headers.get("Origin", next(iter(expected_origin))) not in expected_origin
                    or not secrets.compare_digest(self.headers.get("X-Guardian-Token", ""), app.token)):
                self.send(403, {"error": "Reload the local app before starting an operation."})
                return
            try:
                if self.path != "/api/jobs":
                    self.send(404, {"error": "Operation not found."})
                    return
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 262144:
                    raise CaptureError("The form is empty or too large.")
                self.send(202, app.start(json.loads(self.rfile.read(size))))
            except (CaptureError, OSError, ValueError) as exc:
                self.send(400, {"error": str(exc)})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.app = app
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="IoT Guardian Lite local browser interface")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--workspace", type=Path, default=Path.cwd(), help="Project/data root accessible to the app")
    parser.add_argument("--open-browser", action="store_true", help="Open the local app after starting")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535.")
    if not args.workspace.is_dir():
        parser.error("Workspace must be an existing directory.")
    try:
        server = make_server(args.workspace, args.port)
    except OSError as exc:
        print(f"Cannot start UI: {exc}. Try another --port.")
        return 1
    address = f"http://127.0.0.1:{server.server_port}"
    print(f"IoT Guardian Lite: {address}\nProject folder: {args.workspace.resolve()}\nPress Ctrl+C to stop. Keep this terminal open during analysis.", flush=True)
    if args.open_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
