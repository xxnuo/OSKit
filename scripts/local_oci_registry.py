#!/usr/bin/env python3
"""Zero-dependency multi-threaded OCI Distribution v2 local registry.

Supports large (1 GiB+) streaming chunked blob uploads, concurrent range
downloads, multi-level repository names, manifest media-type preservation,
and an automated end-to-end --self-test mode.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, BinaryIO

CHUNK_SIZE = 256 * 1024  # 256 KiB streaming buffer
MAX_MANIFEST_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap
API_VERSION_HEADER = "Docker-Distribution-Api-Version"
API_VERSION_VALUE = "registry/2.0"
DEFAULT_STORAGE_DIR = pathlib.Path(__file__).resolve().parent.parent / ".tmp" / "local-registry"
DEFAULT_TEST_DIR = pathlib.Path(__file__).resolve().parent.parent / ".tmp" / "test-registry"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
RANGE_REQ_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
CONTENT_RANGE_RE = re.compile(r"^(?:bytes\s+)?(\d+)-(\d+)(?:/(?:\d+|\*))?$", re.IGNORECASE)

# Distribution v2 routes (supports multi-level repository names such as a/b/c)
RE_CATALOG = re.compile(r"^/v2/_catalog$")
RE_TAGS_LIST = re.compile(r"^/v2/(.+)/tags/list$")
RE_BLOB = re.compile(r"^/v2/(.+)/blobs/(sha256:[0-9a-f]{64})$")
RE_UPLOADS_START = re.compile(r"^/v2/(.+)/blobs/uploads/?$")
RE_UPLOAD_SESSION = re.compile(r"^/v2/(.+)/blobs/uploads/([A-Za-z0-9._-]+)$")
RE_MANIFEST = re.compile(r"^/v2/(.+)/manifests/([^/]+)$")


def is_valid_repo_name(name: str) -> bool:
    """Validate repository name and block path traversal segments."""
    if not name or "\\" in name or "\x00" in name or name.startswith("/") or name.endswith("/"):
        return False
    parts = name.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            return False
        if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", part):
            return False
    return True


def is_valid_digest(digest: str) -> bool:
    return bool(DIGEST_RE.fullmatch(digest))


def is_valid_reference(ref: str) -> bool:
    return is_valid_digest(ref) or bool(TAG_RE.fullmatch(ref))


def atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_json(path: pathlib.Path, obj: Any) -> None:
    atomic_write_bytes(path, json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def repo_key(name: str) -> str:
    """Collision-free, traversal-proof key for arbitrary multi-level repo names."""
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def parse_range_header(header_val: str, total_size: int) -> tuple[int, int] | None:
    """Parse HTTP Range header into inclusive (start, end), or None if unsatisfiable."""
    m = RANGE_REQ_RE.fullmatch(header_val.strip())
    if not m or total_size <= 0:
        return None
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(start_s)
        if start >= total_size:
            return None
        if end_s:
            end = min(int(end_s), total_size - 1)
        else:
            end = total_size - 1
        if end < start:
            return None
    return start, end


class RegistryStore:
    """Thread-safe filesystem store for OCI blobs, resumable uploads, and manifests."""

    def __init__(self, storage_dir: pathlib.Path) -> None:
        self.root = storage_dir.resolve()
        self.blobs_dir = self.root / "blobs" / "sha256"
        self.uploads_dir = self.root / "uploads"
        self.repos_dir = self.root / "repos"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.repos_dir.mkdir(parents=True, exist_ok=True)
        self._meta_lock = threading.RLock()
        self._upload_locks: dict[str, threading.Lock] = {}

    def blob_path(self, digest: str) -> pathlib.Path:
        _, hex_part = digest.split(":", 1)
        return self.blobs_dir / hex_part

    def has_blob(self, digest: str) -> bool:
        return self.blob_path(digest).is_file()

    def blob_size(self, digest: str) -> int | None:
        p = self.blob_path(digest)
        try:
            return p.stat().st_size
        except FileNotFoundError:
            return None

    def temp_blob_path(self) -> pathlib.Path:
        return self.uploads_dir / f".mono-{os.getpid()}-{uuid.uuid4().hex}.tmp"

    def finalize_temp_blob(self, tmp_path: pathlib.Path, expected_digest: str, actual_digest: str) -> bool:
        if actual_digest != expected_digest:
            self._unlink_quiet(tmp_path)
            return False
        dst = self.blob_path(expected_digest)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with self._meta_lock:
            if dst.exists():
                self._unlink_quiet(tmp_path)
            else:
                os.replace(tmp_path, dst)
        return True

    def _get_upload_lock(self, upload_id: str) -> threading.Lock:
        with self._meta_lock:
            lock = self._upload_locks.get(upload_id)
            if lock is None:
                lock = threading.Lock()
                self._upload_locks[upload_id] = lock
            return lock

    def _drop_upload_lock(self, upload_id: str) -> None:
        with self._meta_lock:
            self._upload_locks.pop(upload_id, None)

    def _upload_paths(self, upload_id: str) -> tuple[pathlib.Path, pathlib.Path]:
        return (
            self.uploads_dir / f"{upload_id}.part",
            self.uploads_dir / f"{upload_id}.meta.json",
        )

    def create_upload(self, repo: str) -> str:
        upload_id = str(uuid.uuid4())
        part_path, meta_path = self._upload_paths(upload_id)
        part_path.parent.mkdir(parents=True, exist_ok=True)
        with open(part_path, "wb"):
            pass
        atomic_write_json(meta_path, {"repo": repo, "offset": 0, "created_at": time.time()})
        return upload_id

    def append_upload(
        self,
        repo: str,
        upload_id: str,
        writer_fn: Any,
        range_start: int | None = None,
    ) -> tuple[int, str | None]:
        """Execute streaming write into an active upload session.

        Returns (new_size, error_code). Error codes: 'NOT_FOUND', 'RANGE_INVALID'.
        """
        lock = self._get_upload_lock(upload_id)
        with lock:
            part_path, meta_path = self._upload_paths(upload_id)
            if not part_path.is_file() or not meta_path.is_file():
                return 0, "NOT_FOUND"
            meta = json.loads(meta_path.read_text("utf-8"))
            if meta.get("repo") != repo:
                return 0, "NOT_FOUND"

            current_size = part_path.stat().st_size
            if range_start is not None:
                if range_start < 0 or range_start > current_size:
                    return current_size, "RANGE_INVALID"
                seek_pos = range_start
            else:
                seek_pos = current_size

            with open(part_path, "r+b") as f:
                f.seek(seek_pos)
                writer_fn(f)
                f.flush()
                f.seek(0, os.SEEK_END)
                new_size = f.tell()

            meta["offset"] = new_size
            atomic_write_json(meta_path, meta)
            return new_size, None

    def complete_upload(
        self,
        repo: str,
        upload_id: str,
        expected_digest: str,
        writer_fn: Any | None = None,
        range_start: int | None = None,
    ) -> tuple[str | None, str | None]:
        """Optionally write trailing bytes, verify sha256 digest, and atomically commit blob.

        Returns (actual_digest, error_code). Error codes: 'NOT_FOUND', 'RANGE_INVALID', 'DIGEST_INVALID'.
        """
        lock = self._get_upload_lock(upload_id)
        try:
            with lock:
                part_path, meta_path = self._upload_paths(upload_id)
                if not part_path.is_file() or not meta_path.is_file():
                    return None, "NOT_FOUND"
                meta = json.loads(meta_path.read_text("utf-8"))
                if meta.get("repo") != repo:
                    return None, "NOT_FOUND"

                if writer_fn is not None:
                    current_size = part_path.stat().st_size
                    if range_start is not None:
                        if range_start < 0 or range_start > current_size:
                            return None, "RANGE_INVALID"
                        seek_pos = range_start
                    else:
                        seek_pos = current_size
                    with open(part_path, "r+b") as f:
                        f.seek(seek_pos)
                        writer_fn(f)
                        f.flush()

                actual_digest = sha256_file(part_path)
                if actual_digest != expected_digest:
                    self._unlink_quiet(part_path)
                    self._unlink_quiet(meta_path)
                    return actual_digest, "DIGEST_INVALID"

                dst = self.blob_path(expected_digest)
                dst.parent.mkdir(parents=True, exist_ok=True)
                with self._meta_lock:
                    if dst.exists():
                        self._unlink_quiet(part_path)
                    else:
                        os.replace(part_path, dst)
                self._unlink_quiet(meta_path)
                return actual_digest, None
        finally:
            self._drop_upload_lock(upload_id)

    def abort_upload(self, repo: str, upload_id: str) -> bool:
        lock = self._get_upload_lock(upload_id)
        try:
            with lock:
                part_path, meta_path = self._upload_paths(upload_id)
                if not meta_path.is_file():
                    return False
                meta = json.loads(meta_path.read_text("utf-8"))
                if meta.get("repo") != repo:
                    return False
                self._unlink_quiet(part_path)
                self._unlink_quiet(meta_path)
                return True
        finally:
            self._drop_upload_lock(upload_id)

    def _repo_dir(self, repo: str) -> pathlib.Path:
        return self.repos_dir / repo_key(repo)

    def _ensure_repo(self, repo: str) -> pathlib.Path:
        rdir = self._repo_dir(repo)
        (rdir / "manifests" / "digests").mkdir(parents=True, exist_ok=True)
        (rdir / "manifests" / "tags").mkdir(parents=True, exist_ok=True)
        meta_file = rdir / "repo.json"
        if not meta_file.is_file():
            atomic_write_json(meta_file, {"name": repo})
        return rdir

    def put_manifest(self, repo: str, reference: str, content_type: str, body: bytes) -> str:
        digest = f"sha256:{hashlib.sha256(body).hexdigest()}"
        _, hex_part = digest.split(":", 1)
        media_type = content_type.strip() or "application/vnd.oci.image.manifest.v1+json"
        meta = {
            "digest": digest,
            "media_type": media_type,
            "size": len(body),
        }
        with self._meta_lock:
            blob = self.blob_path(digest)
            if not blob.is_file():
                atomic_write_bytes(blob, body)
            rdir = self._ensure_repo(repo)
            atomic_write_json(rdir / "manifests" / "digests" / f"{hex_part}.json", meta)
            if not is_valid_digest(reference):
                tag_meta = dict(meta)
                tag_meta["tag"] = reference
                atomic_write_json(rdir / "manifests" / "tags" / f"{reference}.json", tag_meta)
        return digest

    def get_manifest_meta(self, repo: str, reference: str) -> dict[str, Any] | None:
        rdir = self._repo_dir(repo)
        with self._meta_lock:
            if is_valid_digest(reference):
                _, hex_part = reference.split(":", 1)
                meta_path = rdir / "manifests" / "digests" / f"{hex_part}.json"
            else:
                meta_path = rdir / "manifests" / "tags" / f"{reference}.json"
            if not meta_path.is_file():
                return None
            meta = json.loads(meta_path.read_text("utf-8"))
            if not self.has_blob(meta["digest"]):
                return None
            return meta

    def delete_manifest(self, repo: str, reference: str) -> bool:
        rdir = self._repo_dir(repo)
        with self._meta_lock:
            if not rdir.is_dir():
                return False
            if is_valid_digest(reference):
                _, hex_part = reference.split(":", 1)
                digest_meta = rdir / "manifests" / "digests" / f"{hex_part}.json"
                if not digest_meta.is_file():
                    return False
                digest_meta.unlink()
                tags_dir = rdir / "manifests" / "tags"
                if tags_dir.is_dir():
                    for tag_file in list(tags_dir.glob("*.json")):
                        try:
                            tm = json.loads(tag_file.read_text("utf-8"))
                            if tm.get("digest") == reference:
                                tag_file.unlink()
                        except (OSError, json.JSONDecodeError):
                            pass
                return True
            tag_meta = rdir / "manifests" / "tags" / f"{reference}.json"
            if not tag_meta.is_file():
                return False
            tag_meta.unlink()
            return True

    def list_repositories(self) -> list[str]:
        names: list[str] = []
        with self._meta_lock:
            if not self.repos_dir.is_dir():
                return names
            for entry in self.repos_dir.iterdir():
                repo_meta = entry / "repo.json"
                if not repo_meta.is_file():
                    continue
                digests_dir = entry / "manifests" / "digests"
                tags_dir = entry / "manifests" / "tags"
                has_manifests = (digests_dir.is_dir() and any(digests_dir.glob("*.json"))) or (
                    tags_dir.is_dir() and any(tags_dir.glob("*.json"))
                )
                if not has_manifests:
                    continue
                try:
                    names.append(json.loads(repo_meta.read_text("utf-8"))["name"])
                except (OSError, KeyError, json.JSONDecodeError):
                    continue
        names.sort()
        return names

    def list_tags(self, repo: str) -> list[str] | None:
        rdir = self._repo_dir(repo)
        with self._meta_lock:
            if not (rdir / "repo.json").is_file():
                return None
            tags_dir = rdir / "manifests" / "tags"
            if not tags_dir.is_dir():
                return []
            tags: list[str] = []
            for tag_file in tags_dir.glob("*.json"):
                try:
                    meta = json.loads(tag_file.read_text("utf-8"))
                    tag = meta.get("tag", tag_file.stem)
                    if self.has_blob(meta["digest"]):
                        tags.append(tag)
                except (OSError, KeyError, json.JSONDecodeError):
                    continue
            tags.sort()
            return tags

    @staticmethod
    def _unlink_quiet(path: pathlib.Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def paginate(items: list[str], query: dict[str, list[str]]) -> list[str]:
    last = query.get("last", [None])[0]
    if last is not None:
        items = [x for x in items if x > last]
    n_raw = query.get("n", [None])[0]
    if n_raw is not None:
        try:
            n = int(n_raw)
            if n >= 0:
                items = items[:n]
        except ValueError:
            pass
    return items


class RegistryHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "OSKitLocalRegistry/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"[registry] {self.address_string()} - {format % args}\n")

    @property
    def store(self) -> RegistryStore:
        return self.server.store  # type: ignore[attr-defined]

    def _send_common_headers(self, content_length: int, content_type: str | None = None) -> None:
        self.send_header(API_VERSION_HEADER, API_VERSION_VALUE)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._send_common_headers(len(body), "application/json")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self._write_safe(body)

    def _send_error_json(
        self,
        status: int,
        code: str,
        message: str,
        detail: Any = None,
        head_only: bool = False,
    ) -> None:
        err: dict[str, Any] = {"code": code, "message": message}
        if detail is not None:
            err["detail"] = detail
        # Never break HTTP/1.1 keep-alive framing: omit body on HEAD requests.
        self._send_json(status, {"errors": [err]}, head_only=head_only)

    def _send_empty(self, status: int, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self._send_common_headers(0)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _write_safe(self, data: bytes) -> bool:
        try:
            self.wfile.write(data)
            return True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
            return False

    def _is_chunked_request(self) -> bool:
        te = self.headers.get("Transfer-Encoding", "")
        return "chunked" in te.lower()

    def _stream_request_body(self, out: BinaryIO, hasher: Any | None = None, max_bytes: int | None = None) -> int:
        """Stream HTTP request body (Content-Length or chunked) directly to `out`."""
        total = 0
        if self._is_chunked_request():
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise ValueError("unexpected EOF in chunked request body")
                size_str = line.split(b";", 1)[0].strip()
                chunk_len = int(size_str, 16)
                if chunk_len == 0:
                    # Consume trailing headers up to blank line
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                remaining = chunk_len
                while remaining > 0:
                    buf = self.rfile.read(min(CHUNK_SIZE, remaining))
                    if not buf:
                        raise ValueError("unexpected EOF inside chunked data")
                    total += len(buf)
                    if max_bytes is not None and total > max_bytes:
                        raise OverflowError("request body exceeds allowed limit")
                    out.write(buf)
                    if hasher is not None:
                        hasher.update(buf)
                    remaining -= len(buf)
                # Consume CRLF after chunk payload
                crlf = self.rfile.read(2)
                if crlf not in (b"\r\n", b"\n"):
                    raise ValueError("missing CRLF after chunked payload")
            return total

        cl_header = self.headers.get("Content-Length")
        if cl_header is None:
            return 0
        remaining = int(cl_header)
        if remaining < 0:
            raise ValueError("negative Content-Length")
        if max_bytes is not None and remaining > max_bytes:
            raise OverflowError("request body exceeds allowed limit")
        while remaining > 0:
            buf = self.rfile.read(min(CHUNK_SIZE, remaining))
            if not buf:
                raise ValueError("unexpected EOF in request body")
            total += len(buf)
            out.write(buf)
            if hasher is not None:
                hasher.update(buf)
            remaining -= len(buf)
        return total

    def _has_request_body(self) -> bool:
        if self._is_chunked_request():
            return True
        cl_header = self.headers.get("Content-Length")
        if cl_header is None:
            return False
        try:
            return int(cl_header) > 0
        except ValueError:
            return False

    def _parse_content_range_start(self) -> tuple[int | None, bool]:
        raw = self.headers.get("Content-Range")
        if not raw:
            return None, True
        m = CONTENT_RANGE_RE.fullmatch(raw.strip())
        if not m:
            return None, False
        start, end = int(m.group(1)), int(m.group(2))
        if end < start:
            return None, False
        return start, True

    def _parse_target(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    def _serve_blob(self, digest: str, head_only: bool) -> None:
        p = self.store.blob_path(digest)
        try:
            total_size = p.stat().st_size
        except FileNotFoundError:
            self._send_error_json(404, "BLOB_UNKNOWN", f"blob unknown: {digest}", head_only=head_only)
            return

        range_hdr = self.headers.get("Range")
        if range_hdr and not head_only:
            parsed = parse_range_header(range_hdr, total_size)
            if parsed is None:
                self.send_response(416)
                self._send_common_headers(0)
                self.send_header("Content-Range", f"bytes */{total_size}")
                self.end_headers()
                return
            start, end = parsed
            length = end - start + 1
            self.send_response(206)
            self._send_common_headers(length, "application/octet-stream")
            self.send_header("Docker-Content-Digest", digest)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
            self.end_headers()
        else:
            start = 0
            length = total_size
            self.send_response(200)
            self._send_common_headers(length, "application/octet-stream")
            self.send_header("Docker-Content-Digest", digest)
            self.send_header("Accept-Ranges", "bytes")
            self.end_headers()

        if head_only:
            return

        remaining = length
        try:
            with open(p, "rb") as f:
                if start:
                    f.seek(start)
                while remaining > 0:
                    chunk = f.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    if not self._write_safe(chunk):
                        return
                    remaining -= len(chunk)
        except FileNotFoundError:
            self.close_connection = True

    def _serve_manifest(self, repo: str, ref: str, head_only: bool) -> None:
        meta = self.store.get_manifest_meta(repo, ref)
        if meta is None:
            self._send_error_json(404, "MANIFEST_UNKNOWN", f"manifest unknown: {repo}:{ref}", head_only=head_only)
            return
        digest = meta["digest"]
        media_type = meta["media_type"]
        p = self.store.blob_path(digest)
        try:
            size = p.stat().st_size
        except FileNotFoundError:
            self._send_error_json(404, "MANIFEST_UNKNOWN", f"manifest blob missing: {digest}", head_only=head_only)
            return
        self.send_response(200)
        self._send_common_headers(size, media_type)
        self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if head_only:
            return
        with open(p, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                if not self._write_safe(chunk):
                    return

    def do_GET(self) -> None:  # noqa: N802
        self._handle_get_or_head(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_get_or_head(head_only=True)

    def _handle_get_or_head(self, head_only: bool) -> None:
        path, query = self._parse_target()

        if path in ("/v2/", "/v2"):
            self._send_json(200, {}, head_only=head_only)
            return

        if RE_CATALOG.fullmatch(path):
            repos = paginate(self.store.list_repositories(), query)
            self._send_json(200, {"repositories": repos}, head_only=head_only)
            return

        m = RE_TAGS_LIST.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            if not is_valid_repo_name(repo):
                self._send_error_json(400, "NAME_INVALID", f"invalid repository name: {repo}", head_only=head_only)
                return
            tags = self.store.list_tags(repo)
            if tags is None:
                self._send_error_json(404, "NAME_UNKNOWN", f"repository unknown: {repo}", head_only=head_only)
                return
            self._send_json(200, {"name": repo, "tags": paginate(tags, query)}, head_only=head_only)
            return

        m = RE_BLOB.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            digest = m.group(2)
            if not is_valid_repo_name(repo):
                self._send_error_json(400, "NAME_INVALID", f"invalid repository name: {repo}", head_only=head_only)
                return
            self._serve_blob(digest, head_only=head_only)
            return

        m = RE_MANIFEST.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            ref = urllib.parse.unquote(m.group(2))
            if not is_valid_repo_name(repo) or not is_valid_reference(ref):
                self._send_error_json(400, "NAME_INVALID", f"invalid manifest path: {repo}:{ref}", head_only=head_only)
                return
            self._serve_manifest(repo, ref, head_only=head_only)
            return

        self._send_error_json(404, "UNSUPPORTED", f"route not found: {path}", head_only=head_only)

    def do_POST(self) -> None:  # noqa: N802
        path, query = self._parse_target()
        m = RE_UPLOADS_START.fullmatch(path)
        if not m:
            self._send_error_json(404, "UNSUPPORTED", f"route not found: {path}")
            return
        repo = urllib.parse.unquote(m.group(1))
        if not is_valid_repo_name(repo):
            self._send_error_json(400, "NAME_INVALID", f"invalid repository name: {repo}")
            return

        digest = query.get("digest", [None])[0]
        if digest is not None:
            if not is_valid_digest(digest):
                self._send_error_json(400, "DIGEST_INVALID", f"invalid digest: {digest}")
                return
            tmp_path = self.store.temp_blob_path()
            hasher = hashlib.sha256()
            try:
                with open(tmp_path, "wb") as f:
                    self._stream_request_body(f, hasher=hasher)
            except (ValueError, OverflowError) as exc:
                self.store._unlink_quiet(tmp_path)
                self._send_error_json(400, "BLOB_UPLOAD_INVALID", str(exc))
                return
            actual = f"sha256:{hasher.hexdigest()}"
            if not self.store.finalize_temp_blob(tmp_path, digest, actual):
                self._send_error_json(
                    400,
                    "DIGEST_INVALID",
                    f"digest mismatch: expected {digest}, got {actual}",
                )
                return
            self._send_empty(
                201,
                {
                    "Location": f"/v2/{repo}/blobs/{digest}",
                    "Docker-Content-Digest": digest,
                },
            )
            return

        upload_id = self.store.create_upload(repo)
        self._send_empty(
            202,
            {
                "Location": f"/v2/{repo}/blobs/uploads/{upload_id}",
                "Docker-Upload-UUID": upload_id,
                "Range": "0-0",
            },
        )

    def do_PATCH(self) -> None:  # noqa: N802
        path, _ = self._parse_target()
        m = RE_UPLOAD_SESSION.fullmatch(path)
        if not m:
            self._send_error_json(404, "UNSUPPORTED", f"route not found: {path}")
            return
        repo = urllib.parse.unquote(m.group(1))
        upload_id = m.group(2)
        if not is_valid_repo_name(repo) or not UUID_RE.fullmatch(upload_id):
            self._send_error_json(400, "BLOB_UPLOAD_INVALID", "invalid repository or upload uuid")
            return
        range_start, ok = self._parse_content_range_start()
        if not ok:
            self._send_error_json(416, "BLOB_UPLOAD_INVALID", "invalid Content-Range header")
            return

        stream_err: list[str] = []

        def writer(f: BinaryIO) -> None:
            try:
                self._stream_request_body(f)
            except (ValueError, OverflowError) as exc:
                stream_err.append(str(exc))

        new_size, err = self.store.append_upload(repo, upload_id, writer, range_start=range_start)
        if err == "NOT_FOUND":
            self._send_error_json(404, "BLOB_UPLOAD_UNKNOWN", f"upload not found: {upload_id}")
            return
        if err == "RANGE_INVALID":
            self._send_error_json(416, "BLOB_UPLOAD_INVALID", "Content-Range start beyond offset")
            return
        if stream_err:
            self._send_error_json(400, "BLOB_UPLOAD_INVALID", stream_err[0])
            return

        range_end = max(0, new_size - 1)
        self._send_empty(
            202,
            {
                "Location": f"/v2/{repo}/blobs/uploads/{upload_id}",
                "Docker-Upload-UUID": upload_id,
                "Range": f"0-{range_end}",
            },
        )

    def do_PUT(self) -> None:  # noqa: N802
        path, query = self._parse_target()

        m = RE_UPLOAD_SESSION.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            upload_id = m.group(2)
            if not is_valid_repo_name(repo) or not UUID_RE.fullmatch(upload_id):
                self._send_error_json(400, "BLOB_UPLOAD_INVALID", "invalid repository or upload uuid")
                return
            digest = query.get("digest", [None])[0]
            if not digest or not is_valid_digest(digest):
                self._send_error_json(400, "DIGEST_INVALID", f"missing or invalid digest: {digest}")
                return
            range_start, ok = self._parse_content_range_start()
            if not ok:
                self._send_error_json(416, "BLOB_UPLOAD_INVALID", "invalid Content-Range header")
                return

            stream_err: list[str] = []

            def writer(f: BinaryIO) -> None:
                try:
                    self._stream_request_body(f)
                except (ValueError, OverflowError) as exc:
                    stream_err.append(str(exc))

            writer_fn = writer if self._has_request_body() else None
            actual, err = self.store.complete_upload(
                repo,
                upload_id,
                digest,
                writer_fn=writer_fn,
                range_start=range_start,
            )
            if err == "NOT_FOUND":
                self._send_error_json(404, "BLOB_UPLOAD_UNKNOWN", f"upload not found: {upload_id}")
                return
            if err == "RANGE_INVALID":
                self._send_error_json(416, "BLOB_UPLOAD_INVALID", "Content-Range start beyond offset")
                return
            if stream_err:
                self._send_error_json(400, "BLOB_UPLOAD_INVALID", stream_err[0])
                return
            if err == "DIGEST_INVALID":
                self._send_error_json(
                    400,
                    "DIGEST_INVALID",
                    f"digest mismatch: expected {digest}, got {actual}",
                )
                return

            self._send_empty(
                201,
                {
                    "Location": f"/v2/{repo}/blobs/{digest}",
                    "Docker-Content-Digest": digest,
                },
            )
            return

        m = RE_MANIFEST.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            ref = urllib.parse.unquote(m.group(2))
            if not is_valid_repo_name(repo) or not is_valid_reference(ref):
                self._send_error_json(400, "NAME_INVALID", f"invalid manifest path: {repo}:{ref}")
                return
            buf = bytearray()

            class _BytesWriter:
                def write(self, data: bytes) -> int:
                    buf.extend(data)
                    return len(data)

            try:
                self._stream_request_body(_BytesWriter(), max_bytes=MAX_MANIFEST_BYTES)  # type: ignore[arg-type]
            except OverflowError as exc:
                self._send_error_json(413, "MANIFEST_INVALID", str(exc))
                return
            except ValueError as exc:
                self._send_error_json(400, "MANIFEST_INVALID", str(exc))
                return

            body = bytes(buf)
            computed_digest = f"sha256:{hashlib.sha256(body).hexdigest()}"
            if is_valid_digest(ref) and ref != computed_digest:
                self._send_error_json(
                    400,
                    "DIGEST_INVALID",
                    f"manifest digest mismatch: expected {ref}, got {computed_digest}",
                )
                return
            content_type = self.headers.get("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            digest = self.store.put_manifest(repo, ref, content_type, body)
            self._send_empty(
                201,
                {
                    "Location": f"/v2/{repo}/manifests/{ref}",
                    "Docker-Content-Digest": digest,
                },
            )
            return

        self._send_error_json(404, "UNSUPPORTED", f"route not found: {path}")

    def do_DELETE(self) -> None:  # noqa: N802
        path, _ = self._parse_target()
        m = RE_MANIFEST.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            ref = urllib.parse.unquote(m.group(2))
            if not is_valid_repo_name(repo) or not is_valid_reference(ref):
                self._send_error_json(400, "NAME_INVALID", f"invalid manifest path: {repo}:{ref}")
                return
            if not self.store.delete_manifest(repo, ref):
                self._send_error_json(404, "MANIFEST_UNKNOWN", f"manifest unknown: {repo}:{ref}")
                return
            self._send_empty(202)
            return

        m = RE_UPLOAD_SESSION.fullmatch(path)
        if m:
            repo = urllib.parse.unquote(m.group(1))
            upload_id = m.group(2)
            if not is_valid_repo_name(repo) or not UUID_RE.fullmatch(upload_id):
                self._send_error_json(400, "BLOB_UPLOAD_INVALID", "invalid repository or upload uuid")
                return
            if not self.store.abort_upload(repo, upload_id):
                self._send_error_json(404, "BLOB_UPLOAD_UNKNOWN", f"upload not found: {upload_id}")
                return
            self._send_empty(204)
            return

        self._send_error_json(404, "UNSUPPORTED", f"route not found: {path}")


class LocalOCIRegistryServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: RegistryStore,
        quiet: bool = False,
    ) -> None:
        self.store = store
        self.quiet = quiet
        super().__init__(server_address, RegistryHandler)


def write_port_file(port_file: pathlib.Path, port: int) -> None:
    atomic_write_bytes(port_file, f"{port}\n".encode("utf-8"))


def _http_req(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _http_chunked_patch(port: int, path: str, chunks: list[bytes], start_offset: int) -> tuple[int, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        total = sum(len(c) for c in chunks)
        conn.putrequest("PATCH", path)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Range", f"{start_offset}-{start_offset + total - 1}")
        conn.endheaders()
        for c in chunks:
            conn.send(f"{len(c):x}\r\n".encode("ascii"))
            conn.send(c)
            conn.send(b"\r\n")
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}
    finally:
        conn.close()


def run_self_test() -> int:
    test_dir = DEFAULT_TEST_DIR
    if test_dir.exists():
        shutil.rmtree(test_dir)
    test_dir.mkdir(parents=True, exist_ok=True)
    port_file = test_dir / "registry.port"
    store = RegistryStore(test_dir / "storage")
    server = LocalOCIRegistryServer(("127.0.0.1", 0), store, quiet=True)
    port = server.server_address[1]
    write_port_file(port_file, port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        assert int(port_file.read_text("utf-8").strip()) == port, "port-file mismatch"

        # 1. GET /v2/ ping
        st, hdrs, _ = _http_req(port, "GET", "/v2/")
        assert st == 200, f"/v2/ status={st}"
        assert hdrs.get(API_VERSION_HEADER.lower()) == API_VERSION_VALUE

        # Multi-level repo name + sibling prefix collision check
        repo_deep = "oskit/ci/rk-linux-amd64"
        repo_prefix = "oskit/ci"

        # 2. Monolithic POST upload (?digest=...)
        mono_data = os.urandom(384 * 1024 + 17)
        mono_digest = f"sha256:{hashlib.sha256(mono_data).hexdigest()}"
        st, hdrs, _ = _http_req(
            port,
            "POST",
            f"/v2/{repo_deep}/blobs/uploads/?digest={urllib.parse.quote(mono_digest, safe='')}",
            body=mono_data,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert st == 201, f"monolithic POST status={st}"
        assert hdrs.get("docker-content-digest") == mono_digest

        # 3. Two-step POST -> PUT (matches oskit-image default push flow)
        two_step_data = os.urandom(128 * 1024)
        two_step_digest = f"sha256:{hashlib.sha256(two_step_data).hexdigest()}"
        st, hdrs, _ = _http_req(port, "POST", f"/v2/{repo_prefix}/blobs/uploads/")
        assert st == 202, f"two-step POST status={st}"
        loc = hdrs["location"]
        assert hdrs.get("docker-upload-uuid")
        st, hdrs, _ = _http_req(
            port,
            "PUT",
            f"{loc}?digest={urllib.parse.quote(two_step_digest, safe='')}",
            body=two_step_data,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert st == 201, f"two-step PUT status={st}"
        assert hdrs.get("docker-content-digest") == two_step_digest

        # 4. Chunked PATCH (including Transfer-Encoding: chunked) + PUT
        part1 = os.urandom(1536 * 1024)
        part2 = os.urandom(1536 * 1024)
        part3 = os.urandom(1024 * 1024 + 33)
        part4 = os.urandom(512 * 1024)  # sent as final PUT body
        full_blob = part1 + part2 + part3 + part4
        full_digest = f"sha256:{hashlib.sha256(full_blob).hexdigest()}"

        st, hdrs, _ = _http_req(port, "POST", f"/v2/{repo_deep}/blobs/uploads/")
        assert st == 202
        loc = hdrs["location"]

        st, hdrs, _ = _http_req(
            port,
            "PATCH",
            loc,
            body=part1,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Range": f"0-{len(part1) - 1}",
            },
        )
        assert st == 202 and hdrs.get("range") == f"0-{len(part1) - 1}", f"PATCH 1 failed: {st} {hdrs}"

        st, hdrs = _http_chunked_patch(
            port,
            hdrs["location"],
            [part2[: 300 * 1024], part2[300 * 1024 :]],
            len(part1),
        )
        off2 = len(part1) + len(part2)
        assert st == 202 and hdrs.get("range") == f"0-{off2 - 1}", f"chunked PATCH 2 failed: {st} {hdrs}"

        st, hdrs, _ = _http_req(
            port,
            "PATCH",
            hdrs["location"],
            body=part3,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Range": f"bytes {off2}-{off2 + len(part3) - 1}",
            },
        )
        off3 = off2 + len(part3)
        assert st == 202 and hdrs.get("range") == f"0-{off3 - 1}", f"PATCH 3 failed: {st} {hdrs}"

        st, hdrs, _ = _http_req(
            port,
            "PUT",
            f"{hdrs['location']}?digest={urllib.parse.quote(full_digest, safe='')}",
            body=part4,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert st == 201 and hdrs.get("docker-content-digest") == full_digest, f"final PUT failed: {st}"

        # 5. Digest mismatch rejection
        bad_digest = "sha256:" + "0" * 64
        st, _, _ = _http_req(
            port,
            "POST",
            f"/v2/{repo_deep}/blobs/uploads/?digest={urllib.parse.quote(bad_digest, safe='')}",
            body=b"corrupt-data",
        )
        assert st == 400, f"expected 400 for digest mismatch, got {st}"

        # 6. HEAD, GET, Range (206), invalid Range (416)
        st, hdrs, _ = _http_req(port, "HEAD", f"/v2/{repo_deep}/blobs/{full_digest}")
        assert st == 200
        assert int(hdrs["content-length"]) == len(full_blob)
        assert hdrs.get("docker-content-digest") == full_digest

        st, hdrs, body = _http_req(
            port,
            "GET",
            f"/v2/{repo_deep}/blobs/{full_digest}",
            headers={"Range": "bytes=1024-500000"},
        )
        assert st == 206, f"expected 206, got {st}"
        assert body == full_blob[1024:500001]
        assert hdrs.get("content-range") == f"bytes 1024-500000/{len(full_blob)}"

        st, _, _ = _http_req(
            port,
            "GET",
            f"/v2/{repo_deep}/blobs/{full_digest}",
            headers={"Range": f"bytes={len(full_blob) + 10}-{len(full_blob) + 20}"},
        )
        assert st == 416, f"expected 416, got {st}"

        # 7. 8 concurrent full downloads verifying SHA-256 integrity
        def download_and_verify(_idx: int) -> str:
            code, r_hdrs, data = _http_req(port, "GET", f"/v2/{repo_deep}/blobs/{full_digest}")
            assert code == 200, f"concurrent GET status={code}"
            got = f"sha256:{hashlib.sha256(data).hexdigest()}"
            assert got == full_digest and r_hdrs.get("docker-content-digest") == full_digest
            return got

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(download_and_verify, range(8)))
        assert len(results) == 8

        # 8. Manifest PUT / HEAD / GET preserving exact Content-Type across all 3 formats
        manifest_cases = [
            (
                repo_deep,
                "v1",
                "application/vnd.oci.image.manifest.v1+json",
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oskit.vm.config.v1+json",
                        "digest": mono_digest,
                        "size": len(mono_data),
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.oskit.vm.disk.chunk.v1.raw+zstd",
                            "digest": full_digest,
                            "size": len(full_blob),
                        }
                    ],
                },
            ),
            (
                repo_deep,
                "docker-v2",
                "application/vnd.docker.distribution.manifest.v2+json",
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "config": {
                        "mediaType": "application/vnd.docker.container.image.v1+json",
                        "digest": mono_digest,
                        "size": len(mono_data),
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                            "digest": full_digest,
                            "size": len(full_blob),
                        }
                    ],
                },
            ),
            (
                repo_prefix,
                "multiarch",
                "application/vnd.oci.image.index.v1+json",
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [],
                },
            ),
        ]

        saved_digests: dict[tuple[str, str], str] = {}
        for repo, tag, media_type, doc in manifest_cases:
            raw = json.dumps(doc, separators=(",", ":")).encode("utf-8")
            expected_digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
            st, hdrs, _ = _http_req(
                port,
                "PUT",
                f"/v2/{repo}/manifests/{tag}",
                body=raw,
                headers={"Content-Type": media_type},
            )
            assert st == 201, f"PUT manifest {repo}:{tag} status={st}"
            assert hdrs.get("docker-content-digest") == expected_digest
            saved_digests[(repo, tag)] = expected_digest

            st, hdrs, _ = _http_req(port, "HEAD", f"/v2/{repo}/manifests/{tag}")
            assert st == 200
            assert hdrs.get("content-type") == media_type
            assert hdrs.get("docker-content-digest") == expected_digest

            st, hdrs, got_body = _http_req(port, "GET", f"/v2/{repo}/manifests/{expected_digest}")
            assert st == 200
            assert hdrs.get("content-type") == media_type
            assert got_body == raw

        # 9. _catalog and tags/list (including pagination)
        st, _, cat_raw = _http_req(port, "GET", "/v2/_catalog")
        assert st == 200
        repos = json.loads(cat_raw)["repositories"]
        assert repos == sorted([repo_prefix, repo_deep]), f"unexpected catalog: {repos}"

        st, _, tags_raw = _http_req(port, "GET", f"/v2/{repo_deep}/tags/list")
        assert st == 200
        assert json.loads(tags_raw) == {"name": repo_deep, "tags": ["docker-v2", "v1"]}

        st, _, page_raw = _http_req(port, "GET", f"/v2/{repo_deep}/tags/list?n=1&last=docker-v2")
        assert st == 200
        assert json.loads(page_raw)["tags"] == ["v1"]

        # 10. DELETE by tag and by digest
        st, _, _ = _http_req(port, "DELETE", f"/v2/{repo_deep}/manifests/docker-v2")
        assert st == 202
        st, _, _ = _http_req(port, "GET", f"/v2/{repo_deep}/manifests/docker-v2")
        assert st == 404

        v1_digest = saved_digests[(repo_deep, "v1")]
        st, _, _ = _http_req(port, "DELETE", f"/v2/{repo_deep}/manifests/{v1_digest}")
        assert st == 202
        st, _, _ = _http_req(port, "HEAD", f"/v2/{repo_deep}/manifests/{v1_digest}")
        assert st == 404
        st, _, _ = _http_req(port, "GET", f"/v2/{repo_deep}/manifests/v1")
        assert st == 404

        print(
            json.dumps(
                {
                    "status": "PASS",
                    "port": port,
                    "checks": [
                        "v2_ping",
                        "multilevel_repo_isolation",
                        "monolithic_post_upload",
                        "two_step_post_put_upload",
                        "chunked_patch_and_te_chunked_upload",
                        "digest_mismatch_400",
                        "blob_head_range_206_416",
                        "concurrent_8_downloads_sha256",
                        "manifest_oci_v1_docker_v2_index_content_type",
                        "catalog_and_tags_pagination",
                        "manifest_delete_tag_and_digest",
                    ],
                },
                ensure_ascii=False,
            )
        )
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        if test_dir.exists():
            shutil.rmtree(test_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local OCI Distribution v2 Registry (stdlib-only)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Bind port, 0 for ephemeral (default: 5000)")
    parser.add_argument("--port-file", type=pathlib.Path, default=None, help="Write bound port to file")
    parser.add_argument(
        "--storage-dir",
        type=pathlib.Path,
        default=DEFAULT_STORAGE_DIR,
        help=f"Registry storage directory (default: {DEFAULT_STORAGE_DIR})",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request stderr logs")
    parser.add_argument("--self-test", action="store_true", help="Run full self-test in .tmp/test-registry/")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.self_test:
        return run_self_test()

    store = RegistryStore(args.storage_dir)
    server = LocalOCIRegistryServer((args.host, args.port), store, quiet=args.quiet)
    bound_port = server.server_address[1]
    if args.port_file is not None:
        write_port_file(args.port_file.resolve(), bound_port)

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        if not stop_event.is_set():
            stop_event.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    print(
        f"local_oci_registry listening on http://{args.host}:{bound_port} (storage={store.root})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
