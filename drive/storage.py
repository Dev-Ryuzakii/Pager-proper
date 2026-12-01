"""Blob storage for Drive and Docs.

Blobs are write-once: every content change gets a new key, so document versions
stay recoverable and an approved download keeps pointing at exactly the bytes
that were approved. Keys look like ``org-<id>/<item id>/<random>``.

Only a local-disk backend exists today (``DRIVE_STORAGE_DIR``, default
``drive_storage/`` next to the backend). Writes go to a temp file, are fsynced,
then atomically renamed into place. Swap in an object store by providing the
same four methods.
"""

import hashlib
import os
import secrets
from typing import Optional, Tuple


class StorageError(Exception):
    pass


class LocalBlobStorage:
    def __init__(self, root: Optional[str] = None):
        self.root = os.path.abspath(root or os.environ.get("DRIVE_STORAGE_DIR") or "drive_storage")

    def _path(self, key: str) -> str:
        if not key or key.startswith("/") or ".." in key.split("/"):
            raise StorageError("Invalid storage key")
        path = os.path.abspath(os.path.join(self.root, key))
        if not path.startswith(self.root + os.sep):
            raise StorageError("Invalid storage key")
        return path

    @staticmethod
    def new_key(organization_id: int, item_id: str) -> str:
        return f"org-{int(organization_id)}/{item_id}/{secrets.token_hex(16)}"

    def put(self, key: str, data: bytes) -> Tuple[int, str]:
        """Store bytes under a new key. Returns (size, sha256)."""
        path = self._path(key)
        if os.path.exists(path):
            raise StorageError("Blob keys are write-once")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{secrets.token_hex(4)}.tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return len(data), hashlib.sha256(data).hexdigest()

    def get(self, key: str) -> bytes:
        try:
            with open(self._path(key), "rb") as fh:
                return fh.read()
        except FileNotFoundError as exc:
            raise StorageError("Blob not found") from exc

    def exists(self, key: str) -> bool:
        return os.path.exists(self._path(key))

    def delete(self, key: str) -> None:
        try:
            os.remove(self._path(key))
        except FileNotFoundError:
            pass


_storage: Optional[LocalBlobStorage] = None


def get_storage() -> LocalBlobStorage:
    global _storage
    if _storage is None:
        _storage = LocalBlobStorage()
    return _storage


def set_storage(storage: LocalBlobStorage) -> None:
    """Tests point this at a temp directory."""
    global _storage
    _storage = storage
