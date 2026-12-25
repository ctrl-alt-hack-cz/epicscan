"""Reproducible file and directory checks for trusted, stationary inputs."""
import hashlib
import os


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: str) -> tuple[str, int, list]:
    """Content digest of the staged target, plus refusal reasons (symlinks, escapes)."""
    problems, h, count = [], hashlib.sha256(), 0
    real_root = os.path.realpath(root)
    if os.path.islink(root) or not os.path.isdir(root):
        return h.hexdigest(), 0, ["expected a real directory"]
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: problems.append(str(e))):
        dirnames.sort()
        for name in dirnames:
            if os.path.islink(os.path.join(dirpath, name)):
                problems.append(f"symlinked directory not allowed: {os.path.relpath(os.path.join(dirpath, name), root)}")
        for name in sorted(filenames):
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                problems.append(f"symlink not allowed: {rel}")
                continue
            if not os.path.isfile(p):
                problems.append(f"not a regular file: {rel}")
                continue
            if os.path.commonpath([os.path.realpath(p), real_root]) != real_root:
                problems.append(f"path escapes target: {rel}")
                continue
            h.update(rel.encode() + b"\0" + sha256_file(p).encode() + b"\n")
            count += 1
    return h.hexdigest(), count, problems
