"""Admit six reviewed QA files after original R7 source/input verification.

This helper never changes application/runtime files, input manifests or native
receipts. The controller calls apply only after private_beta.verify_inputs.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

PRODUCT = "001a96c7c232bcae4bbefb5c8ba5dfb5d45b58b2"
PRODUCT_TREE = "c0a87fb910b660dd570f17c68a89cc78eaf37df3"
QA_HEAD = "57a7dacd913c19971f7a071a49a13125a133145c"
QA_TREE = "c899f0dfc9f519d26c84907156aa6d6dccbcc755"
ORIGINAL_RUNNER = "70c7f3009cb6872e3b0887a7d62bd7bd748155e92e297ec2cbc5112d6e918ad7"
CONTROLLED_RUNNER = "dcdd33cada73fa3ca49b67b72424a17a74cd3c4ec296000a5f449b816bdaca5c"
FILES = (
    (
        "tests/integration/test_windows_desktop_upgrade.py",
        "M",
        48015,
        "6d8de5a2dabb1783ad6483ca9cfd5c828c714fc419544b4d22993fec91c32fa1",
        48961,
        "4ee554c414a436a2f75dc9a01fb647636cc95f131618ae874acfb483d31f8af0",
    ),
    (
        "tests/integration/test_windows_update_rollback.py",
        "M",
        51991,
        "ac9af4f9a97d73b4a5ddc8bdabadfd2e7f1e241069e420e719b6cc55c6bf848f",
        56222,
        "9d008144550e1d85de8b40dac7f634f6f3ae0c3ba9cb39c79b72d58133392742",
    ),
    (
        "tests/unit/test_windows_rollback_candidate_observation.py",
        "A",
        None,
        None,
        9458,
        "5c27927b0a688017ef99373ce5d0662c21440bed3148f2ea57162263abf62c3a",
    ),
    (
        "tests/unit/test_windows_rollback_cohort_observation.py",
        "A",
        None,
        None,
        7533,
        "ce02a81991e2859b792c4eb2b861f13175fb327ac8a3ee30f392954bea18899c",
    ),
    (
        "tests/unit/test_windows_rollback_recovery_task_xml.py",
        "A",
        None,
        None,
        5867,
        "dd0c5f9227a72cb131e8417d796f569260cc0058b347383f111fa00d17ac94cc",
    ),
    (
        "tests/unit/test_windows_upgrade_copy_observation.py",
        "A",
        None,
        None,
        9343,
        "d4455ddff4187c44f6a58e9580f76c6e8df918775536f1006c6ad8d65a22b84a",
    ),
)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ordinary(path, *, directory=False):
    require(
        path.is_absolute() and ".." not in path.parts, "Absolute owned path required"
    )
    for item in (path, *path.parents):
        info = item.lstat()
        require(
            not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & 0x400,
            "QA path alias refused",
        )
    info = path.stat()
    require(
        stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),
        "Ordinary QA path required",
    )


def contract():
    """Static reviewed contract, identical for every consumer/collector wrapper."""
    return {
        "schema_version": 1,
        "scope": "reviewed_qa_only_source_overlay_after_original_source_admission",
        "application_source_head": PRODUCT,
        "qa_head": QA_HEAD,
        "qa_parent": PRODUCT,
        "original_source_file_count": 828,
        "original_dependency_objects": 45,
        "original_source_admission": "private_beta.verify_inputs",
        "input_manifest": {
            "asset_id": 868179103,
            "bytes": 9965,
            "sha256": "7e2d03af9ccafbe32b907f4818143774ecb3da2426308b91135323c571003a07",
        },
        "original_gate_runner_sha256": ORIGINAL_RUNNER,
        "controlled_gate_runner_sha256": CONTROLLED_RUNNER,
        "helper_sha256": digest(Path(__file__).absolute()),
        "runtime_source_changed": False,
        "maintainer_qa_files": [
            {
                "path": "rollback/pending_boot.py",
                "mode": "100644",
                "original_bytes": 29312,
                "original_sha256": "436a358f64b93cb304412af12620ac523278d9c55148c2bb2affcfee50753de4",
                "qa_bytes": 29274,
                "qa_sha256": "80a82770dfa7a72bf6224b2951fe1ee91081baef60cb48ee74d583a6a1572471",
            }
        ],
        "files": [
            {
                "path": path,
                "status": status,
                "mode": "100644",
                "original_bytes": original_bytes,
                "original_sha256": original_sha,
                "qa_bytes": qa_bytes,
                "qa_sha256": qa_sha,
            }
            for path, status, original_bytes, original_sha, qa_bytes, qa_sha in FILES
        ],
    }


def child_environment():
    result = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("GIT_", "GH_", "GITHUB_", "ACTIONS_"))
        and not any(word in key.upper() for word in ("TOKEN", "PASSWORD", "SECRET"))
    }
    result.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_OPTIONAL_LOCKS="0",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_CONFIG_COUNT="0",
    )
    return result


def git(root, *arguments):
    executable = shutil.which("git")
    require(executable is not None, "Owned Git tool unavailable")
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        result = subprocess.run(
            [executable, *arguments],
            cwd=root,
            env=child_environment(),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=errors,
            timeout=15,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        require(
            output.tell() <= 8192 and errors.tell() <= 8192 and result.returncode == 0,
            "Bounded local Git observation failed",
        )
        output.seek(0)
        return output.read(8193)


def document(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "Duplicate original manifest key refused")
            value[key] = item
        return value

    def nonfinite(_value):
        raise ValueError("Nonfinite original manifest number refused")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def install_source(target, raw, original_sha):
    ordinary(target.parent, directory=True)
    if original_sha is None:
        require(
            not target.exists() and not target.is_symlink(),
            "New QA unit path already exists",
        )
        with target.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    else:
        ordinary(target)
        require(
            digest(target) == original_sha,
            "Original QA destination changed before replacement",
        )
        descriptor, temporary = tempfile.mkstemp(
            prefix=".k5-reviewed-qa-", suffix=".py", dir=target.parent
        )
        temporary = Path(temporary)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            ordinary(target)
            require(
                digest(target) == original_sha,
                "Original QA destination changed during replacement",
            )
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    ordinary(target)
    require(target.read_bytes() == raw, "QA source replacement readback differs")


def apply(product: Path, input_root: Path):
    """Apply exactly six source files after the controller's full original admission."""
    product, input_root = Path(product).absolute(), Path(input_root).absolute()
    ordinary(product, directory=True)
    ordinary(input_root, directory=True)
    require(product == input_root / "source", "Original admitted source root differs")
    manifest_path = input_root / "offline-input-manifest.json"
    ordinary(manifest_path)
    require(
        0 < manifest_path.stat().st_size <= 10 * 1024**2,
        "Original manifest exceeds bound",
    )
    raw_manifest = manifest_path.read_bytes()
    manifest = document(raw_manifest)
    require(
        manifest["source"]["commit"] == PRODUCT
        and manifest["source"]["tree"] == PRODUCT_TREE
        and len(manifest["source"]["files"]) == 828
        and len(manifest["inputs"]) == 45,
        "Original R7 source/input identity differs",
    )
    original = {row["path"]: row for row in manifest["source"]["files"]}
    require(len(original) == 828, "Duplicate original source member refused")
    root_value = os.environ.get("K5_RECOVERY_QA_ROOT", "")
    require(bool(root_value), "Explicit reviewed QA checkout required")
    qa_root = Path(root_value).absolute()
    ordinary(qa_root, directory=True)
    ordinary(qa_root / ".git", directory=True)
    require(
        not qa_root.is_relative_to(product) and not product.is_relative_to(qa_root),
        "QA checkout and original source must be separate",
    )
    require(
        git(qa_root, "rev-parse", "--verify", "HEAD").strip() == QA_HEAD.encode()
        and git(qa_root, "rev-parse", "--verify", "HEAD^").strip() == PRODUCT.encode()
        and git(qa_root, "rev-parse", "--verify", "HEAD^{tree}").strip()
        == QA_TREE.encode(),
        "Exact reviewed QA commit/parent/tree differs",
    )
    changed = git(
        qa_root,
        "diff-tree",
        "--no-commit-id",
        "--name-status",
        "--no-renames",
        "-r",
        "--no-ext-diff",
        "HEAD",
    )
    observed = [
        tuple(line.split("\t"))
        for line in changed.decode("utf-8", errors="strict").splitlines()
    ]
    require(
        sorted(observed) == sorted((row[1], row[0]) for row in FILES),
        "QA commit changed paths outside the six reviewed tests",
    )
    tree = git(qa_root, "ls-tree", "-r", "HEAD", "--", *[row[0] for row in FILES])
    modes = {}
    for line in tree.decode("utf-8", errors="strict").splitlines():
        metadata, path = line.split("\t", 1)
        mode, kind, blob = metadata.split(" ")
        require(
            path not in modes and mode == "100644" and kind == "blob",
            "QA Git mode/type differs",
        )
        modes[path] = blob
    require(set(modes) == {row[0] for row in FILES}, "QA Git source inventory differs")
    runner = Path(__file__).absolute().with_name("gate_runner.py")
    ordinary(runner)
    require(digest(runner) == CONTROLLED_RUNNER, "Controlled gate runner differs")
    pending = Path(__file__).absolute().parent / "rollback/pending_boot.py"
    ordinary(pending)
    require(
        pending.stat().st_size == 29274
        and digest(pending)
        == "80a82770dfa7a72bf6224b2951fe1ee91081baef60cb48ee74d583a6a1572471",
        "Controlled pending-boot JSON reader differs",
    )
    sources = []
    for path, status, original_bytes, original_sha, qa_bytes, qa_sha in FILES:
        source, target = qa_root / path, product / path
        ordinary(source)
        require(
            source.stat().st_size == qa_bytes and digest(source) == qa_sha,
            "Reviewed QA source bytes differ",
        )
        raw = source.read_bytes()
        require(
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            == modes[path],
            "QA checkout bytes and committed Git blob differ",
        )
        ordinary(target.parent, directory=True)
        if status == "M":
            ordinary(target)
            row = original.get("source/" + path)
            require(
                row is not None
                and row["bytes"] == original_bytes
                and row["sha256"] == original_sha
                and target.stat().st_size == original_bytes
                and digest(target) == original_sha,
                "Original admitted integration source differs",
            )
        else:
            require(
                "source/" + path not in original
                and not target.exists()
                and not target.is_symlink(),
                "New QA unit path exists in original source",
            )
        sources.append((target, raw, original_sha))
    for target, raw, original_sha in sources:
        install_source(target, raw, original_sha)
    require(
        manifest_path.read_bytes() == raw_manifest,
        "Original source/input manifest was rewritten",
    )
    return contract()
