"""The local three-app package, separate from upstream app downloads."""

import hashlib
import json
import os

from . import state


def active():
    return os.environ.get("SIBOOT_TRIPLE") == "1"


def default_build():
    return "livecontainer" if active() else "sideinstaller"


def local():
    with open(state.path("triple.json"), encoding="utf8") as stream:
        value = json.load(stream)
    path = value["ipa"]
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest() != value["sha256"] or os.path.getsize(path) != value["bytes"]:
        raise ValueError("三合一本地缓存校验失败，请重新运行同一完整 ZIP。")
    return value


def release():
    from . import catalog
    value = local()
    return catalog.Release(value["build"], "", value["sha256"], value["sha256"])


def download(progress):
    value = local()
    progress(value["bytes"], value["bytes"])
    return value["ipa"]


def cleanup_signed():
    if not active():
        return
    from . import install
    try:
        os.remove(install.signed_path())
    except OSError:
        pass
