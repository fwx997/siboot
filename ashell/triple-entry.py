"""Run the complete recovery ZIP in a-Shell without extra shared files."""

import hashlib
import json
import os
from pathlib import Path
import sys
import zipfile

PREFIX = "siboot-local/"
IPA = "assets/LiveContainer+SideStore+SideInstaller.ipa"
ENGINE = "ashell/siboot.zip"


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def extract_checked(archive, member, expected, destination):
    info = archive.getinfo(member)
    if info.file_size != expected["bytes"]:
        raise ValueError("恢复包成员大小不符：" + member)
    if destination.is_file() and digest(destination) == expected["sha256"]:
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    pending = destination.with_name(destination.name + ".pending")
    value = hashlib.sha256()
    try:
        with archive.open(info) as source, pending.open("wb") as target:
            for chunk in iter(lambda: source.read(1 << 20), b""):
                value.update(chunk)
                target.write(chunk)
        if value.hexdigest() != expected["sha256"]:
            raise ValueError("恢复包校验失败，原缓存已保留：" + member)
        os.chmod(pending, 0o600)
        pending.replace(destination)
    finally:
        if pending.exists():
            pending.unlink()
    return True


def prepare(source, directory):
    directory.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as archive:
        if len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError("恢复包存在重复成员。")
        manifest = json.loads(archive.read(PREFIX + "manifest.json"))
        if manifest.get("kind") != "livecontainer-sidestore-sideinstaller":
            raise ValueError("请选择完整的三合一恢复 ZIP。")
        engine = manifest["ashell"]["engine"]
        target = directory / "app" / ("siboot-" + engine["sha256"][:16] + ".zip")
        extract_checked(archive, PREFIX + ENGINE, engine, target)
        ipa = directory / "downloads" / Path(IPA).name
        expected = manifest["resources"][IPA]
        extract_checked(archive, PREFIX + IPA, expected, ipa)
    value = {"build": manifest["host"]["build"], "ipa": str(ipa), "sha256": expected["sha256"],
             "bytes": expected["bytes"], "archive": str(source), "engine": str(target)}
    config = directory / "triple.json"
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf8")
    if not config.exists() or config.read_bytes() != encoded:
        temporary = config.with_suffix(".pending")
        temporary.write_bytes(encoded)
        os.chmod(temporary, 0o600)
        temporary.replace(config)
    return value


def main():
    if os.environ.get("TERM_PROGRAM") != "a-Shell":
        print("请在 a-Shell 或 a-Shell mini 中运行此入口；Open Minis 继续运行 install-local.sh。")
        return 2
    try:
        import cryptography  # noqa: F401: supplied by a-Shell, never downloaded here
        source = Path(sys.argv[0]).resolve()
        directory = Path(os.environ.get("SIBOOT_TRIPLE_HOME", str(Path.home() / "Documents/.siboot-triple")))
        local = prepare(source, directory)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, ImportError) as error:
        print("无法准备三合一：%s。文件同步未完成时请等待后重试；没有重新下载。" % error)
        return 1
    os.environ["SIBOOT_HOME"] = str(directory)
    os.environ["SIBOOT_TRIPLE"] = "1"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    for name in [name for name in sys.modules if name == "siboot" or name.startswith("siboot.")]:
        del sys.modules[name]
    sys.path.insert(0, local["engine"])
    from siboot import main as application
    print("三合一 %s · a-Shell 入口\n已校验本地完整包，安装及重试复用此包。" % local["build"])
    return application.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
