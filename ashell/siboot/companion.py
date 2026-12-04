"""Preserve the three embedded apps' pairing and signing identity."""

import hashlib
import os
import plistlib
import time
import uuid
import zipfile

from . import crypto, der, handoff, state
from .apple import portal
from .device import services

HOST = "com.kdt.livecontainer"
INSTALLER = "com.frizzlem.sideinstaller"
INSTALLER_HOME = "/Documents/SideInstaller"
STORE_PREFS = "/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist"


def account_path(email):
    return hashlib.sha256(email.encode("utf8")).hexdigest() + "/key"


def matching(certs, key):
    if key is None:
        return None
    modulus = crypto.rsa_public_pkcs1(key)
    for item in certs:
        content = item.get("certContent")
        if not isinstance(content, bytes):
            continue
        try:
            info = der.cert_info(content)
            if info.not_after > time.time() and portal.spki_matches(info.spki, modulus):
                return portal.DevCert.listed(item, content, key)
        except ValueError:
            continue
    return None


def save_key(key):
    target = state.path("signing-key.der")
    data = crypto.rsa_to_der(key)
    if os.path.isfile(target):
        with open(target, "rb") as stream:
            previous = stream.read()
        if previous == data:
            return
        state.write_private(target + ".replaced-" + uuid.uuid4().hex, previous)
    state.write_private(target, data)


def remote_key(session, team, email, certs):
    relative = account_path(email)
    for base in (HOST, INSTALLER, "com.frizzle.sideinstaller"):
        try:
            afc = services.app_container(session, base + "." + team, False)
        except services.ServiceError:
            continue
        try:
            root = INSTALLER_HOME if base == HOST else ""
            key = key_in_container(afc, root, relative, certs)
            if key is not None:
                return key
        finally:
            afc.close()
    return None


def key_in_container(afc, home, relative, certs):
    for root in ("/Library/Application Support/isideload/", "/Documents/isideload/"):
        try:
            data = afc.read_file(home + root + relative, 16385)
        except services.ServiceError:
            continue
        if len(data) > 16384:
            continue
        try:
            key = crypto.rsa_from_der(data)
        except (ValueError, TypeError):
            continue
        if matching(certs, key):
            return key
    return None


def prepare_identity(ctx, session, email):
    """Reuse only a key matching the selected team's live certificate."""
    ctx.status("正在检查并复用已有签名证书")
    certs = ctx.portal.certificates(ctx.team.id)
    if matching(certs, portal.load_key()):
        return
    if not certs:
        return
    key = remote_key(session, ctx.team.id, email, certs)
    if key is None:
        raise RuntimeError("此团队已有证书，但未取得匹配私钥。请在“工具 → 证书”导入已有证书后重试；没有申请或撤销证书。")
    save_key(key)


def read_optional(afc, path, limit=4 << 20):
    try:
        return afc.read_file(path, limit)
    except services.ServiceError as error:
        if "AFC error 8" in str(error):
            return None
        raise


def write_atomic(afc, path, data):
    previous = read_optional(afc, path)
    if previous == data:
        return
    temporary = path + ".pending-siboot-" + uuid.uuid4().hex
    handoff.write_checked(afc, temporary, data)
    try:
        afc.rename(temporary, path)
    except BaseException:
        try:
            afc.remove(temporary)
        except services.ServiceError:
            pass
        raise


def update_preferences(afc, path, edit):
    previous = read_optional(afc, path)
    fields = plistlib.loads(previous) if previous else {}
    if not isinstance(fields, dict):
        raise ValueError("应用设置格式无效，已保留原文件。")
    edit(fields)
    write_atomic(afc, path, plistlib.dumps(fields, fmt=plistlib.FMT_BINARY))


def store_preferences(prefs, cert):
    prefs["isPairingReset"], prefs["activePairingProtocol"] = False, "rppairing"
    if prefs.get("LCCombinedBootstrapSeeded") is not True:
        prefs["LCCombinedBootstrapSeeded"] = prefs["LCCombinedBootstrapPending"] = True
    previous = prefs.get("LCCombinedBootstrapLastCertificateSerial")
    if previous and previous != cert.serial:
        prefs["LCCombinedBootstrapPending"] = True
    prefs["LCCombinedBootstrapLastCertificateSerial"] = cert.serial
    if prefs.get("LCCombinedBootstrapPending") is True:
        prefs["LCCombinedBootstrapCertificateSerial"] = cert.serial
        prefs["LCCombinedBootstrapCertificatePassword"] = cert.machine_id
    else:
        prefs.pop("LCCombinedBootstrapCertificateSerial", None)
        prefs.pop("LCCombinedBootstrapCertificatePassword", None)


def hand_over(session, prepared, record, email, cert):
    """Both embedded apps receive pairing; SideInstaller also receives the key."""
    with zipfile.ZipFile(prepared.source) as archive:
        prefix = prepared.executable.rsplit("/", 1)[0]
        name = prefix + "/Frameworks/SideInstallerApp.framework/Info.plist"
        if name not in archive.namelist():
            return
        installer_id = plistlib.loads(archive.read(name))["CFBundleIdentifier"]
    if installer_id not in (INSTALLER, "com.frizzle.sideinstaller"):
        raise ValueError("三合一中的 SideInstaller 标识不匹配。")
    afc = services.app_container(session, prepared.bundle_id, False)
    try:
        pairing = record.remote_only_xml()
        support = INSTALLER_HOME + "/Library/Application Support/"
        write_atomic(afc, support + "rp_pairing_file.plist", pairing)
        if read_optional(afc, support + "combined_pairing_file.plist") is not None:
            afc.remove(support + "combined_pairing_file.plist")
        key_path = support + "isideload/" + account_path(email)
        old = read_optional(afc, key_path, 16385)
        key_data = crypto.rsa_to_der(cert.key)
        if old and old != key_data:
            write_atomic(afc, key_path + ".replaced-siboot-" + uuid.uuid4().hex, old)
        write_atomic(afc, key_path, key_data)
        update_preferences(afc, INSTALLER_HOME + "/Library/Preferences/" + installer_id + ".plist",
                           lambda fields: fields.__setitem__("importedPairingFileName", "siboot-a-shell.plist"))
        update_preferences(afc, STORE_PREFS, lambda fields: store_preferences(fields, cert))
    finally:
        afc.close()
