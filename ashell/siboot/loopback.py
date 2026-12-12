"""The app that loops 10.7.0.1 back to this iPhone, now that LocalDevVPN is
gone from the App Store (December 2026), as the page's Turn on Loopback
popup shows it: WireGuard, with Loopback.conf (saved in the Files app) and
siboot's own WireGuard server (device/wireguard.py). It works only while
siboot runs, and WireGuard stops in Airplane Mode.

LocalDevVPN still works where it's installed."""

from .device import wireguard

WIREGUARD_STORE = "https://apps.apple.com/app/id1441195209"


def info():
    """What the page's popup needs."""
    return {"wireguard_store": WIREGUARD_STORE, "conf": wireguard.CONFIG_NAME, "wireguard": wireguard.status()}
