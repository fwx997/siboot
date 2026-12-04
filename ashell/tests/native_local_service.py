"""macOS integration check for the exact DNS-SD calls used on cellular iOS.

This checks Apple's native registration and resolver, not iOS permissions.
"""

import ctypes as C
import json
import select
import socket
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from siboot.pairing import local_service

RESOLVED = C.CFUNCTYPE(None, C.c_void_p, C.c_uint32, C.c_uint32, C.c_int32,
                      C.c_char_p, C.c_char_p, C.c_uint16, C.c_uint16, C.c_void_p, C.c_void_p)


def main():
    instance = str(uuid.uuid4())
    host = "siboot-native-" + instance[:8] + ".local."
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3)
    service = local_service.LocalService(instance, host, listener.getsockname()[1],
                                          [("name", "siboot test")], address="127.0.0.1")
    resolved, reference = {}, C.c_void_p()
    def callback(ref, flags, interface, error, fullname, hostname, port, length, txt, context):
        resolved.update(error=error, interface=interface, host=hostname.decode() if hostname else None,
                        port=socket.ntohs(port))
    handler = RESOLVED(callback)
    try:
        service.open()
        api = service.api
        api.DNSServiceResolve.argtypes = [C.POINTER(C.c_void_p), C.c_uint32, C.c_uint32, C.c_char_p,
                                         C.c_char_p, C.c_char_p, RESOLVED, C.c_void_p]
        api.DNSServiceResolve.restype = C.c_int32
        error = api.DNSServiceResolve(C.byref(reference), 0, local_service.LOCAL_ONLY, instance.encode(),
                                     local_service.SERVICE, b"local.", handler, None)
        if error:
            raise OSError("DNSServiceResolve returned %d" % error)
        deadline = time.monotonic() + 5
        while not resolved and time.monotonic() < deadline:
            fd = api.DNSServiceRefSockFD(reference)
            if select.select([fd], [], [], 0.2)[0]:
                result = api.DNSServiceProcessResult(reference)
                if result:
                    raise OSError("Resolver failed: %d" % result)
        assert resolved.get("error") == 0, resolved
        assert resolved["host"].rstrip(".") == host.rstrip(".")
        assert resolved["port"] == listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", resolved["port"]), timeout=3) as client:
            accepted, _ = listener.accept()
            with accepted:
                client.sendall(b"local-service-test")
                assert accepted.recv(64) == b"local-service-test"
        print(json.dumps({"native_registration": True, "native_resolution": True,
                          "resolved_listener_connected": True, "ios_permissions_tested": False}))
    finally:
        if reference.value and service.api:
            service.api.DNSServiceRefDeallocate(reference)
        service.close()
        listener.close()


if __name__ == "__main__":
    main()
