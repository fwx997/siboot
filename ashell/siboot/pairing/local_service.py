"""Publish a pairing host to this device through Apple's public DNS-SD API.

LocalOnly registrations stay inside mDNSResponder and require no Wi-Fi
interface. iOS still decides whether this app may register the service;
NoAuth and asynchronous failures are reported, never treated as success.
"""

import ctypes as C
import select
import socket
import sys
import time

LOCAL_ONLY = 0xFFFFFFFF
SERVICE = b"_remotepairing-pairable-host._tcp"
REGISTERED = C.CFUNCTYPE(None, C.c_void_p, C.c_uint32, C.c_int32,
                        C.c_char_p, C.c_char_p, C.c_char_p, C.c_void_p)
RECORDED = C.CFUNCTYPE(None, C.c_void_p, C.c_void_p, C.c_uint32, C.c_int32, C.c_void_p)


def library():
    if sys.platform != "darwin":
        raise OSError("本机服务发布需要 a-Shell 的 iOS DNS-SD 接口。")
    lib = C.CDLL("/usr/lib/libdns_sd.dylib")
    definitions = {
        "DNSServiceCreateConnection": [C.POINTER(C.c_void_p)],
        "DNSServiceRegisterRecord": [C.c_void_p, C.POINTER(C.c_void_p), C.c_uint32, C.c_uint32,
                                     C.c_char_p, C.c_uint16, C.c_uint16, C.c_uint16, C.c_void_p,
                                     C.c_uint32, RECORDED, C.c_void_p],
        "DNSServiceRegister": [C.POINTER(C.c_void_p), C.c_uint32, C.c_uint32, C.c_char_p,
                               C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint16, C.c_uint16,
                               C.c_void_p, REGISTERED, C.c_void_p],
        "DNSServiceRefSockFD": [C.c_void_p],
        "DNSServiceProcessResult": [C.c_void_p],
        "DNSServiceRefDeallocate": [C.c_void_p],
    }
    for name, arguments in definitions.items():
        fn = getattr(lib, name)
        fn.argtypes = arguments
        fn.restype = None if name == "DNSServiceRefDeallocate" else C.c_int32
    return lib


def txt_record(fields):
    encoded = []
    for key, value in fields:
        data = (key + "=" + value).encode("utf8")
        if len(data) > 255:
            raise ValueError("DNS-SD TXT field is too long")
        encoded.append(bytes([len(data)]) + data)
    return b"".join(encoded)


class LocalService:
    id = "native-local"

    def __init__(self, instance, hostname, port, fields, address="10.7.0.1", api=None):
        self.api = api
        self.instance, self.hostname, self.port = instance, hostname, port
        self.txt, self.address = txt_record(fields), socket.inet_aton(address)
        self.refs = []
        self.confirmed = set()
        self.sent, self.failed, self.last_error = 0, 0, ""
        # ctypes callbacks must stay alive until every DNSServiceRef is closed.
        self.registered = REGISTERED(self._registered)
        self.recorded = RECORDED(self._recorded)

    def _result(self, kind, code):
        if code:
            self.failed += 1
            detail = "；a-Shell 未获得该服务的发布权限" if code in (-65555, -65570) else ""
            self.last_error = "本机配对服务发布失败：DNS-SD %d%s。" % (code, detail)
        else:
            self.confirmed.add(kind)
            self.sent = int(self.confirmed == {"address", "service"})

    def _registered(self, ref, flags, code, name, regtype, domain, context):
        self._result("service", code)

    def _recorded(self, ref, record, flags, code, context):
        self._result("address", code)

    def _check(self, code):
        if code:
            self._result("call", code)
            raise OSError(self.last_error)

    def open(self):
        self.api = self.api or library()
        connection, service, record = C.c_void_p(), C.c_void_p(), C.c_void_p()
        try:
            self._check(self.api.DNSServiceCreateConnection(C.byref(connection)))
            self.refs.append(connection)
            self._check(self.api.DNSServiceRegisterRecord(
                connection, C.byref(record), 0x20, LOCAL_ONLY, self.hostname.encode(), 1, 1,
                len(self.address), self.address, 120, self.recorded, None))
            self._check(self.api.DNSServiceRegister(
                C.byref(service), 0x8, LOCAL_ONLY, self.instance.encode(), SERVICE, b"local.",
                self.hostname.encode(), socket.htons(self.port), len(self.txt), self.txt,
                self.registered, None))
            self.refs.append(service)
            self._wait_ready()
        except BaseException:
            self.close()
            raise

    def _wait_ready(self):
        deadline = time.monotonic() + 3.0
        while not self.sent and not self.last_error and time.monotonic() < deadline:
            self.drain(0.1)
        if self.last_error or not self.sent:
            raise OSError(self.last_error or "系统未确认本机配对服务，已停止本次发布。")

    def send(self, packet):
        # The system owns the registration until close(); no multicast or
        # repeated UDP injection is needed for a LocalOnly service.
        return self.last_error or None

    def drain(self, timeout=0):
        sockets = {self.api.DNSServiceRefSockFD(ref): ref for ref in self.refs}
        if not sockets or any(fd < 0 for fd in sockets):
            return
        readable, _, _ = select.select(list(sockets), [], [], timeout)
        for fd in readable:
            self._check(self.api.DNSServiceProcessResult(sockets[fd]))

    def close(self):
        refs, self.refs = self.refs, []
        for ref in reversed(refs):
            self.api.DNSServiceRefDeallocate(ref)
