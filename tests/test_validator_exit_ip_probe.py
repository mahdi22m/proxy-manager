import socket

import pytest

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.exit_ip_probe import ExitIPProbe
from proxy_manager.validator.exit_ip import ExitIPChecker
from proxy_manager.validator.models import CheckStatus


class FakeProxy:
    def __init__(
        self,
        ip="8.8.4.4",
        port=1080,
        protocol=ProxyProtocol.SOCKS5,
    ):
        self.ip = ip
        self.port = port
        self.protocol = protocol


class FakeStream:
    def __init__(self, response):
        self.response = bytearray(response)
        self.sent = []
        self.recv_sizes = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        self.recv_sizes.append(size)
        if not self.response:
            return b""
        result = bytes(self.response[:size])
        del self.response[:size]
        return result

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


class FakeTLSContext:
    def __init__(self, stream):
        self.stream = stream
        self.server_names = []

    def wrap_socket(self, stream, *, server_hostname):
        self.server_names.append(server_hostname)
        return self.stream


class FakeTransport:
    def __init__(self, stream):
        self.stream = stream
        self.calls = []

    class Tunnel:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self.stream

        def __exit__(self, exc_type, exc, tb):
            return False

    def open_tunnel(self, *args):
        self.calls.append(args)
        return self.Tunnel(self.stream)


def resolver_result(ip="8.8.8.8"):
    address = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, 443, 0, 0) if address == socket.AF_INET6 else (ip, 443)
    return [(address, socket.SOCK_STREAM, 6, "", sockaddr)]


def make_probe(response):
    stream = FakeStream(response)
    transport = FakeTransport(stream)
    tls = FakeTLSContext(stream)
    resolver_calls = []

    def resolver(host, port, *, type):
        resolver_calls.append((host, port, type))
        return resolver_result()

    probe = ExitIPProbe(
        transport,
        resolver=resolver,
        tls_context_factory=lambda: tls,
    )
    return probe, transport, stream, tls, resolver_calls


def test_probe_returns_public_exit_ip_through_proxy_tunnel():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 7\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, transport, stream, tls, resolver_calls = make_probe(response)

    result = probe(FakeProxy())

    assert result == "8.8.8.8"
    assert stream.recv_sizes == [4096]
    assert resolver_calls == [
        ("api.ipify.org", 443, socket.SOCK_STREAM)
    ]
    assert len(transport.calls) == 1

    proxy_ip, proxy_port, protocol, target_ip, target_port = transport.calls[0]
    assert proxy_ip == "8.8.4.4"
    assert proxy_port == 1080
    assert protocol == ProxyProtocol.SOCKS5
    assert str(target_ip) == "8.8.8.8"
    assert target_port == 443

    assert tls.server_names == ["api.ipify.org"]
    assert b"GET / HTTP/1.1\r\n" in stream.sent[0]
    assert b"Host: api.ipify.org\r\n" in stream.sent[0]


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "192.0.2.1",
        "224.0.0.1",
    ],
)
def test_probe_rejects_non_public_proxy_ip_before_resolution(ip):
    probe, transport, _, _, resolver_calls = make_probe(b"")

    with pytest.raises(ValueError, match="globally routable"):
        probe(FakeProxy(ip=ip))

    assert transport.calls == []
    assert resolver_calls == []


@pytest.mark.parametrize("port", [0, -1, 65536, True, "1080"])
def test_probe_rejects_invalid_proxy_port(port):
    probe, transport, _, _, resolver_calls = make_probe(b"")

    with pytest.raises(ValueError, match="Invalid proxy port"):
        probe(FakeProxy(port=port))

    assert transport.calls == []
    assert resolver_calls == []


def test_probe_rejects_dns_results_without_public_ip():
    stream = FakeStream(b"")
    transport = FakeTransport(stream)

    def resolver(host, port, *, type):
        return resolver_result("127.0.0.1")

    probe = ExitIPProbe(
        transport,
        resolver=resolver,
        tls_context_factory=lambda: FakeTLSContext(stream),
    )

    with pytest.raises(OSError, match="globally routable"):
        probe(FakeProxy())

    assert transport.calls == []


def test_probe_rejects_non_200_http_status():
    response = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="invalid status"):
        probe(FakeProxy())


def test_probe_rejects_malformed_http_header():
    response = b"HTTP/1.1 200 OK\r\ninvalid-header\r\n\r\n"
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="Malformed"):
        probe(FakeProxy())


def test_probe_rejects_chunked_response():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="Chunked"):
        probe(FakeProxy())


def test_probe_rejects_oversized_content_length():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 129\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="too large"):
        probe(FakeProxy())


def test_probe_rejects_oversized_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 129\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="too large"):
        probe(FakeProxy())

def test_probe_rejects_invalid_proxy_address():
    probe, transport, _, _, resolver_calls = make_probe(b"")

    with pytest.raises(ValueError, match="Invalid proxy IP"):
        probe(FakeProxy(ip="not-an-ip"))

    assert transport.calls == []
    assert resolver_calls == []


def test_exit_ip_checker_integrates_with_transport_probe():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 7\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, transport, _, _, resolver_calls = make_probe(response)

    checker = ExitIPChecker(
        probe=probe,
        allow_public_destinations=True,
    )

    result = checker.check(FakeProxy())

    assert result.status == CheckStatus.PASSED
    assert result.details["exit_ip"] == "8.8.8.8"
    assert result.details["matches_proxy_ip"] is False
    assert len(transport.calls) == 1
    assert len(resolver_calls) == 1


def test_disabled_checker_does_not_invoke_transport_probe():
    probe, transport, _, _, resolver_calls = make_probe(b"")

    checker = ExitIPChecker(
        probe=probe,
        allow_public_destinations=False,
    )

    result = checker.check(FakeProxy())

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "PUBLIC_DESTINATIONS_DISABLED"
    assert transport.calls == []
    assert resolver_calls == []


def test_probe_accepts_connection_close_delimited_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    assert probe(FakeProxy()) == "8.8.8.8"


def test_probe_rejects_oversized_connection_close_delimited_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        + b"x" * 129
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="too large"):
        probe(FakeProxy())


def test_probe_rejects_incomplete_response_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 8\r\n"
        b"\r\n"
        b"8.8."
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ConnectionResetError, match="Incomplete"):
        probe(FakeProxy())


def test_probe_rejects_non_chunked_transfer_encoding():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: gzip\r\n"
        b"Content-Length: 8\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="Transfer-Encoding"):
        probe(FakeProxy())


def test_probe_rejects_non_numeric_content_length():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: eight\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="Invalid HTTP Content-Length"):
        probe(FakeProxy())


def test_probe_accepts_chunked_response_with_trailer():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"4\r\n"
        b"8.8.\r\n"
        b"3;ext=value\r\n"
        b"8.8\r\n"
        b"0\r\n"
        b"X-Checksum: test\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    assert probe(FakeProxy()) == "8.8.8.8"


def test_probe_rejects_malformed_chunk_size():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"not-hex\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="chunk size"):
        probe(FakeProxy())


def test_probe_rejects_malformed_chunk_terminator():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"8\r\n"
        b"8.8.8.8"
        b"XX"
        b"0\r\n\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="chunk terminator"):
        probe(FakeProxy())


def test_probe_rejects_oversized_chunked_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"81\r\n"
        + b"x" * 129
        + b"\r\n0\r\n\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="too large"):
        probe(FakeProxy())


def test_probe_rejects_transfer_encoding_with_content_length():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Length: 8\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="conflicts"):
        probe(FakeProxy())

def test_probe_rejects_trailing_data_after_content_length():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 7\r\n"
        b"\r\n"
        b"8.8.8.8"
        b"unexpected"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="trailing"):
        probe(FakeProxy())


def test_probe_rejects_trailing_data_after_chunked_body():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"7\r\n"
        b"8.8.8.8\r\n"
        b"0\r\n"
        b"\r\n"
        b"unexpected"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="trailing"):
        probe(FakeProxy())


def test_probe_rejects_control_characters_in_chunk_trailer():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"7\r\n"
        b"8.8.8.8\r\n"
        b"0\r\n"
        b"X-Checksum: bad\x01value\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="control character"):
        probe(FakeProxy())


def test_probe_rejects_whitespace_before_header_colon():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length : 7\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="header"):
        probe(FakeProxy())


def test_probe_rejects_control_characters_in_header_value():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"X-Test: bad\x01value\r\n"
        b"Content-Length: 7\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="control character"):
        probe(FakeProxy())


def test_probe_rejects_invalid_header_name_characters():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Bad@Name: value\r\n"
        b"Content-Length: 7\r\n"
        b"\r\n"
        b"8.8.8.8"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="header"):
        probe(FakeProxy())


@pytest.mark.parametrize(
    "extension",
    [
        b";",
        b";=value",
        b";name=",
        b";bad name=value",
        b';name="unterminated',
        b';name="value"extra',
    ],
)
def test_probe_rejects_malformed_chunk_extensions(extension):
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"7" + extension + b"\r\n"
        b"8.8.8.8\r\n"
        b"0\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    with pytest.raises(ValueError, match="chunk"):
        probe(FakeProxy())


def test_probe_accepts_valid_chunk_extensions():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b'7;name=value;quoted="hello world"\r\n'
        b"8.8.8.8\r\n"
        b"0;finished=yes\r\n"
        b"\r\n"
    )
    probe, _, _, _, _ = make_probe(response)

    assert probe(FakeProxy()) == "8.8.8.8"
