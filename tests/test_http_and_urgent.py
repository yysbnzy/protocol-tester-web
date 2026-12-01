"""HTTP/1.x 组包、TLS 字段嵌套及 TCP Urgent Pointer 专项回归。"""

import socket
import threading

import pytest
from scapy.all import IP, TCP, Raw

from app import app, init_app, limiter
from backend.core.packet_assembler import PacketAssembler, build_http_message
from backend.core.scapy_sender import ScapyRawSender


init_app()


@pytest.fixture
def client():
    app.config['TESTING'] = True
    limiter.enabled = False
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def assembler():
    return PacketAssembler()


@pytest.fixture
def sender():
    return ScapyRawSender()


def _packet(result):
    assert result['success'] is True, result
    return bytes(result['packet_bytes'])


def test_http_request_auto_length_custom_headers_and_body(assembler):
    result = assembler.assemble('HTTP', {
        'message_type': 'Request',
        'method': 'POST',
        'uri': '/diag?ecu=1',
        'version': 'HTTP/1.1',
        'host': '192.168.2.20',
        'content_type': 'application/octet-stream',
        'connection': 'close',
        'headers': 'X-Test: alpha\r\nX-Empty:',
        'payload': 'hex:00010aff',
    })

    assert _packet(result) == (
        b'POST /diag?ecu=1 HTTP/1.1\r\n'
        b'Host: 192.168.2.20\r\n'
        b'Content-Type: application/octet-stream\r\n'
        b'Connection: close\r\n'
        b'Content-Length: 4\r\n'
        b'X-Test: alpha\r\nX-Empty:\r\n\r\n'
        b'\x00\x01\x0a\xff'
    )
    display = {item['name']: item['value'] for item in result['layers'][0]['fields']}
    assert display['Content-Length'] == 'auto'
    assert display['Body Length'] == '4'


def test_http_response_and_hex_prefix_body():
    message = build_http_message({
        'message_type': 'Response',
        'version': 'HTTP/1.0',
        'status_code': '404',
        'reason': 'Not Found',
        'payload': '0x414243',
    })

    assert message.startswith(b'HTTP/1.0 404 Not Found\r\n')
    assert b'Content-Length: 3\r\n' in message
    assert message.endswith(b'\r\n\r\nABC')


def test_http_illegal_start_line_and_header_without_colon(assembler):
    start_line = assembler.assemble('HTTP', {
        'start_line': 'BROKEN REQUEST LINE',
        'payload': '',
    }, illegal_fields=['start_line'])
    header = assembler.assemble('HTTP', {
        'headers': 'X-Broken',
        'payload': '',
    }, illegal_fields=['headers'])

    assert _packet(start_line).startswith(b'BROKEN REQUEST LINE\r\n')
    assert b'\r\nX-Broken\r\n\r\n' in _packet(header)


def test_http_legal_header_without_colon_is_rejected(assembler):
    result = assembler.assemble('HTTP', {'headers': 'X-Broken'})

    assert result['success'] is False
    assert 'Header 缺少冒号' in result['error']


def test_http_content_length_override_and_conflicting_lengths(assembler):
    mismatch = assembler.assemble('HTTP', {
        'content_length': '999',
        'payload': 'ABC',
    }, illegal_fields=['content_length'])
    conflict = assembler.assemble('HTTP', {
        'headers': 'Content-Length: 3\r\nContent-Length: 4',
        'payload': 'ABC',
    }, illegal_fields=['headers'])

    assert b'Content-Length: 999\r\n' in _packet(mismatch)
    assert b'Content-Length: 3\r\nContent-Length: 4\r\n' in _packet(conflict)


def test_http_transfer_encoding_normal_and_illegal_conflict(assembler):
    normal = assembler.assemble('HTTP', {
        'transfer_encoding': 'chunked',
        'payload': 'hex:340d0a414243440d0a300d0a0d0a',
    })
    conflict = assembler.assemble('HTTP', {
        'transfer_encoding': 'chunked',
        'content_length': '999',
        'payload': 'ABC',
    }, illegal_fields=['content_length'])

    normal_bytes = _packet(normal)
    conflict_bytes = _packet(conflict)
    assert b'Transfer-Encoding: chunked\r\n' in normal_bytes
    assert b'Content-Length:' not in normal_bytes
    assert normal_bytes.endswith(b'4\r\nABCD\r\n0\r\n\r\n')
    assert b'Transfer-Encoding: chunked\r\n' in conflict_bytes
    assert b'Content-Length: 999\r\n' in conflict_bytes


def test_http_single_protocol_builds_ipv4_tcp_80(sender):
    expected = b'GET / HTTP/1.1\r\nHost: vehicle\r\nContent-Length: 0\r\n\r\n'
    result = sender.build_multi_protocol_packet(['HTTP'], {
        'HTTP': {'host': 'vehicle', 'payload': ''},
    })

    assert result['success'] is True, result
    packet = IP(bytes(result['packet_bytes']))
    assert packet.dst == '192.168.1.1'
    assert packet[TCP].dport == 80
    assert packet[Raw].load == expected


def test_http_tls_raw_nests_http_once_without_encryption(sender):
    http = b'GET /secure HTTP/1.1\r\nHost: vehicle\r\nContent-Length: 0\r\n\r\n'
    result = sender.build_multi_protocol_packet(
        ['IP', 'TCP', 'TLS', 'HTTP'],
        {
            'IP': {'dst': '192.168.2.20'},
            'TCP': {'dstport': '443'},
            'HTTP': {'uri': '/secure', 'host': 'vehicle', 'payload': ''},
        },
    )

    assert result['success'] is True, result
    payload = IP(bytes(result['packet_bytes']))[TCP][Raw].load
    assert payload[:3] == b'\x17\x03\x03'
    assert int.from_bytes(payload[3:5], 'big') == len(http)
    assert payload[5:] == http
    assert payload.count(http) == 1
    assert [layer['name'] for layer in result['layers']] == [
        'IP', 'TCP', 'TLS Record', 'HTTP'
    ]


def test_http_over_udp_and_application_over_icmp_are_rejected(sender):
    udp = sender.build_multi_protocol_packet(['UDP', 'HTTP'], {})
    icmp = sender.build_multi_protocol_packet(['ICMP', 'HTTP'], {})

    assert udp['success'] is False
    assert '不能封装在 UDP' in udp['error']
    assert icmp['success'] is False
    assert '不能封装在 ICMP' in icmp['error']


def test_legacy_tcp_urgent_pointer_is_packed_at_offset_18():
    assembler = PacketAssembler()
    result = assembler.assemble('TCP', {
        'src_port': '1234',
        'dst_port': '80',
        'seq': '1000',
        'ack': '2000',
        'flags': '0x28',
        'urgent_pointer': '0xFFFF',
    })

    packet = _packet(result)
    assert packet[18:20] == b'\xff\xff'
    display = {item['name']: item['value'] for item in result['layers'][0]['fields']}
    assert display['Urgent Pointer'] == '65535'


def test_legacy_tcp_urgent_pointer_rejects_out_of_range_value():
    result = PacketAssembler().assemble('TCP', {'urgent_pointer': '0x10000'})

    assert result['success'] is False
    assert '必须在 0-65535 之间' in result['error']


def test_scapy_tcp_urgent_pointer_boundaries_and_flag_independence(sender):
    common = {
        'srcport': '1234',
        'dstport': '80',
        'seq': '1000',
        'ack': '2000',
        'options': '',
        'payload': '41424344',
    }
    urgent = sender.build_multi_protocol_packet(['IP', 'TCP'], {
        'TCP': {**common, 'flags': '0x28', 'urgent_pointer': '0xFFFF'},
    })
    unset = sender.build_multi_protocol_packet(['IP', 'TCP'], {
        'TCP': {**common, 'flags': '0x18', 'urgent_pointer': '16'},
    })
    invalid = sender.build_multi_protocol_packet(['IP', 'TCP'], {
        'TCP': {**common, 'urgent_pointer': '0x10000'},
    })

    assert urgent['success'] is True, urgent
    urgent_tcp = IP(bytes(urgent['packet_bytes']))[TCP]
    assert urgent_tcp.flags.U and urgent_tcp.flags.P
    assert urgent_tcp.urgptr == 65535
    assert urgent_tcp[Raw].load == b'ABCD'
    assert unset['success'] is True, unset
    unset_tcp = IP(bytes(unset['packet_bytes']))[TCP]
    assert not unset_tcp.flags.U
    assert unset_tcp.urgptr == 16
    assert invalid['success'] is False
    assert 'Urgent Pointer 必须在 0-65535 之间' in invalid['error']


def test_http_socket_sends_only_application_bytes_to_real_loopback(client):
    """真实本机 TCP 回环：验证 HTTP 路径，不连接任何车机或外部服务。"""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]
    received = []
    errors = []

    def receive_once():
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(3)
                received.append(connection.recv(65535))
        except Exception as exc:  # pragma: no cover - 失败由下方断言报告
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=receive_once, daemon=True)
    thread.start()
    try:
        message = (
            b'GET /socket HTTP/1.1\r\nHost: localhost\r\n'
            b'Content-Length: 4\r\n\r\nABCD'
        )
        assembled = client.post('/api/assemble', json={
            'protocol': 'HTTP',
            'fields': {
                'HTTP.method': 'GET',
                'HTTP.uri': '/socket',
                'HTTP.host': 'localhost',
                'HTTP.payload': 'ABCD',
            },
        }).get_json()
        assert assembled['success'] is True
        assert bytes(assembled['packet_bytes']) == message
        response = client.post('/api/tcp/send', json={
            'target_ip': '127.0.0.1',
            'target_port': port,
            'packet_data': {'payload': message.hex()},
            'use_tls': False,
        })
    finally:
        thread.join(timeout=6)
        listener.close()

    assert not thread.is_alive()
    assert not errors
    assert response.status_code == 200
    assert response.get_json()['success'] is True
    assert received == [message]
