# -*- coding: utf-8 -*-
"""TCP Socket 仅发送应用层 Payload 的回归测试。"""

import json
import socket
import threading
import time
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from app import app, init_app, limiter
from backend.core.tcp_manager import ConnectionState, TCPConnectionManager
from routes.tcp_routes import _decode_socket_payload, _is_standard_fatal_tls_alert


init_app()


TLS_PAYLOAD = bytes.fromhex('16 03 01 00 02 01 00')


@pytest.fixture
def client():
    app.config['TESTING'] = True
    limiter.enabled = False
    with app.test_client() as test_client:
        yield test_client


def _start_receiver(expected_bytes):
    """启动本地 TCP 接收端，返回实际收到的应用层字节。"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    server.settimeout(5)
    result = {'data': b'', 'error': None}

    def receive():
        conn = None
        try:
            conn, _ = server.accept()
            conn.settimeout(3)
            chunks = []
            while sum(map(len, chunks)) < expected_bytes:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            result['data'] = b''.join(chunks)
        except Exception as exc:  # 测试断言中输出真实接收异常
            result['error'] = str(exc)
        finally:
            if conn is not None:
                conn.close()
            server.close()

    thread = threading.Thread(target=receive, daemon=True)
    thread.start()
    return server.getsockname()[1], result, thread


@pytest.mark.parametrize('packet_data,expected', [
    ({'srcport': '12345', 'flags': '0x00', 'payload': '16 03 01 00 02 01 00'}, TLS_PAYLOAD),
    ({'hex': 'FF FF'}, b'\xff\xff'),
    ({'text': 'ascii:TLS'}, b'TLS'),
    ({'payload': 'ascii:TLS'}, b'TLS'),
    ('test', b'test'),
    ([0x16, 0x03, 0x01], b'\x16\x03\x01'),
])
def test_decode_socket_payload(packet_data, expected):
    assert _decode_socket_payload(packet_data) == expected


@pytest.mark.parametrize('packet_data', [
    {'srcport': '12345', 'flags': '0x00'},
    {'payload': 'hex:0'},
    {'payload': 'hex:GG'},
])
def test_decode_socket_payload_rejects_invalid_input(packet_data):
    with pytest.raises(ValueError):
        _decode_socket_payload(packet_data)


def test_direct_socket_sends_only_hex_payload(client):
    port, received, thread = _start_receiver(len(TLS_PAYLOAD))
    response = client.post('/api/tcp/send', data=json.dumps({
        'target_ip': '127.0.0.1',
        'target_port': port,
        'packet_data': {
            'srcport': '12345',
            'dstport': str(port),
            'seq': '0',
            'ack': '0',
            'flags': '0x00',
            'window_size': '8192',
            'checksum': '0x0000',
            'options': '',
            'payload': TLS_PAYLOAD.hex(' '),
        },
        'count': 1,
        'interval': 0,
    }), content_type='application/json')
    thread.join(timeout=5)

    body = response.get_json()
    assert response.status_code == 200
    assert body['success'] is True, body
    assert body['total_sent'] == len(TLS_PAYLOAD)
    assert received['error'] is None
    assert received['data'] == TLS_PAYLOAD


def test_established_socket_sends_only_payload_not_tcp_header(client):
    port, received, thread = _start_receiver(len(TLS_PAYLOAD))
    handshake = client.post('/api/tcp/handshake', data=json.dumps({
        'target_ip': '127.0.0.1',
        'target_port': port,
        'mode': 'socket',
    }), content_type='application/json')
    handshake_body = handshake.get_json()
    assert handshake_body['success'] is True, handshake_body

    response = client.post('/api/tcp/attack', data=json.dumps({
        'conn_id': handshake_body['conn_id'],
        'packet_data': {
            'srcport': '12345',
            'dstport': str(port),
            'seq': '0',
            'ack': '0',
            'flags': '0x00',
            'window_size': '8192',
            'checksum': '0x0000',
            'options': '',
            'payload': TLS_PAYLOAD.hex(' '),
        },
        'count': 1,
        'interval': 0,
    }), content_type='application/json')
    thread.join(timeout=5)

    body = response.get_json()
    assert response.status_code == 200
    assert body['success'] is True, body
    assert received['error'] is None
    assert received['data'] == TLS_PAYLOAD

    client.post('/api/tcp/close', data=json.dumps({
        'conn_id': handshake_body['conn_id'],
    }), content_type='application/json')


def test_socket_connection_survives_frontend_status_poll_interval(client):
    payload = b'PING'
    port, received, thread = _start_receiver(len(payload))
    handshake = client.post('/api/tcp/handshake', json={
        'target_ip': '127.0.0.1',
        'target_port': port,
        'mode': 'socket',
    })
    handshake_body = handshake.get_json()
    assert handshake_body['success'] is True, handshake_body

    # 前端每两秒查询一次状态；跨过该周期后连接仍必须可查询、可发送。
    time.sleep(2.3)
    status = client.get(f"/api/tcp/status/{handshake_body['conn_id']}")
    assert status.status_code == 200
    assert status.get_json()['state'] == 'established'

    sent = client.post('/api/tcp/attack', json={
        'conn_id': handshake_body['conn_id'],
        'packet_data': {'payload': 'ascii:PING'},
        'count': 1,
        'interval': 0,
    })
    thread.join(timeout=5)

    assert sent.get_json()['success'] is True
    assert received['error'] is None
    assert received['data'] == payload
    client.post('/api/tcp/close', json={'conn_id': handshake_body['conn_id']})


def test_handshake_binds_selected_nic_before_connecting():
    manager = TCPConnectionManager()
    sock = Mock()
    interface_address = SimpleNamespace(
        family=socket.AF_INET,
        address='172.23.200.193',
    )
    with patch('backend.core.tcp_manager.socket.socket', return_value=sock), \
         patch('psutil.net_if_addrs', return_value={'以太网': [interface_address]}), \
         patch('backend.core.tcp_manager.threading.Thread') as thread:
        result = manager.one_click_handshake(
            '172.23.200.194', 80,
            mode='socket', interface='以太网',
        )

    assert result['success'] is True
    sock.bind.assert_called_once_with(('172.23.200.193', 0))
    sock.connect.assert_called_once_with(('172.23.200.194', 80))
    bind_index = sock.method_calls.index(call.bind(('172.23.200.193', 0)))
    connect_index = sock.method_calls.index(call.connect(('172.23.200.194', 80)))
    assert bind_index < connect_index
    thread.assert_called_once()


def test_direct_socket_accepts_frontend_interval_ms(client):
    sock = Mock()
    with patch('socket.socket', return_value=sock), \
         patch('routes.tcp_routes.time.sleep') as sleep:
        response = client.post('/api/tcp/send', json={
            'target_ip': '127.0.0.1',
            'target_port': 8080,
            'packet_data': {'payload': '0102'},
            'count': 2,
            'interval_ms': 25,
        })

    body = response.get_json()
    assert body['success'] is True, body
    assert body['success_count'] == 2
    assert body['total_sent'] == 4
    assert sock.sendall.call_count == 2
    sleep.assert_called_once_with(0.025)


def test_interface_ipv4_prefers_address_covering_target_network():
    addresses = [
        SimpleNamespace(
            family=socket.AF_INET,
            address='192.168.10.20',
            netmask='255.255.255.224',
        ),
        SimpleNamespace(
            family=socket.AF_INET,
            address='172.23.204.178',
            netmask='255.255.248.0',
        ),
    ]
    with patch('psutil.net_if_addrs', return_value={'笔记本无线网卡': addresses}):
        source_ip = TCPConnectionManager._interface_ipv4(
            '笔记本无线网卡', '172.23.200.194'
        )

    assert source_ip == '172.23.204.178'


def test_winerror_10065_is_host_unreachable_and_returns_selected_source():
    manager = TCPConnectionManager()
    sock = Mock()
    failure = OSError('套接字操作尝试一个无法连接的主机')
    failure.winerror = 10065
    sock.connect.side_effect = failure
    interface_address = SimpleNamespace(
        family=socket.AF_INET,
        address='10.187.233.154',
        netmask='255.255.255.0',
    )
    with patch('backend.core.tcp_manager.socket.socket', return_value=sock), \
         patch('psutil.net_if_addrs', return_value={'笔记本无线网卡': [interface_address]}):
        result = manager.one_click_handshake(
            '10.187.233.167', 443, mode='socket', interface='笔记本无线网卡'
        )

    assert result['success'] is False
    assert result['state'] == 'HOST_UNREACHABLE'
    assert result['error_code'] == 10065
    assert result['source_ip'] == '10.187.233.154'
    assert result['interface'] == '笔记本无线网卡'
    assert '主机不可达（WinError 10065）' in result['message']
    assert '这不是对端拒绝连接' in result['message']
    assert '热点/AP 客户端隔离' in result['message']
    sock.bind.assert_called_once_with(('10.187.233.154', 0))
    sock.close.assert_called_once()


def test_handshake_reuses_source_ip_selected_for_adb_firewall():
    manager = TCPConnectionManager()
    sock = Mock()
    with patch('backend.core.tcp_manager.socket.socket', return_value=sock), \
         patch.object(manager, '_interface_ipv4') as select_source, \
         patch('backend.core.tcp_manager.threading.Thread'):
        result = manager.one_click_handshake(
            '10.187.233.167', 443,
            mode='socket', interface='笔记本无线网卡',
            source_ip='10.187.233.154',
        )

    assert result['success'] is True
    select_source.assert_not_called()
    sock.bind.assert_called_once_with(('10.187.233.154', 0))
    assert result['source_ip'] == '10.187.233.154'


@pytest.mark.parametrize('record,expected', [
    ('1503030002026e', True),   # fatal / unsupported_extension
    ('15030300020228', True),   # fatal / handshake_failure
    ('15030300020100', False),  # warning / close_notify
    ('1503030002010a', False),  # warning / unexpected_message
    ('15030300020300', False),  # 非法 Alert level
    ('150303000302026e', False),  # Record 长度与实际内容不符
    ('1603030002026e', False),  # 非 Alert Content Type
    ('15ffff0002026e', False),  # 非法 Record Version
])
def test_standard_fatal_tls_alert_detection(record, expected):
    assert _is_standard_fatal_tls_alert(bytes.fromhex(record)) is expected


def test_fatal_alert_send_failure_does_not_wait_or_close(client):
    manager = TCPConnectionManager()
    sock = Mock()
    sock.sendall.side_effect = BrokenPipeError('模拟发送失败')
    manager.connections['fatal-fail'] = {
        'socket': sock,
        'state': ConnectionState.ESTABLISHED,
        'target_ip': '127.0.0.1',
        'target_port': 443,
        'created_at': datetime.now(),
        'last_activity': datetime.now(),
        'bytes_sent': 0,
        'bytes_received': 0,
        'packets_sent': 0,
        'error_count': 0,
        'mode': 'socket',
        'tls_enabled': False,
    }

    with patch('routes.tcp_routes.tcp_manager', manager), \
         patch('routes.tcp_routes.time.sleep'):
        response = client.post('/api/tcp/attack', json={
            'conn_id': 'fatal-fail',
            'packet_data': {'hex': '1503030002026e'},
            'count': 1,
            'interval': 0,
        })

    body = response.get_json()
    assert body['success'] is False
    assert body['fatal_alert_sent'] is False
    assert body['awaiting_peer_close'] is False
    assert body['peer_close_observed'] is False
    assert body['connection_alive'] is True
    sock.shutdown.assert_not_called()
    sock.close.assert_not_called()


def test_vehicle_fin_after_fatal_alert_drives_passive_close_and_status(client):
    """模拟车机先收 Alert、再发 FIN；工具之前不得主动结束 Socket。"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    server.settimeout(5)
    port = server.getsockname()[1]
    vehicle = {
        'data': b'', 'early_eof': None, 'fin_sent': False,
        'client_eof_after_fin': False, 'error': None,
    }

    def receive_alert_then_initiate_fin():
        conn = None
        try:
            conn, _ = server.accept()
            conn.settimeout(3)
            chunks = []
            while sum(map(len, chunks)) < 7:
                chunk = conn.recv(7 - sum(map(len, chunks)))
                if not chunk:
                    break
                chunks.append(chunk)
            vehicle['data'] = b''.join(chunks)

            # 给工具一个主动误关闭的机会；正确实现此处只能超时，不能读到 EOF。
            conn.settimeout(0.2)
            try:
                vehicle['early_eof'] = conn.recv(1) == b''
            except socket.timeout:
                vehicle['early_eof'] = False

            # 车机应用决定断连：先向工具发送 FIN，再等待工具被动完成关闭。
            conn.shutdown(socket.SHUT_WR)
            vehicle['fin_sent'] = True
            conn.settimeout(4)
            vehicle['client_eof_after_fin'] = conn.recv(1) == b''
        except Exception as exc:
            vehicle['error'] = str(exc)
        finally:
            if conn is not None:
                conn.close()
            server.close()

    thread = threading.Thread(target=receive_alert_then_initiate_fin, daemon=True)
    thread.start()
    handshake = client.post('/api/tcp/handshake', json={
        'target_ip': '127.0.0.1', 'target_port': port, 'mode': 'socket',
    })
    handshake_body = handshake.get_json()
    assert handshake_body['success'] is True, handshake_body
    conn_id = handshake_body['conn_id']

    try:
        sent = client.post('/api/tcp/attack', json={
            'conn_id': conn_id,
            'packet_data': {'hex': '1503030002026e'},
            'count': 1,
            'interval': 0,
        })
        sent_body = sent.get_json()
        assert sent_body['success'] is True, sent_body
        assert sent_body['fatal_alert_sent'] is True
        assert sent_body['total_sent'] == 7

        deadline = time.time() + 5
        while time.time() < deadline:
            status = client.get(f'/api/tcp/status/{conn_id}')
            if status.status_code == 410:
                break
            time.sleep(0.1)
        closure = status.get_json()
        assert status.status_code == 410, closure
        assert closure['close_initiator'] == 'peer'
        assert closure['close_signal'] == 'FIN'
        assert closure['reason'] == '对端已主动关闭连接（收到 FIN）'
    finally:
        if client.get(f'/api/tcp/status/{conn_id}').status_code == 200:
            client.post('/api/tcp/close', json={'conn_id': conn_id})

    thread.join(timeout=5)
    assert vehicle['error'] is None
    assert vehicle['data'] == bytes.fromhex('1503030002026e')
    assert vehicle['early_eof'] is False
    assert vehicle['fin_sent'] is True
    assert vehicle['client_eof_after_fin'] is True
