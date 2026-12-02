# -*- coding: utf-8 -*-
"""ADB 动态设备发现、无线配对与高层交互测试。"""

import subprocess
from unittest.mock import patch

import pytest

from app import app, init_app, limiter
from backend.core.adb_listener import ADBListenerManager


init_app()


def _completed(returncode=0, stdout='', stderr=''):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_discover_dynamic_wireless_and_pairing_ports():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout=(
            'List of devices attached\n'
            'ABC123 device usb:1-1 product:car\n'
            '192.168.3.4:44033 device product:phone\n'
        )),
        _completed(stdout=(
            'List of discovered mdns services\n'
            'adb-phone _adb-tls-pairing._tcp. 192.168.3.4:37001\n'
            'adb-phone _adb-tls-connect._tcp. 192.168.3.4:44033\n'
        )),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses):
        result = manager.list_devices()

    assert result['devices'][0]['connection_type'] == 'wired'
    assert result['devices'][1]['serial'] == '192.168.3.4:44033'
    assert result['pairable'][0]['port'] == 37001
    assert result['connectable'][0]['port'] == 44033


def test_pair_then_auto_discover_connection_port():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='Successfully paired to 192.168.3.4:37001'),
        _completed(stdout='List of devices attached\n'),
        _completed(stdout='adb-phone _adb-tls-connect._tcp. 192.168.3.4:44033\n'),
        _completed(stdout='connected to 192.168.3.4:44033'),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.connect_device(
            'pair', '192.168.3.4', pair_port=37001, pair_code='123456'
        )

    assert result['success'] is True
    assert result['serial'] == '192.168.3.4:44033'
    assert result['status']['connection_type'] == 'wireless_pair'
    assert run.call_args_list[-1].args[0][-2:] == ['connect', '192.168.3.4:44033']


def test_high_port_can_listen_without_root():
    manager = ADBListenerManager()
    responses = [
        _completed(returncode=1, stderr='adbd cannot run as root in production builds'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1),
        _completed(stdout='4567\n'),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses), \
         patch('backend.core.adb_listener.time.sleep'):
        result = manager.ensure_listener(
            '192.168.3.4', 8080,
            serial='192.168.3.4:44033', connection_type='wireless_pair'
        )

    assert result['success'] is True
    assert result['use_root'] is False
    assert result['status']['listener_active'] is True
    assert result['status']['adb_port'] == 44033


def test_adb_connect_api_runs_listener_after_connection():
    app.config['TESTING'] = True
    limiter.enabled = False
    status = {
        'connected': True, 'serial': '192.168.3.4:44033',
        'connection_type': 'wireless_pair', 'target_ip': '192.168.3.4',
        'adb_port': 44033, 'listener_active': True, 'listener_port': 8080,
    }
    with app.test_client() as client, \
         patch('routes.adb_routes.adb_listener.connect_device', return_value={
             'success': True, 'events': ['ADB 已连接'],
             'serial': '192.168.3.4:44033', 'status': status,
         }), \
         patch('routes.adb_routes.adb_listener.ensure_listener', return_value={
             'success': True, 'events': ['监听成功'], 'status': status,
         }) as listener:
        response = client.post('/api/adb/connect', json={
            'method': 'pair', 'target_ip': '192.168.3.4', 'target_port': 8080,
            'pair_port': 37001, 'pair_code': '123456',
        })

    assert response.get_json()['success'] is True
    assert response.get_json()['status'] == status
    assert listener.call_args.kwargs['serial'] == '192.168.3.4:44033'


def test_pair_recovery_with_connect_port_skips_repeated_pair():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run',
               return_value=_completed(stdout='connected to 192.168.3.4:44033')) as run:
        result = manager.connect_device(
            'pair', '192.168.3.4', connect_port=44033,
        )

    assert result['success'] is True
    assert run.call_count == 1
    assert run.call_args.args[0][-2:] == ['connect', '192.168.3.4:44033']
    assert '跳过重复配对' in result['events'][0]


def test_mdns_wireless_serial_is_not_classified_as_wired():
    manager = ADBListenerManager()
    serial = 'adb-cd52e60d-PwmtE8._adb-tls-connect._tcp'
    devices_output = _completed(stdout=(
        'List of devices attached\n'
        f'{serial} device product:phone\n'
    ))
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', return_value=devices_output):
        inventory = manager.list_devices(discover=False)
        wired_result = manager.connect_device(
            'wired', '192.168.3.4', serial=serial
        )

    assert inventory['devices'][0]['connection_type'] == 'wireless'
    assert wired_result['success'] is False
    assert '有线 ADB 设备' in wired_result['events'][-1]


def test_su_c_fallback_is_reused_for_listener_commands():
    manager = ADBListenerManager()
    serial = 'adb-cd52e60d-PwmtE8._adb-tls-connect._tcp'
    responses = [
        _completed(returncode=1, stderr='adbd cannot run as root in production builds'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.ensure_listener(
            '192.168.3.4', 80, serial=serial, connection_type='wireless'
        )

    assert result['success'] is True
    assert manager._root_methods[serial] == 'su_c'
    assert run.call_args_list[-1].args[0][-1].startswith('su -c ')
    assert any('su -c id' in event for event in result['events'])


def test_plain_su_receives_commands_through_stdin_and_is_reused():
    manager = ADBListenerManager()
    serial = 'adb-cd52e60d-PwmtE8._adb-tls-connect._tcp'
    responses = [
        _completed(returncode=1, stderr='adbd cannot run as root in production builds'),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.ensure_listener(
            '192.168.3.4', 80, serial=serial, connection_type='wireless'
        )

    assert result['success'] is True
    assert manager._root_methods[serial] == 'su_plain'
    assert run.call_args_list[1].args[0][-2:] == ['shell', 'su']
    assert run.call_args_list[1].kwargs['input'] == 'id\nexit\n'
    assert run.call_args_list[-1].args[0][-2:] == ['shell', 'su']
    assert run.call_args_list[-1].kwargs['input'].endswith('\nexit\n')
    assert any('无参数 su 提权成功' in event for event in result['events'])


def test_list_network_interfaces_includes_subinterfaces_ipv4_ipv6_and_mac():
    manager = ADBListenerManager()
    link_output = """1: lo: <LOOPBACK> mtu 65536
    link/loopback 00:00:00:00:00:00
2: eth0@if3: <UP> mtu 1500
    link/ether 02:00:00:00:00:20
3: eth0.10@eth0: <UP> mtu 1500
    link/ether 02:00:00:00:00:21
4: wlan0: <UP> mtu 1500
    link/ether aa:bb:cc:dd:ee:ff
5: wlan1: <UP> mtu 1500
    link/ether 11:22:33:44:55:66
6: sit0@NONE: <NOARP> mtu 1480
    link/sit 0.0.0.0
"""
    address_output = """2    eth0    inet 192.168.2.20/24 scope global eth0
3    eth0.10 inet 192.168.30.20/24 scope global eth0.10
4    wlan0   inet 172.23.200.194/21 scope global wlan0
4    wlan0   inet 10.0.0.2/8 scope global wlan0:secondary
"""
    ipv6_output = """2    eth0    inet6 fe80::20/64 scope link
3    eth0.10 inet6 2001:db8:30::20/64 scope global
4    wlan0   inet6 240e:123:456:789a:1234:5678:9abc:def0/64 scope global dynamic
4    wlan0   inet6 fe80::a8bb:ccff:fedd:eeff/64 scope link
1    lo      inet6 ::1/128 scope host
"""

    def shell(_adb, serial, command, root=False):
        assert serial == 'DEVICE1'
        assert root is False
        if 'link show' in command:
            return _completed(stdout=link_output)
        if command.startswith('ip -6 '):
            return _completed(stdout=ipv6_output)
        return _completed(stdout=address_output)

    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', side_effect=shell) as shell_mock:
        result = manager.list_network_interfaces('DEVICE1')

    assert result['success'] is True
    assert [item['name'] for item in result['interfaces']] == [
        'eth0', 'eth0.10', 'wlan0', 'wlan1'
    ]
    assert result['interfaces'][0]['ipv4'] == ['192.168.2.20/24']
    assert result['interfaces'][1] == {
        'name': 'eth0.10', 'mac': '02:00:00:00:00:21',
        'ipv4': ['192.168.30.20/24'],
        'ipv6': ['2001:db8:30::20/64'],
    }
    assert result['interfaces'][2]['ipv4'] == [
        '10.0.0.2/8', '172.23.200.194/21'
    ]
    assert result['interfaces'][2]['ipv6'] == [
        '240e:123:456:789a:1234:5678:9abc:def0/64',
        'fe80::a8bb:ccff:fedd:eeff/64',
    ]
    assert result['interfaces'][3] == {
        'name': 'wlan1', 'mac': '11:22:33:44:55:66', 'ipv4': [], 'ipv6': [],
    }
    assert all(call.kwargs['root'] is False for call in shell_mock.call_args_list)


def test_list_network_interfaces_returns_mac_when_ipv4_collection_fails():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', side_effect=[
             _completed(stdout='2: eth0: <UP>\n    link/ether aa:bb:cc:dd:ee:ff'),
             _completed(returncode=1, stderr='ip addr denied'),
             _completed(stdout=''),
         ]):
        result = manager.list_network_interfaces('DEVICE1')

    assert result['success'] is True
    assert result['interfaces'] == [{
        'name': 'eth0', 'mac': 'aa:bb:cc:dd:ee:ff', 'ipv4': [], 'ipv6': [],
    }]
    assert result['error'] == 'IPv4 采集失败：ip addr denied'


def test_adb_status_exposes_interfaces_without_blocking_status():
    limiter.enabled = False
    status = {'connected': True, 'serial': 'DEVICE1'}
    interfaces = [{'name': 'eth0', 'mac': 'aa:bb:cc:dd:ee:ff', 'ipv4': []}]
    with app.test_client() as client, \
         patch('routes.adb_routes.adb_listener.list_devices', return_value={
             'success': True, 'status': status
         }), \
         patch('routes.adb_routes.adb_listener.list_network_interfaces', return_value={
             'success': True, 'interfaces': interfaces, 'error': 'ip addr denied'
         }) as list_interfaces:
        response = client.get('/api/adb/status')

    body = response.get_json()
    assert response.status_code == 200
    assert body['success'] is True
    assert body['interfaces'] == interfaces
    assert body['interface_error'] == 'ip addr denied'
    list_interfaces.assert_called_once_with(serial='DEVICE1')


def test_interface_collection_failure_does_not_block_adb_connect_or_listener():
    limiter.enabled = False
    status = {'connected': True, 'serial': 'DEVICE1'}
    with app.test_client() as client, \
         patch('routes.adb_routes.adb_listener.connect_device', return_value={
             'success': True, 'events': ['ADB 已连接'], 'serial': 'DEVICE1', 'status': status
         }), \
         patch('routes.adb_routes.adb_listener.list_network_interfaces', return_value={
             'success': False, 'interfaces': [], 'error': 'ip not found'
         }), \
         patch('routes.adb_routes.adb_listener.ensure_listener', return_value={
             'success': True, 'events': ['监听成功'], 'status': status
         }) as listener:
        response = client.post('/api/adb/connect', json={
            'method': 'wired', 'target_ip': '192.168.2.20', 'target_port': 80,
            'serial': 'DEVICE1',
        })

    body = response.get_json()
    assert body['success'] is True
    assert body['interfaces'] == []
    assert body['interface_error'] == 'ip not found'
    assert any('不影响 ADB 连接和握手' in event for event in body['events'])
    listener.assert_called_once()


@pytest.mark.parametrize('target_port', [443, 8443])
def test_non_default_listener_port_is_used_for_start_status_and_paths(target_port):
    manager = ADBListenerManager()
    commands = []

    def shell(_adb, _serial, command, **kwargs):
        commands.append(command)
        if command.startswith('if command -v ss'):
            return _completed(returncode=1)
        if 'nc -l -p ' in command:
            return _completed(stdout='7654\n')
        if command.startswith('if ! kill -0 7654'):
            return _completed(returncode=0)
        raise AssertionError(f'未预期的设备命令：{command}')

    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_acquire_root', return_value=(True, None)), \
         patch.object(manager, '_shell', side_effect=shell), \
         patch('backend.core.adb_listener.time.sleep'):
        result = manager.ensure_listener(
            '10.187.233.167', target_port,
            serial='10.187.233.167:5555', connection_type='wireless',
        )

    assert result['success'] is True
    assert result['created'] is True
    assert result['target_port'] == target_port
    assert result['status']['listener_port'] == target_port
    start_command = next(command for command in commands if 'nc -l -p ' in command)
    assert f'nc -l -p {target_port} ' in start_command
    assert f'protocol-tester-{target_port}.fifo' in start_command
    assert f'protocol-tester-{target_port}.log' in start_command
    assert result['events'][-1] == (
        f'临时 TCP 监听已就绪：10.187.233.167:{target_port}，PID=7654'
    )


def test_ipv6_collection_failure_preserves_ipv4_and_interface_status():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', side_effect=[
             _completed(stdout='2: eth0: <UP>\n    link/ether aa:bb:cc:dd:ee:ff'),
             _completed(stdout='2 eth0 inet 192.168.2.20/24 scope global eth0'),
             _completed(returncode=1, stderr='IPv6 disabled'),
         ]):
        result = manager.list_network_interfaces('DEVICE1')

    assert result['success'] is True
    assert result['interfaces'] == [{
        'name': 'eth0',
        'mac': 'aa:bb:cc:dd:ee:ff',
        'ipv4': ['192.168.2.20/24'],
        'ipv6': [],
    }]
    assert result['error'] == 'IPv6 采集失败：IPv6 disabled'
