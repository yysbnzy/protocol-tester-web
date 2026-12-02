# -*- coding: utf-8 -*-
"""ADB 临时监听准备与清理测试。"""

import subprocess
from unittest.mock import Mock, patch

from app import app, init_app, limiter
from backend.core.adb_listener import ADBListenerManager


init_app()


def _completed(returncode=0, stdout='', stderr=''):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_skip_when_adb_is_not_installed():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value=None):
        result = manager.ensure_listener('10.219.115.83', 80)
    assert result['skipped'] is True
    assert result['created'] is False
    assert '未检测到 adb' in result['events'][0]


def test_existing_listener_is_not_replaced():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='connected to 10.219.115.83:5555'),
        _completed(stdout='restarting adbd as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.ensure_listener('10.219.115.83', 80)
    assert result['success'] is True
    assert result['created'] is False
    assert run.call_count == 5
    assert run.call_args_list[-1].args[0][-1].startswith('if command -v ss')
    assert '已有 TCP 监听' in result['events'][-1]


def test_start_nc_listener_and_confirm_listen():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='already connected to 10.219.115.83:5555'),
        _completed(stdout='already running as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(stdout='4321\n'),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run, \
         patch('backend.core.adb_listener.time.sleep'):
        result = manager.ensure_listener('10.219.115.83', 80)
    assert result['success'] is True
    assert result['created'] is True
    assert result['listener_pid'] == 4321
    assert result['serial'] == '10.219.115.83:5555'
    start_command = run.call_args_list[5].args[0][-1]
    assert 'nc -l -p 80' in start_command
    assert 'mkfifo /data/local/tmp/protocol-tester-80.fifo' in start_command
    assert '0<>/data/local/tmp/protocol-tester-80.fifo' in start_command
    assert 'nc -l -p 80 0<>/data/local/tmp/protocol-tester-80.fifo' in start_command
    assert 'nc -l -p 80 >/data/local/tmp' not in start_command
    assert 'nohup' not in start_command
    assert '>/data/local/tmp/protocol-tester-80.log' in start_command
    assert '>/tmp/' not in start_command
    assert '[ ! -d /data/local/tmp ]' in start_command
    assert '[ ! -w /data/local/tmp ]' in start_command


def test_existing_manual_listener_proceeds_to_handshake_without_cleanup():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': False,
        'listener_pid': None,
        'serial': '81814e81',
        'events': ['目标端口 80 已有 TCP 监听，跳过临时服务，直接继续 Socket 握手'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake', return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener') as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager.one_click_handshake.return_value = {
            'success': True,
            'conn_id': 'sock123',
            'message': '握手成功',
            'state': 'ESTABLISHED',
        }
        response = client.post('/api/tcp/handshake', json={
            'target_ip': '172.23.200.194',
            'target_port': 80,
            'mode': 'socket',
        })

    body = response.get_json()
    assert body['success'] is True
    assert '跳过临时服务' in body['preparation'][-1]
    manager.one_click_handshake.assert_called_once_with(
        '172.23.200.194', 80, 'socket',
        interface=None, use_tls=False, verify_tls=False, source_ip=None,
    )
    cleanup.assert_not_called()


def test_listener_confirmation_retries_until_nc_enters_listen():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='already connected to 10.219.115.83:5555'),
        _completed(stdout='already running as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(stdout='4321\n'),
        _completed(returncode=1),
        _completed(returncode=1),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses), \
         patch('backend.core.adb_listener.time.sleep') as sleep:
        result = manager.ensure_listener('10.219.115.83', 80)

    assert result['success'] is True
    assert result['created'] is True
    assert sleep.call_count == 3


def test_root_failure_does_not_start_listener():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='connected to 10.219.115.83:5555'),
        _completed(returncode=1, stderr='adbd cannot run as root in production builds'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
        _completed(returncode=1, stderr='su: inaccessible'),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.ensure_listener('10.219.115.83', 80)
    assert result['success'] is False
    assert result['created'] is False
    assert run.call_count == 6
    assert 'adb root/su 均不可用' in result['events'][-1]


def test_missing_nc_and_python_returns_failure():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='connected to 10.219.115.83:5555'),
        _completed(stdout='restarting adbd as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(returncode=127),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses):
        result = manager.ensure_listener('10.219.115.83', 80)
    assert result['success'] is False
    assert result['created'] is False
    assert '临时监听启动失败' in result['events'][-1]


def test_cleanup_only_kills_created_listener():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', return_value=_completed()) as shell:
        cleaned = manager.cleanup_listener({
            'created': True,
            'serial': '10.219.115.83:5555',
            'listener_pid': 4321,
        })
        shell.assert_called_once()
        assert 'kill 4321' in shell.call_args.args[2]
    assert cleaned is True
    assert manager.cleanup_listener({'created': False}) is False


def test_failed_handshake_cleans_created_listener():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': True,
        'listener_pid': 4321,
        'serial': '10.219.115.83:5555',
        'events': ['临时监听已就绪'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake', return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener') as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager.one_click_handshake.return_value = {
            'success': False, 'conn_id': None, 'message': '连接被拒绝'
        }
        response = client.post('/api/tcp/handshake', json={
            'target_ip': '10.219.115.83',
            'target_port': 80,
            'mode': 'socket',
        })
    body = response.get_json()
    assert body['success'] is False
    assert body['preparation'] == ['临时监听已就绪']
    cleanup.assert_called_once_with(listener_info)


def test_peer_close_race_still_cleans_listener_without_server_error():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': True,
        'listener_pid': 4321,
        'serial': '10.219.115.83:5555',
        'events': ['临时监听已就绪'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake', return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener', return_value=True) as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        # 模拟监控线程在 handshake 路由附加监听信息前就移除了连接。
        manager.connections = {}
        manager.one_click_handshake.return_value = {
            'success': True,
            'conn_id': 'sock-race',
            'message': '握手成功',
            'state': 'ESTABLISHED',
        }
        response = client.post('/api/tcp/handshake', json={
            'target_ip': '10.219.115.83',
            'target_port': 80,
            'mode': 'socket',
        })

    assert response.status_code == 200
    assert response.get_json()['success'] is True
    cleanup.assert_called_once_with(listener_info)


def test_close_connection_cleans_created_listener():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': True,
        'listener_pid': 4321,
        'serial': '10.219.115.83:5555',
        'events': ['临时监听已就绪'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake', return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener', return_value=True) as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager.connections = {'sock123': {}}
        manager.one_click_handshake.return_value = {
            'success': True,
            'conn_id': 'sock123',
            'message': '握手成功',
            'state': 'ESTABLISHED',
        }
        manager.close_connection.return_value = {
            'success': True,
            'message': '连接已关闭',
        }
        handshake = client.post('/api/tcp/handshake', json={
            'target_ip': '10.219.115.83',
            'target_port': 80,
            'mode': 'socket',
        })
        assert handshake.get_json()['success'] is True
        assert manager.connections['sock123']['adb_listener'] == listener_info

        closed = client.post('/api/tcp/close', json={'conn_id': 'sock123'})

    assert closed.get_json()['adb_listener_cleaned'] is True
    cleanup.assert_called_once_with(listener_info)


def test_repeated_ensure_preserves_owned_listener_identity():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='restarting adbd as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(stdout='4321\n'),
        _completed(returncode=0),
        _completed(stdout='already running as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=0),
        _completed(returncode=0),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses), \
         patch('backend.core.adb_listener.time.sleep'):
        first = manager.ensure_listener(
            '192.168.3.4', 80,
            serial='192.168.3.4:44033', connection_type='wireless_pair',
        )
        second = manager.ensure_listener(
            '192.168.3.4', 80,
            serial='192.168.3.4:44033', connection_type='wireless_pair',
        )

    assert first['created'] is True
    assert second['created'] is True
    assert second['listener_pid'] == 4321
    assert second['target_port'] == 80
    assert manager._listener_info['listener_pid'] == 4321
    assert '复用本工具创建' in second['events'][-1]


def test_cleanup_command_rechecks_listen_state():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', return_value=_completed()) as shell:
        cleaned = manager.cleanup_listener({
            'created': True,
            'serial': '192.168.3.4:44033',
            'listener_pid': 4321,
            'target_port': 80,
            'use_root': True,
        })

    assert cleaned is True
    command = shell.call_args.args[2]
    assert 'kill 4321' in command
    assert 'rm -f /data/local/tmp/protocol-tester-80.fifo' in command
    assert 'ss -tln' in command
    assert 'if (' in command


class _FakeFirewallDevice:
    """有状态的 iptables 假设备，只用于验证命令与资源生命周期。"""

    def __init__(self, existing=(), fail_insert_chain=None):
        self.rules = set(existing)
        self.fail_insert_chain = fail_insert_chain
        self.commands = []

    def __call__(self, adb, serial, command, **kwargs):
        self.commands.append(command)
        if command == 'ip -4 -o addr show':
            return _completed(stdout=(
                '16: wlan0 inet 172.23.200.194/21 brd 172.23.207.255 '
                'scope global wlan0\n'
            ))
        if command.startswith('ip route get '):
            return _completed(stdout=(
                '172.23.205.20 dev wlan0 src 172.23.200.194 uid 0\n'
            ))
        if command.startswith('iptables -L SECURITY_INPUTCHECK'):
            return _completed()
        if command.startswith('if command -v ss'):
            return _completed()
        if command.startswith('iptables -C '):
            key = command[len('iptables -C '):].removesuffix(' 2>/dev/null')
            return _completed(returncode=0 if key in self.rules else 1)
        if command.startswith('iptables -I '):
            body = command[len('iptables -I '):]
            chain, position, spec = body.split(' ', 2)
            if chain == self.fail_insert_chain:
                return _completed(returncode=1, stderr='simulated insert failure')
            self.rules.add(f'{chain} {spec}')
            return _completed()
        if command.startswith('iptables -D '):
            key = command[len('iptables -D '):].removesuffix(' 2>/dev/null')
            self.rules.discard(key)
            return _completed()
        raise AssertionError(f'未预期的设备命令：{command}')


def test_dynamic_firewall_rules_and_cleanup_with_manual_listener():
    manager = ADBListenerManager()
    device = _FakeFirewallDevice()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_acquire_root', return_value=(True, None)), \
         patch.object(manager, '_shell', side_effect=device):
        result = manager.ensure_listener(
            '172.23.200.194', 8080, serial='81814e81',
            source_ip='172.23.205.20',
        )

        assert result['success'] is True
        assert result['created'] is False
        assert result['firewall_rules'] == [
            {
                'chain': 'SECURITY_INPUTCHECK',
                'spec': (
                    '-i wlan0 -s 172.23.205.20 -p tcp '
                    '--dport 8080 -j ACCEPT'
                ),
                'direction': '入向',
            },
            {
                'chain': 'OUTPUT',
                'spec': (
                    '-o wlan0 -d 172.23.205.20 -p tcp '
                    '--sport 8080 -j ACCEPT'
                ),
                'direction': '出向',
            },
        ]
        assert len(device.rules) == 2
        assert '172.23.205.20 ↔ 172.23.200.194:8080' in '\n'.join(result['events'])
        assert '双向全部协议及端口流量' not in '\n'.join(result['events'])

        cleaned = manager.cleanup_listener(result)

    assert cleaned is True
    assert device.rules == set()
    assert not any(command.startswith('kill ') for command in device.commands)


def test_existing_firewall_rules_are_reused_and_not_deleted():
    input_spec = (
        '-i wlan0 -s 172.23.205.20 -p tcp --dport 8080 -j ACCEPT'
    )
    output_spec = (
        '-o wlan0 -d 172.23.205.20 -p tcp --sport 8080 -j ACCEPT'
    )
    device = _FakeFirewallDevice(existing={
        f'SECURITY_INPUTCHECK {input_spec}',
        f'OUTPUT {output_spec}',
    })
    manager = ADBListenerManager()
    events = []
    with patch.object(manager, '_shell', side_effect=device):
        ready, added = manager._ensure_handshake_firewall(
            '/usr/bin/adb', '81814e81', '172.23.200.194', 8080,
            '172.23.205.20', True, events,
        )

    assert ready is True
    assert added == []
    assert not any(' -I ' in command for command in device.commands)
    assert not any(' -D ' in command for command in device.commands)
    assert sum('复用且不接管清理' in event for event in events) == 2


def test_second_rule_failure_rolls_back_first_added_rule():
    device = _FakeFirewallDevice(fail_insert_chain='OUTPUT')
    manager = ADBListenerManager()
    events = []
    with patch.object(manager, '_shell', side_effect=device):
        ready, added = manager._ensure_handshake_firewall(
            '/usr/bin/adb', '81814e81', '172.23.200.194', 8080,
            '172.23.205.20', True, events,
        )

    assert ready is False
    assert added == []
    assert device.rules == set()
    assert any(command.startswith('iptables -D SECURITY_INPUTCHECK ')
               for command in device.commands)
    assert '出向规则添加失败' in events[-1]


def test_failed_handshake_cleans_firewall_but_not_manual_listener():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': False,
        'listener_pid': None,
        'serial': '81814e81',
        'firewall_rules': [{
            'chain': 'SECURITY_INPUTCHECK',
            'spec': '-i wlan0 -s 172.23.205.20 -p tcp --dport 80 -j ACCEPT',
        }],
        'events': ['防火墙临时放行已就绪'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake',
               return_value=listener_info) as prepare, \
         patch('routes.tcp_routes.adb_listener.cleanup_listener') as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager._interface_ipv4.return_value = '172.23.205.20'
        manager.one_click_handshake.return_value = {
            'success': False, 'conn_id': None, 'message': '连接超时'
        }
        response = client.post('/api/tcp/handshake', json={
            'target_ip': '172.23.200.194',
            'target_port': 80,
            'mode': 'socket',
            'interface': '笔记本无线网卡',
        })

    assert response.get_json()['success'] is False
    manager._interface_ipv4.assert_called_once_with(
        '笔记本无线网卡', '172.23.200.194'
    )
    prepare.assert_called_once_with(
        '172.23.200.194', 80, source_ip='172.23.205.20'
    )
    manager.one_click_handshake.assert_called_once_with(
        '172.23.200.194', 80, 'socket', interface='笔记本无线网卡',
        use_tls=False, verify_tls=False, source_ip='172.23.205.20',
    )
    cleanup.assert_called_once_with(listener_info)


def test_firewall_only_preparation_is_attached_and_cleaned_on_close():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': False,
        'listener_pid': None,
        'serial': '81814e81',
        'firewall_rules': [{
            'chain': 'OUTPUT',
            'spec': '-o wlan0 -d 172.23.205.20 -p tcp --sport 80 -j ACCEPT',
        }],
        'events': ['手工监听保持不变，防火墙规则由工具新增'],
    }
    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake',
               return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener',
               return_value=True) as cleanup, \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager.connections = {'sockfw': {}}
        manager.one_click_handshake.return_value = {
            'success': True,
            'conn_id': 'sockfw',
            'message': '握手成功',
            'state': 'ESTABLISHED',
        }
        manager.close_connection.return_value = {
            'success': True, 'message': '连接已关闭'
        }
        handshake = client.post('/api/tcp/handshake', json={
            'target_ip': '172.23.200.194',
            'target_port': 80,
            'mode': 'socket',
        })
        assert handshake.get_json()['success'] is True
        assert manager.connections['sockfw']['adb_listener'] == listener_info

        closed = client.post('/api/tcp/close', json={'conn_id': 'sockfw'})

    assert closed.get_json()['adb_listener_cleaned'] is True
    cleanup.assert_called_once_with(listener_info)


def _ready_manager(created=True, target_port=80):
    manager = ADBListenerManager()
    manager.active_serial = 'b30bef99'
    manager.target_ip = '172.23.200.194'
    manager.connection_type = 'wired'
    manager.listener_active = True
    manager.listener_port = target_port
    manager._root_methods['b30bef99'] = 'adb_root'
    manager._listener_info = {
        'success': True,
        'created': created,
        'listener_pid': 16234 if created else None,
        'serial': 'b30bef99',
        'target_port': target_port,
        'use_root': True,
        'firewall_rules': [],
    }
    return manager


def test_handshake_reuses_ready_listener_without_root_or_nc_restart():
    manager = _ready_manager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_acquire_root') as acquire_root, \
         patch.object(manager, '_shell', return_value=_completed()) as shell:
        result = manager.prepare_for_handshake('172.23.200.194', 80)

    assert result['success'] is True
    assert result['created'] is True
    assert result['listener_pid'] == 16234
    acquire_root.assert_not_called()
    shell.assert_called_once()
    assert shell.call_args.args[2].startswith('if ! kill -0 16234')
    assert 'ss -tln' in shell.call_args.args[2]
    assert '跳过重复 adb root 和监听启动' in result['events'][0]


def test_handshake_reuse_only_adds_dynamic_firewall_rules():
    manager = _ready_manager(created=False)
    device = _FakeFirewallDevice()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_acquire_root') as acquire_root, \
         patch.object(manager, '_shell', side_effect=device):
        result = manager.prepare_for_handshake(
            '172.23.200.194', 80, source_ip='172.23.205.20'
        )

    assert result['success'] is True
    assert result['created'] is False
    assert len(result['firewall_rules']) == 2
    acquire_root.assert_not_called()
    assert not any('nc -l' in command for command in device.commands)
    assert any(command.startswith('iptables -I SECURITY_INPUTCHECK 1 ')
               for command in device.commands)
    assert any(command.startswith('iptables -I OUTPUT 1 ')
               for command in device.commands)


def test_stale_listener_falls_back_to_full_preparation():
    manager = _ready_manager()
    expected = {'success': True, 'created': True, 'events': ['重新准备完成']}
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', return_value=_completed(returncode=1)), \
         patch.object(manager, 'ensure_listener', return_value=expected) as ensure:
        result = manager.prepare_for_handshake(
            '172.23.200.194', 80, source_ip='172.23.205.20'
        )

    assert result is expected
    ensure.assert_called_once_with(
        '172.23.200.194', 80,
        serial='b30bef99', connection_type='wired',
        source_ip='172.23.205.20',
    )


def test_target_port_change_bypasses_listener_fast_path():
    manager = _ready_manager(target_port=8080)
    expected = {'success': True, 'created': False, 'events': ['新端口准备完成']}
    with patch.object(manager, '_shell') as shell, \
         patch.object(manager, 'ensure_listener', return_value=expected) as ensure:
        result = manager.prepare_for_handshake('172.23.200.194', 80)

    assert result is expected
    shell.assert_not_called()
    ensure.assert_called_once()


def test_existing_adb_connection_does_not_log_connected_twice():
    manager = ADBListenerManager()
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_acquire_root', return_value=(True, None)), \
         patch.object(manager, '_shell', return_value=_completed()):
        result = manager.ensure_listener(
            '172.23.200.194', 80,
            serial='b30bef99', connection_type='wired',
        )

    assert result['success'] is True
    assert not any(event.startswith('ADB 已连接：') for event in result['events'])


def test_unwritable_log_directory_fails_before_starting_nc():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='connected to 10.219.115.83:5555'),
        _completed(stdout='restarting adbd as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(
            returncode=126,
            stderr='log directory unavailable: /data/local/tmp',
        ),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run:
        result = manager.ensure_listener('10.219.115.83', 80)

    assert result['success'] is False
    assert result['created'] is False
    assert 'log directory unavailable: /data/local/tmp' in result['events'][-1]
    start_command = run.call_args_list[-1].args[0][-1]
    assert 'exit 126' in start_command


def test_nc_process_exit_is_not_reported_as_ready():
    manager = ADBListenerManager()
    responses = [
        _completed(stdout='already connected to 10.219.115.83:5555'),
        _completed(stdout='already running as root'),
        _completed(),
        _completed(stdout='uid=0(root) gid=0(root)'),
        _completed(returncode=1),
        _completed(stdout='4321\n'),
        *[_completed(returncode=20) for _ in range(4)],
        _completed(),
        _completed(stderr='nc: bind: Address already in use'),
    ]
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch('backend.core.adb_listener.subprocess.run', side_effect=responses) as run, \
         patch('backend.core.adb_listener.time.sleep'):
        result = manager.ensure_listener('10.219.115.83', 443)

    assert result['success'] is False
    assert result['created'] is False
    assert '临时进程 4321 已退出' in result['events'][-1]
    assert 'Address already in use' in result['events'][-1]
    owned_check = run.call_args_list[6].args[0][-1]
    assert owned_check.startswith('if ! kill -0 4321')
    assert 'ss -tln' in owned_check


def test_listener_inspection_distinguishes_live_listener_from_exited_process():
    manager = ADBListenerManager()
    info = {
        'created': True,
        'listener_pid': 29359,
        'serial': '10.187.233.167:5555',
        'target_port': 443,
        'use_root': True,
    }
    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', return_value=_completed(stdout=(
             'PROTOCOL_TESTER_PROCESS=alive\nPROTOCOL_TESTER_LISTEN=yes\n'
         ))) as shell:
        probe = manager.inspect_listener(info, target_ip='10.187.233.167')

    assert probe['success'] is True
    assert probe['ready'] is True
    assert probe['process_alive'] is True
    assert probe['listening'] is True
    assert probe['target'] == '10.187.233.167:443'
    assert 'kill -0 29359' in shell.call_args.args[2]

    with patch('backend.core.adb_listener.shutil.which', return_value='/usr/bin/adb'), \
         patch.object(manager, '_shell', return_value=_completed(stdout=(
             'PROTOCOL_TESTER_PROCESS=exited\nPROTOCOL_TESTER_LISTEN=no\n'
         ))):
        failed_probe = manager.inspect_listener(info, target_ip='10.187.233.167')

    assert failed_probe['success'] is True
    assert failed_probe['ready'] is False
    assert failed_probe['process_alive'] is False
    assert failed_probe['listening'] is False


def test_host_unreachable_probes_android_before_owned_resource_cleanup():
    app.config['TESTING'] = True
    limiter.enabled = False
    listener_info = {
        'success': True,
        'created': True,
        'listener_pid': 29359,
        'serial': '10.187.233.167:5555',
        'target_port': 443,
        'firewall_rules': [{'chain': 'INPUT', 'spec': 'owned rule'}],
        'events': ['临时 TCP 监听已就绪：10.187.233.167:443，PID=29359'],
    }
    calls = []

    def inspect(_info, target_ip=None):
        calls.append('inspect')
        assert target_ip == '10.187.233.167'
        return {
            'success': True,
            'ready': True,
            'process_alive': True,
            'listening': True,
            'target': '10.187.233.167:443',
            'listener_pid': 29359,
        }

    def cleanup(_info):
        calls.append('cleanup')
        return True

    with app.test_client() as client, \
         patch('routes.tcp_routes.adb_listener.prepare_for_handshake',
               return_value=listener_info), \
         patch('routes.tcp_routes.adb_listener.inspect_listener', side_effect=inspect), \
         patch('routes.tcp_routes.adb_listener.cleanup_listener', side_effect=cleanup), \
         patch('routes.tcp_routes.adb_listener._status', return_value={}), \
         patch('routes.tcp_routes.tcp_manager') as manager:
        manager.one_click_handshake.return_value = {
            'success': False,
            'conn_id': None,
            'message': '连接失败: 主机不可达（WinError 10065）',
            'state': 'HOST_UNREACHABLE',
            'source_ip': '10.187.233.154',
            'interface': '笔记本无线网卡',
            'error_code': 10065,
        }
        response = client.post('/api/tcp/handshake', json={
            'target_ip': '10.187.233.167',
            'target_port': 443,
            'mode': 'socket',
        })

    body = response.get_json()
    assert body['success'] is False
    assert body['state'] == 'HOST_UNREACHABLE'
    assert body['source_ip'] == '10.187.233.154'
    assert '仍处于 LISTEN，PID=29359 仍存活' in body['preparation'][-1]
    assert calls == ['inspect', 'cleanup']
