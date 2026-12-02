# -*- coding: utf-8 -*-
"""ADB 设备连接、无线配对与临时 TCP 监听管理。"""

import ipaddress
import re
import shlex
import shutil
import subprocess
import time


class ADBListenerManager:
    def __init__(self, adb_port=5555):
        self.adb_port = adb_port
        self.active_serial = None
        self.connection_type = None
        self.target_ip = None
        self.connected_adb_port = None
        self.listener_active = False
        self.listener_port = None
        self._listener_info = None
        self._root_methods = {}

    def _run(self, args, timeout=6, input_text=None):
        kwargs = {
            'capture_output': True,
            'text': True,
            'encoding': 'utf-8',
            'errors': 'replace',
            'timeout': timeout,
        }
        if input_text is not None:
            kwargs['input'] = input_text
        if hasattr(subprocess, 'CREATE_NO_WINDOW'):
            kwargs['creationflags'] = subprocess.CREATE_NO_WINDOW
        return subprocess.run(args, **kwargs)

    @staticmethod
    def _result(success, events, **extra):
        result = {
            'success': success,
            'created': False,
            'listener_pid': None,
            'events': events,
        }
        result.update(extra)
        return result

    @staticmethod
    def _root_command(command, method):
        if method == 'adb_root':
            return command
        quoted = shlex.quote(command)
        if method == 'su_c':
            return f'su -c {quoted}'
        if method == 'su_0_direct':
            return f'su 0 {command}'
        return f'su 0 sh -c {quoted}'

    def _plain_su_shell(self, adb, serial, command, timeout=6):
        """无参数 su 启动 root shell，再通过 stdin 执行命令并退出。"""
        return self._run(
            [adb, '-s', serial, 'shell', 'su'],
            timeout=timeout,
            input_text=f'{command}\nexit\n',
        )

    def _shell(self, adb, serial, command, timeout=6, root=True):
        method = self._root_methods.get(serial, 'su_0')
        if root and method == 'su_plain':
            return self._plain_su_shell(adb, serial, command, timeout)
        shell_command = self._root_command(command, method) if root else command
        return self._run([
            adb, '-s', serial, 'shell', shell_command
        ], timeout=timeout)

    def _acquire_root(self, adb, serial, events):
        """优先 adb root，失败后兼容常见 su 形式，并验证真实 uid=0。"""
        try:
            rooted = self._run([adb, '-s', serial, 'root'], timeout=8)
            root_output = f'{rooted.stdout}\n{rooted.stderr}'.strip()
            if rooted.returncode == 0 and re.search(
                r'restarting adbd as root|already running as root', root_output, re.I
            ):
                events.append(f'adb root：{root_output}')
                self._run([adb, '-s', serial, 'wait-for-device'], timeout=15)
                identified = self._shell(adb, serial, 'id', root=False)
                identity = f'{identified.stdout}\n{identified.stderr}'.strip()
                if identified.returncode == 0 and 'uid=0' in identity:
                    self._root_methods[serial] = 'adb_root'
                    events.append('adb root 提权成功，后续监听命令直接由 root adbd 执行')
                    return True, None
                events.append(f'adb root 后 uid 检查未通过：{identity or "无输出"}')
            else:
                events.append(f'adb root 不可用：{root_output or "无输出"}')
        except (OSError, subprocess.TimeoutExpired) as exc:
            events.append(f'adb root 执行异常：{exc}')

        failures = []
        try:
            plain_su = self._plain_su_shell(adb, serial, 'id', timeout=8)
            plain_output = f'{plain_su.stdout}\n{plain_su.stderr}'.strip()
            if plain_su.returncode == 0 and 'uid=0' in plain_output:
                self._root_methods[serial] = 'su_plain'
                events.append('目标机无参数 su 提权成功，后续命令通过 root shell 标准输入执行')
                return True, None
            failures.append(f'su: {plain_output or "无输出"}')
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures.append(f'su: {exc}')

        for method, command in (
            ('su_0', 'su 0 sh -c id'),
            ('su_c', 'su -c id'),
            ('su_0_direct', 'su 0 id'),
        ):
            try:
                result = self._shell(adb, serial, command, root=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                failures.append(f'{command}: {exc}')
                continue
            output = f'{result.stdout}\n{result.stderr}'.strip()
            if result.returncode == 0 and 'uid=0' in output:
                self._root_methods[serial] = method
                events.append(f'目标机 su 提权成功：{command}')
                return True, None
            failures.append(f'{command}: {output or "无输出"}')
        self._root_methods.pop(serial, None)
        return False, '；'.join(failures)

    @staticmethod
    def _listen_check_command(port):
        # ss/netstat 的地址列兼容 0.0.0.0:80、:::80 等格式。
        expression = f'[:.]{port}'
        return (
            "if command -v ss >/dev/null 2>&1; then "
            f"ss -tln | grep -Eq '{expression}[[:space:]]'; "
            "elif command -v netstat >/dev/null 2>&1; then "
            f"netstat -lnt | grep -Eq '{expression}[[:space:]]'; "
            "else exit 127; fi"
        )

    @classmethod
    def _owned_listen_check_command(cls, port, pid):
        """工具创建的监听必须同时满足进程存活和端口 LISTEN。"""
        return (
            f'if ! kill -0 {pid} 2>/dev/null; then exit 20; fi; '
            f'{cls._listen_check_command(port)}'
        )

    def inspect_listener(self, listener_info, target_ip=None):
        """只读复核监听，供连接失败后在清理资源前记录真实状态。"""
        adb = shutil.which('adb')
        serial = (listener_info or {}).get('serial')
        port = (listener_info or {}).get('target_port')
        if not adb or not serial or not port:
            return {'success': False, 'error': 'ADB 或监听参数不可用'}

        created = bool(listener_info.get('created'))
        pid = listener_info.get('listener_pid') if created else None
        use_root = listener_info.get('use_root', True)
        commands = []
        if pid:
            commands.append(
                f"if kill -0 {pid} 2>/dev/null; then "
                "echo PROTOCOL_TESTER_PROCESS=alive; "
                "else echo PROTOCOL_TESTER_PROCESS=exited; fi"
            )
        commands.append(
            f"if ( {self._listen_check_command(port)} ); then "
            "echo PROTOCOL_TESTER_LISTEN=yes; "
            "else echo PROTOCOL_TESTER_LISTEN=no; fi"
        )
        try:
            result = self._shell(adb, serial, '; '.join(commands), root=use_root)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {'success': False, 'error': str(exc)}

        process_alive = None
        if pid:
            if 'PROTOCOL_TESTER_PROCESS=alive' in result.stdout:
                process_alive = True
            elif 'PROTOCOL_TESTER_PROCESS=exited' in result.stdout:
                process_alive = False
        listening = None
        if 'PROTOCOL_TESTER_LISTEN=yes' in result.stdout:
            listening = True
        elif 'PROTOCOL_TESTER_LISTEN=no' in result.stdout:
            listening = False
        ready = (
            result.returncode == 0 and listening is True
            and (not pid or process_alive is True)
        )
        response = {
            'success': result.returncode == 0
            and listening is not None and (not pid or process_alive is not None),
            'ready': ready,
            'process_alive': process_alive,
            'listening': listening,
            'target': f'{target_ip}:{port}' if target_ip else str(port),
            'listener_pid': pid,
        }
        if not response['success']:
            response['error'] = self._shell_output(result) or '未返回监听状态'
        return response

    @staticmethod
    def _split_serial(serial):
        match = re.fullmatch(r'(.+):(\d+)', serial or '')
        if not match:
            return None, None
        try:
            ipaddress.ip_address(match.group(1))
        except ValueError:
            return None, None
        return match.group(1), int(match.group(2))

    @classmethod
    def _connection_type_for_serial(cls, serial):
        host, _ = cls._split_serial(serial)
        # Android 11+ 无线调试可能直接使用 mDNS 服务名作为 adb serial。
        if host or '_adb-tls-connect._tcp' in (serial or '').lower():
            return 'wireless'
        return 'wired'

    def _status(self):
        host, port = self._split_serial(self.active_serial)
        return {
            'connected': bool(self.active_serial),
            'serial': self.active_serial,
            'connection_type': self.connection_type,
            'target_ip': host or self.target_ip,
            'adb_port': port or self.connected_adb_port,
            'listener_active': self.listener_active,
            'listener_port': self.listener_port,
        }

    def list_devices(self, discover=True):
        """读取已连接设备，并通过 mDNS 识别可配对／可连接的无线设备。"""
        adb = shutil.which('adb')
        if not adb:
            return {
                'success': False, 'adb_available': False, 'devices': [],
                'pairable': [], 'connectable': [], 'message': '未检测到 adb',
            }
        try:
            result = self._run([adb, 'devices', '-l'], timeout=6)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                'success': False, 'adb_available': True, 'devices': [],
                'pairable': [], 'connectable': [], 'message': str(exc),
            }

        devices = []
        for line in result.stdout.splitlines()[1:]:
            match = re.match(r'^(\S+)\s+(device|offline|unauthorized)\b(.*)$', line.strip())
            if not match:
                continue
            serial, state, detail = match.groups()
            host, _ = self._split_serial(serial)
            devices.append({
                'serial': serial,
                'state': state,
                'connection_type': self._connection_type_for_serial(serial),
                'target_ip': host,
                'detail': detail.strip(),
            })

        pairable, connectable = [], []
        if discover:
            try:
                mdns = self._run([adb, 'mdns', 'services'], timeout=5)
                output = f'{mdns.stdout}\n{mdns.stderr}'
                for line in output.splitlines():
                    match = re.search(
                        r'(\S+)\s+(_adb-tls-(pairing|connect)\._tcp\.?)\s+'
                        r'((?:\d{1,3}\.){3}\d{1,3}):(\d+)',
                        line,
                    )
                    if not match:
                        continue
                    name, _, kind, host, port = match.groups()
                    item = {'name': name, 'target_ip': host, 'port': int(port)}
                    (pairable if kind == 'pairing' else connectable).append(item)
            except (OSError, subprocess.TimeoutExpired):
                # mDNS 不可用时仍允许手动输入配对地址。
                pass

        if self.active_serial and not any(
            d['serial'] == self.active_serial and d['state'] == 'device' for d in devices
        ):
            self._clear_connection_state()
        return {
            'success': result.returncode == 0,
            'adb_available': True,
            'devices': devices,
            'pairable': pairable,
            'connectable': connectable,
            'status': self._status(),
        }

    def _set_connection(self, serial, connection_type):
        self.active_serial = serial
        self.connection_type = connection_type
        self.target_ip, self.connected_adb_port = self._split_serial(serial)
        self.listener_active = False
        self.listener_port = None
        self._listener_info = None

    def _clear_connection_state(self):
        self.active_serial = None
        self.connection_type = None
        self.target_ip = None
        self.connected_adb_port = None
        self.listener_active = False
        self.listener_port = None
        self._listener_info = None

    def connect_device(self, method, target_ip, adb_port=5555, serial=None,
                       pair_port=None, pair_code=None, connect_port=None):
        """连接指定设备；无线配对由用户在手机端确认配对码。"""
        events = []
        adb = shutil.which('adb')
        if not adb:
            return self._result(False, ['未检测到 adb'], skipped=True)

        try:
            ipaddress.ip_address(target_ip)
        except ValueError:
            return self._result(False, ['目标 IP 格式无效'])

        if method == 'wired':
            inventory = self.list_devices(discover=False)
            wired = [d for d in inventory['devices']
                     if d['connection_type'] == 'wired' and d['state'] == 'device']
            selected = serial or (wired[0]['serial'] if len(wired) == 1 else None)
            if not selected or not any(d['serial'] == selected for d in wired):
                return self._result(False, ['请选择状态为 device 的有线 ADB 设备'])
            self._set_connection(selected, 'wired')
            events.append(f'有线 ADB 已连接：{selected}')
            return self._result(True, events, serial=selected, status=self._status())

        try:
            adb_port = int(adb_port)
            if not 1 <= adb_port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            return self._result(False, ['ADB 连接端口必须在 1-65535 之间'])

        if method == 'pair' and connect_port:
            try:
                adb_port = int(connect_port)
                if not 1 <= adb_port <= 65535:
                    raise ValueError
            except (TypeError, ValueError):
                return self._result(False, ['无线调试连接端口必须在 1-65535 之间'])
            method_name = 'wireless_pair'
            events.append(f'已提供无线调试连接端口 {adb_port}，跳过重复配对')
        elif method == 'pair':
            try:
                pair_port = int(pair_port)
                if not 1 <= pair_port <= 65535:
                    raise ValueError
            except (TypeError, ValueError):
                return self._result(False, ['配对端口必须在 1-65535 之间'])
            pair_code = str(pair_code or '').strip()
            if not re.fullmatch(r'\d{6}', pair_code):
                return self._result(False, ['请输入手机显示的六位配对码'])
            pair_serial = f'{target_ip}:{pair_port}'
            try:
                paired = self._run([adb, 'pair', pair_serial, pair_code], timeout=20)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return self._result(False, [f'ADB 配对执行失败：{exc}'])
            output = f'{paired.stdout}\n{paired.stderr}'.strip()
            if paired.returncode != 0 or not re.search(r'successfully paired', output, re.I):
                return self._result(False, [f'ADB 配对失败：{output or "无输出"}'])
            events.append(f'ADB 配对成功：{pair_serial}')

            if not connect_port:
                # mDNS 广告可能晚于 pair 返回，短暂重试而不是只识别一次。
                for attempt in range(3):
                    discovered = self.list_devices(discover=True)
                    candidates = [d for d in discovered['connectable'] if d['target_ip'] == target_ip]
                    connected = [d for d in discovered['devices']
                                 if d['target_ip'] == target_ip and d['state'] == 'device']
                    if connected:
                        self._set_connection(connected[0]['serial'], 'wireless_pair')
                        events.append(f'已自动识别并复用无线设备：{connected[0]["serial"]}')
                        return self._result(True, events, serial=self.active_serial, status=self._status())
                    if candidates:
                        connect_port = candidates[0]['port']
                        events.append(f'已自动识别无线连接端口：{connect_port}')
                        break
                    if attempt < 2:
                        time.sleep(0.5)
            if not connect_port:
                return self._result(False, events + ['配对成功，但未识别到连接端口，请填写无线调试首页显示的端口'])
            adb_port = connect_port
            method_name = 'wireless_pair'
        elif method == 'wireless':
            method_name = 'wireless'
        else:
            return self._result(False, ['不支持的 ADB 连接方式'])

        serial = f'{target_ip}:{adb_port}'
        try:
            connected = self._run([adb, 'connect', serial], timeout=12)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return self._result(False, events + [f'ADB 连接执行失败：{exc}'])
        connect_output = f'{connected.stdout}\n{connected.stderr}'.strip()
        if connected.returncode != 0 or not re.search(r'connected to|already connected', connect_output, re.I):
            return self._result(False, events + [f'ADB 连接未成功：{connect_output or "无输出"}'])
        self._set_connection(serial, method_name)
        events.append(f'ADB 已连接：{serial}')
        return self._result(True, events, serial=serial, status=self._status())

    @staticmethod
    def _shell_output(result):
        return f'{result.stdout}\n{result.stderr}'.strip()

    @staticmethod
    def _valid_interface(interface):
        return bool(interface and re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', interface))

    def list_network_interfaces(self, serial=None):
        """只读列出目标机 wlan*/eth* 的 MAC 和全部 IPv4／IPv6／前缀。"""
        serial = serial or self.active_serial
        adb = shutil.which('adb')
        if not adb:
            return {'success': False, 'interfaces': [], 'error': '未检测到 adb'}
        if not serial:
            return {'success': False, 'interfaces': [], 'error': 'ADB 尚未连接'}

        try:
            links = self._shell(adb, serial, 'ip -o link show', root=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {'success': False, 'interfaces': [], 'error': f'接口信息采集失败：{exc}'}
        if links.returncode != 0:
            return {
                'success': False,
                'interfaces': [],
                'error': f'接口信息采集失败：{self._shell_output(links) or "ip link 执行失败"}',
            }

        addresses = {}
        collection_errors = []
        for family, command in (
            ('ipv4', 'ip -4 -o addr show'),
            ('ipv6', 'ip -6 -o addr show'),
        ):
            try:
                addresses[family] = self._shell(adb, serial, command, root=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                addresses[family] = None
                collection_errors.append(f'IPv{family[-1]} 采集失败：{exc}')

        interfaces = {}
        current_name = None
        for line in links.stdout.splitlines():
            fields = line.split()
            if not fields:
                continue
            # ip -o 通常把 MAC 放在同一条记录；同时兼容接口行与 link/ether 续行。
            if re.fullmatch(r'\d+:', fields[0]) and len(fields) >= 2:
                name = fields[1].split('@', 1)[0].rstrip(':')
                current_name = None
                if name.startswith(('wlan', 'eth')) and self._valid_interface(name):
                    current_name = name
                    interfaces[name] = {
                        'name': name, 'mac': None, 'ipv4': [], 'ipv6': [],
                    }
            if current_name and 'link/ether' in fields:
                index = fields.index('link/ether')
                if index + 1 < len(fields):
                    candidate = fields[index + 1]
                    if re.fullmatch(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', candidate):
                        interfaces[current_name]['mac'] = candidate.lower()

        for family, address_type, keyword in (
            ('ipv4', ipaddress.IPv4Interface, 'inet'),
            ('ipv6', ipaddress.IPv6Interface, 'inet6'),
        ):
            address_result = addresses[family]
            if address_result is None:
                continue
            if address_result.returncode != 0:
                detail = self._shell_output(address_result) or f'ip -{family[-1]} addr 执行失败'
                collection_errors.append(f'IPv{family[-1]} 采集失败：{detail}')
                continue
            for line in address_result.stdout.splitlines():
                fields = line.split()
                if len(fields) < 4:
                    continue
                name = fields[1].split('@', 1)[0].rstrip(':')
                if name not in interfaces:
                    continue
                for index, field in enumerate(fields):
                    if field != keyword or index + 1 >= len(fields):
                        continue
                    try:
                        address = str(address_type(fields[index + 1]))
                    except ValueError:
                        continue
                    if address not in interfaces[name][family]:
                        interfaces[name][family].append(address)

        ordered = []
        for name in sorted(interfaces):
            item = interfaces[name]
            item['ipv4'].sort(key=lambda value: ipaddress.IPv4Interface(value))
            item['ipv6'].sort(key=lambda value: ipaddress.IPv6Interface(value))
            ordered.append(item)
        result = {'success': True, 'interfaces': ordered}
        if collection_errors:
            result['error'] = '；'.join(collection_errors)
        return result

    def _device_interfaces(self, adb, serial, target_ip, source_ip, use_root):
        """目标 IP 决定入接口，到 PC 源地址的实际路由决定出接口。"""
        addresses = self._shell(adb, serial, 'ip -4 -o addr show', root=use_root)
        input_interface = None
        for line in addresses.stdout.splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            for index, field in enumerate(fields):
                if field == 'inet' and index + 1 < len(fields):
                    address = fields[index + 1].split('/', 1)[0]
                    if address == target_ip:
                        candidate = fields[1].split('@', 1)[0].rstrip(':')
                        if self._valid_interface(candidate):
                            input_interface = candidate
                        break
            if input_interface:
                break
        if not input_interface:
            return None, None, f'目标机未找到目标地址 {target_ip} 所属网卡'

        output_interface = input_interface
        route = self._shell(adb, serial, f'ip route get {source_ip}', root=use_root)
        if route.returncode == 0:
            match = re.search(r'\bdev\s+(\S+)', route.stdout)
            if match and self._valid_interface(match.group(1)):
                output_interface = match.group(1)
        return input_interface, output_interface, None

    def _delete_firewall_rules(self, adb, serial, rules, use_root=True):
        """只按完整规则删除工具新增项，并确认规则已经不存在。"""
        cleaned = True
        for rule in reversed(rules or []):
            chain = rule['chain']
            spec = rule['spec']
            self._shell(
                adb, serial, f'iptables -D {chain} {spec} 2>/dev/null',
                root=use_root,
            )
            remaining = self._shell(
                adb, serial, f'iptables -C {chain} {spec} 2>/dev/null',
                root=use_root,
            )
            if remaining.returncode == 0:
                cleaned = False
        return cleaned

    def _ensure_handshake_firewall(
        self, adb, serial, target_ip, target_port, source_ip, use_root, events
    ):
        """为本次五元组幂等添加最小放行规则；原有规则只复用、不接管。"""
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
            target_ip = str(ipaddress.ip_address(target_ip))
            target_port = int(target_port)
            if not 1 <= target_port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            events.append('防火墙自动放行失败：源地址、目标地址或端口无效')
            return False, []

        input_interface, output_interface, error = self._device_interfaces(
            adb, serial, target_ip, source_ip, use_root
        )
        if error:
            events.append(f'防火墙自动放行失败：{error}')
            return False, []

        chain_check = self._shell(
            adb, serial, 'iptables -L SECURITY_INPUTCHECK >/dev/null 2>&1',
            root=use_root,
        )
        input_chain = 'SECURITY_INPUTCHECK' if chain_check.returncode == 0 else 'INPUT'
        rules = [
            {
                'chain': input_chain,
                'spec': (
                    f'-i {input_interface} -s {source_ip} -p tcp '
                    f'--dport {target_port} -j ACCEPT'
                ),
                'direction': '入向',
            },
            {
                'chain': 'OUTPUT',
                'spec': (
                    f'-o {output_interface} -d {source_ip} -p tcp '
                    f'--sport {target_port} -j ACCEPT'
                ),
                'direction': '出向',
            },
        ]
        added = []
        for rule in rules:
            chain = rule['chain']
            spec = rule['spec']
            existing = self._shell(
                adb, serial, f'iptables -C {chain} {spec} 2>/dev/null',
                root=use_root,
            )
            if existing.returncode == 0:
                events.append(f'防火墙{rule["direction"]}规则已存在，复用且不接管清理')
                continue

            inserted = self._shell(
                adb, serial, f'iptables -I {chain} 1 {spec}', root=use_root
            )
            verified = False
            if inserted.returncode == 0:
                checked = self._shell(
                    adb, serial, f'iptables -C {chain} {spec} 2>/dev/null',
                    root=use_root,
                )
                verified = checked.returncode == 0
            if not verified:
                output = self._shell_output(inserted)
                events.append(
                    f'防火墙{rule["direction"]}规则添加失败：'
                    f'{output or "插入后复核未通过"}'
                )
                self._delete_firewall_rules(
                    adb, serial, [rule] + added, use_root=use_root
                )
                return False, []
            added.append(rule)

        events.append(
            f'防火墙临时放行已就绪：{source_ip} ↔ {target_ip}:{target_port}，'
            f'入接口 {input_interface}，出接口 {output_interface}'
        )
        return True, added

    def ensure_listener(self, target_ip, target_port, serial=None, connection_type=None,
                        source_ip=None):
        """准备精确防火墙规则和 TCP 监听；只接管工具新增的资源。"""
        events = []
        adb = shutil.which('adb')
        if not adb:
            events.append('未检测到 adb，跳过临时监听准备，继续普通 Socket 握手')
            return self._result(False, events, skipped=True)

        if serial is None:
            serial = f'{target_ip}:{self.adb_port}'
            try:
                connected = self._run([adb, 'connect', serial], timeout=8)
            except (OSError, subprocess.TimeoutExpired) as exc:
                events.append(f'ADB 连接执行失败：{exc}，继续普通 Socket 握手')
                return self._result(False, events, skipped=True)
            connect_output = f'{connected.stdout}\n{connected.stderr}'.strip()
            if connected.returncode != 0 or not re.search(r'connected to|already connected', connect_output, re.I):
                events.append(f'ADB 连接未成功：{connect_output or "无输出"}，继续普通 Socket 握手')
                return self._result(False, events, skipped=True)
            connection_type = connection_type or 'wireless'
            events.append(f'ADB 已连接：{serial}')

        use_root, root_failure = self._acquire_root(adb, serial, events)
        if not use_root and target_port < 1024:
            events.append(
                f'目标机 adb root/su 均不可用，且端口 {target_port} 需要 root：'
                f'{root_failure or "无输出"}'
            )
            self.listener_active = False
            return self._result(False, events, skipped=False, serial=serial, status=self._status())
        events.append('目标机 root 权限检查通过' if use_root else 'root 不可用，高端口尝试普通 shell 监听')

        firewall_rules = []
        if use_root and source_ip:
            firewall_ready, firewall_rules = self._ensure_handshake_firewall(
                adb, serial, target_ip, target_port, source_ip, use_root, events
            )
            if not firewall_ready:
                return self._result(
                    False, events, skipped=False, serial=serial, status=self._status()
                )
        elif source_ip:
            events.append('目标机无 root 权限，无法自动配置防火墙，继续普通 Socket 握手')
        else:
            events.append('未提供所选网卡源 IP，跳过防火墙自动配置')

        check_command = self._listen_check_command(target_port)
        listening = self._shell(adb, serial, check_command, root=use_root)
        if listening.returncode == 0:
            owned = self._listener_info
            owns_current_listener = bool(
                owned and owned.get('created')
                and owned.get('serial') == serial
                and owned.get('target_port') == target_port
            )
            if owns_current_listener:
                owned_ready = self._shell(
                    adb, serial,
                    self._owned_listen_check_command(
                        target_port, owned['listener_pid']
                    ),
                    root=owned.get('use_root', use_root),
                )
                owns_current_listener = owned_ready.returncode == 0
            if owns_current_listener:
                events.append(
                    f'复用本工具创建的 TCP 监听：{target_ip}:{target_port}，'
                    f'PID={owned["listener_pid"]}'
                )
                result = self._result(
                    True,
                    events,
                    skipped=False,
                    created=True,
                    listener_pid=owned['listener_pid'],
                    serial=serial,
                    target_port=target_port,
                    use_root=owned.get('use_root', use_root),
                    firewall_rules=firewall_rules,
                )
            else:
                events.append(
                    f'目标端口 {target_port} 已有 TCP 监听，'
                    '跳过临时服务，直接继续 Socket 握手'
                )
                result = self._result(
                    True, events, skipped=False,
                    serial=serial, target_port=target_port, use_root=use_root,
                    firewall_rules=firewall_rules,
                )
            self._set_connection(serial, connection_type or self.connection_type or 'wireless')
            self.listener_active = True
            self.listener_port = target_port
            self._listener_info = result
            result['status'] = self._status()
            return result

        log_dir = '/data/local/tmp'
        log_path = f'{log_dir}/protocol-tester-{target_port}.log'
        fifo_path = f'{log_dir}/protocol-tester-{target_port}.fifo'
        # Android 目标机可能没有 /tmp；重定向失败会让 nc 在执行前直接退出。
        # Toybox nc 会在 stdin EOF 时 shutdown(socket)，/dev/null 因而可能造成
        # “握手刚成功就断开”。FIFO 以读写方式打开，既没有数据也不会产生 EOF。
        start_command = (
            f"if [ ! -d {log_dir} ] || [ ! -w {log_dir} ]; then "
            f"echo 'log directory unavailable: {log_dir}' >&2; exit 126; "
            "elif command -v nc >/dev/null 2>&1; then "
            f"rm -f {fifo_path}; mkfifo {fifo_path} || exit 125; "
            f"nc -l -p {target_port} 0<>{fifo_path} >{log_path} 2>&1 & echo $!; "
            "elif command -v python3 >/dev/null 2>&1; then "
            f"python3 -m http.server {target_port} --bind 0.0.0.0 >{log_path} 2>&1 </dev/null & echo $!; "
            "else exit 127; fi"
        )
        started = self._shell(adb, serial, start_command, root=use_root)
        pid_match = re.search(r'(?m)^\s*(\d+)\s*$', started.stdout)
        if started.returncode != 0 or not pid_match:
            output = f'{started.stdout}\n{started.stderr}'.strip()
            events.append(f'临时监听启动失败：{output or "目标机缺少 nc/python3"}')
            self._delete_firewall_rules(
                adb, serial, firewall_rules, use_root=use_root
            )
            self.listener_active = False
            return self._result(False, events, skipped=False, serial=serial, status=self._status())

        listener_pid = int(pid_match.group(1))
        owned_check_command = self._owned_listen_check_command(
            target_port, listener_pid
        )
        confirmed = None
        for attempt in range(4):
            time.sleep(0.5 if attempt == 0 else 0.25)
            confirmed = self._shell(adb, serial, owned_check_command, root=use_root)
            if confirmed.returncode == 0:
                break
        if confirmed is None or confirmed.returncode != 0:
            self._shell(
                adb, serial,
                f'kill {listener_pid} 2>/dev/null || true; rm -f {fifo_path}',
                root=use_root,
            )
            detail_result = self._shell(
                adb, serial, f'tail -n 5 {log_path} 2>/dev/null', root=use_root
            )
            detail = f'{detail_result.stdout}\n{detail_result.stderr}'.strip()
            if confirmed.returncode == 20:
                message = (
                    f'临时进程 {listener_pid} 已退出，'
                    f'端口 {target_port} 未由该进程保持 LISTEN'
                )
            else:
                message = (
                    f'临时进程 {listener_pid} 已启动，'
                    f'但端口 {target_port} 未进入 LISTEN'
                )
            if detail:
                message += f'；目标机日志：{detail}'
            events.append(message)
            self._delete_firewall_rules(
                adb, serial, firewall_rules, use_root=use_root
            )
            self.listener_active = False
            return self._result(False, events, skipped=False, serial=serial, status=self._status())

        events.append(f'临时 TCP 监听已就绪：{target_ip}:{target_port}，PID={listener_pid}')
        result = self._result(
            True,
            events,
            created=True,
            listener_pid=listener_pid,
            serial=serial,
            target_port=target_port,
            use_root=use_root,
            firewall_rules=firewall_rules,
        )
        self._set_connection(serial, connection_type or self.connection_type or 'wireless')
        self.listener_active = True
        self.listener_port = target_port
        self._listener_info = result
        result['status'] = self._status()
        return result

    def _reuse_ready_listener(self, target_ip, target_port, serial, source_ip):
        """同设备同端口只做 LISTEN 复核和防火墙准备，不重复提权或启动进程。"""
        info = self._listener_info
        if not (
            self.listener_active and info
            and info.get('serial') == serial
            and info.get('target_port') == target_port
        ):
            return None
        adb = shutil.which('adb')
        if not adb:
            return None

        use_root = bool(info.get('use_root', serial in self._root_methods))
        check_command = self._listen_check_command(target_port)
        if info.get('created') and info.get('listener_pid'):
            check_command = self._owned_listen_check_command(
                target_port, info['listener_pid']
            )
        try:
            listening = self._shell(
                adb, serial, check_command, root=use_root
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if listening.returncode != 0:
            return None

        identity = (
            f'，PID={info["listener_pid"]}' if info.get('listener_pid') else ''
        )
        events = [
            f'复用当前 ADB 监听：{target_ip}:{target_port}{identity}，'
            '跳过重复 adb root 和监听启动'
        ]
        if use_root and source_ip:
            firewall_ready, added_rules = self._ensure_handshake_firewall(
                adb, serial, target_ip, target_port, source_ip, use_root, events
            )
            if not firewall_ready:
                # 防火墙准备失败不接管或清理已经可用的监听器。
                return self._result(
                    False, events, skipped=False, serial=serial, status=self._status()
                )
        elif source_ip:
            added_rules = []
            events.append('目标机无 root 权限，无法自动配置防火墙，继续普通 Socket 握手')
        else:
            added_rules = []

        # 保留本工具此前添加且仍需负责回收的规则，避免重复握手丢失所有权。
        firewall_rules = []
        seen = set()
        for rule in list(info.get('firewall_rules') or []) + added_rules:
            key = (rule.get('chain'), rule.get('spec'))
            if key not in seen:
                seen.add(key)
                firewall_rules.append(rule)
        result = self._result(
            True,
            events,
            skipped=False,
            created=bool(info.get('created')),
            listener_pid=info.get('listener_pid'),
            serial=serial,
            target_port=target_port,
            use_root=use_root,
            firewall_rules=firewall_rules,
        )
        self._listener_info = result
        self.listener_port = target_port
        result['status'] = self._status()
        return result

    def prepare_for_handshake(self, target_ip, target_port, source_ip=None):
        """一键握手优先复用有效监听；失效或参数变化时才完整准备。"""
        if not self.active_serial:
            return None
        if self.target_ip and self.target_ip != target_ip:
            return self._result(False, [
                f'ADB 设备地址 {self.target_ip} 与 Socket 目标 {target_ip} 不一致，请重新选择连接'
            ], serial=self.active_serial, status=self._status())
        reused = self._reuse_ready_listener(
            target_ip, target_port, self.active_serial, source_ip
        )
        if reused is not None:
            return reused
        return self.ensure_listener(
            target_ip, target_port,
            serial=self.active_serial,
            connection_type=self.connection_type,
            source_ip=source_ip,
        )

    def cleanup_listener(self, listener_info):
        """清理工具新增的监听和防火墙规则，不动用户原有服务与规则。"""
        if not listener_info:
            return False
        created = bool(listener_info.get('created'))
        firewall_rules = listener_info.get('firewall_rules') or []
        if not created and not firewall_rules:
            return False
        adb = shutil.which('adb')
        if not adb:
            return False
        serial = listener_info.get('serial')
        if not serial:
            return False
        use_root = listener_info.get('use_root', True)
        try:
            listener_cleaned = True
            if created:
                pid = listener_info.get('listener_pid')
                if not pid:
                    return False
                port = listener_info.get('target_port') or self.listener_port
                if port:
                    # kill 返回成功不代表进程已退出或端口已释放，必须复核 LISTEN。
                    check_command = self._listen_check_command(port)
                    fifo_path = f'/data/local/tmp/protocol-tester-{port}.fifo'
                    cleanup_command = (
                        f'kill {pid} 2>/dev/null || true; sleep 0.1; '
                        f'rm -f {fifo_path}; '
                        f'if ( {check_command} ); then exit 1; else exit 0; fi'
                    )
                else:
                    # 兼容旧调用中没有端口信息的记录，至少复核 PID 已不存在。
                    cleanup_command = (
                        f'kill {pid} 2>/dev/null || true; sleep 0.1; '
                        f'! kill -0 {pid} 2>/dev/null'
                    )
                result = self._shell(adb, serial, cleanup_command, root=use_root)
                listener_cleaned = result.returncode == 0

            firewall_cleaned = self._delete_firewall_rules(
                adb, serial, firewall_rules, use_root=use_root
            )
            if created and listener_cleaned and firewall_cleaned:
                current = self._listener_info
                if not current or (
                    current.get('serial') == serial
                    and current.get('listener_pid') == listener_info.get('listener_pid')
                ):
                    self.listener_active = False
                    self.listener_port = None
                    self._listener_info = None
            return listener_cleaned and firewall_cleaned
        except (OSError, subprocess.TimeoutExpired):
            return False


adb_listener = ADBListenerManager()
