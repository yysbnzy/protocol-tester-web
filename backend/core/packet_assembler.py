# -*- coding: utf-8 -*-
"""
协议报文组装器
组装各种协议的报文，支持合法值和非法值
"""

import struct
import re
import ipaddress


def parse_tcp_options(value):
    """按 kind/length 解析 TCP Options，禁止静默丢弃非法或剩余字节。"""
    if value is None:
        return []
    text = str(value).strip()
    if text.lower().startswith('0x'):
        text = text[2:]
    text = re.sub(r'\s+', '', text)
    if not text:
        return []
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError('TCP Options 必须是完整的十六进制字节') from exc

    options = []
    offset = 0
    while offset < len(data):
        kind = data[offset]
        if kind == 0:
            options.append(('EOL', None))
            if any(data[offset + 1:]):
                raise ValueError('TCP Options 的 EOL 后只能保留全零填充')
            break
        if kind == 1:
            options.append(('NOP', None))
            offset += 1
            continue
        if offset + 2 > len(data):
            raise ValueError(f'TCP Option kind={kind} 缺少 Length 字节')
        length = data[offset + 1]
        if length < 2:
            raise ValueError(f'TCP Option kind={kind} 的 Length 不能小于 2')
        end = offset + length
        if end > len(data):
            raise ValueError(f'TCP Option kind={kind} 的 Length 超出实际数据长度')
        body = data[offset + 2:end]
        if kind == 2:
            if length != 4:
                raise ValueError('MSS Option 长度必须为 4')
            options.append(('MSS', int.from_bytes(body, 'big')))
        elif kind == 3:
            if length != 3:
                raise ValueError('Window Scale Option 长度必须为 3')
            options.append(('WScale', body[0]))
        elif kind == 4:
            if length != 2:
                raise ValueError('SACK Permitted Option 长度必须为 2')
            options.append(('SAckOK', None))
        elif kind == 8:
            if length != 10:
                raise ValueError('Timestamp Option 长度必须为 10')
            options.append(('Timestamp', struct.unpack('>II', body)))
        else:
            options.append((kind, body))
        offset = end
    return options


def build_tls_record(content_type, version, payload, length=None):
    """构建 TLS Record；Length 默认取实际 Payload 长度，可被非法字段覆盖。"""
    if not isinstance(payload, bytes):
        raise TypeError('TLS Payload 必须是 bytes')
    record_length = len(payload) if length is None else length
    for value, maximum, name in (
        (content_type, 0xFF, 'Content Type'),
        (version, 0xFFFF, 'Record Version'),
        (record_length, 0xFFFF, 'Length'),
    ):
        if not isinstance(value, int) or not 0 <= value <= maximum:
            raise ValueError(f'TLS {name} 必须在 0-{maximum} 之间，当前值: {value}')
    if len(payload) > 0xFFFF:
        raise ValueError('TLS Record Payload 不能超过 65535 字节')
    return struct.pack('>BHH', content_type, version, record_length) + payload


def _http_body_bytes(value):
    """HTTP Body 默认按 UTF-8 文本；显式 hex:/0x 前缀用于精确字节。"""
    if value is None:
        return b''
    if isinstance(value, bytes):
        return value
    text = str(value)
    stripped = text.strip()
    if stripped.lower().startswith('ascii:'):
        return text[len('ascii:'):].encode('utf-8')
    if stripped.lower().startswith(('hex:', '0x')):
        hex_text = stripped[4:] if stripped.lower().startswith('hex:') else stripped[2:]
        compact = re.sub(r'[\s,:-]', '', hex_text)
        try:
            return bytes.fromhex(compact)
        except ValueError as exc:
            raise ValueError('HTTP Body 的 HEX 格式无效') from exc
    return text.encode('utf-8')


def build_http_message(fields, illegal_fields=None):
    """构建 HTTP/1.0、HTTP/1.1 请求或响应，允许字段级非法变体。"""
    fields = fields or {}
    illegal = {
        str(field).split('.', 1)[-1]
        for field in (illegal_fields or [])
    }

    def value(name, default=''):
        field_value = fields.get(name, fields.get(f'HTTP.{name}', default))
        return default if field_value is None else str(field_value)

    message_type = value('message_type', 'Request').strip().lower()
    is_response = message_type in ('response', '响应')
    version = value('version', 'HTTP/1.1')
    body_value = fields.get('payload', fields.get('HTTP.payload', value('body', '')))
    body = _http_body_bytes(body_value)

    custom_start_line = value('start_line', '')
    if custom_start_line or 'start_line' in illegal:
        start_line = custom_start_line
    elif is_response:
        status_code = value('status_code', '200').strip()
        reason = value('reason', 'OK')
        start_line = f'{version} {status_code} {reason}'.rstrip()
    else:
        start_line = ' '.join((
            value('method', 'GET'), value('uri', '/'), version,
        ))

    if 'start_line' not in illegal and not custom_start_line:
        for label, component in (
            ('Method', value('method', 'GET')),
            ('URI', value('uri', '/')),
            ('Version', version),
            ('Status Code', value('status_code', '200')),
            ('Reason', value('reason', 'OK')),
        ):
            if '\r' in component or '\n' in component:
                raise ValueError(f'HTTP {label} 合法值不能包含 CR/LF')

    headers = []
    host = value('host', '')
    content_type = value('content_type', '')
    connection = value('connection', '')
    transfer_encoding = value('transfer_encoding', '')
    if host:
        headers.append(f'Host: {host}')
    if content_type:
        headers.append(f'Content-Type: {content_type}')
    if connection:
        headers.append(f'Connection: {connection}')
    if transfer_encoding:
        headers.append(f'Transfer-Encoding: {transfer_encoding}')

    # 正常分块消息不自动携带 Content-Length；非法测试可显式制造两者冲突。
    if not transfer_encoding or 'content_length' in illegal:
        content_length = value('content_length', 'auto').strip()
        if 'content_length' not in illegal and content_length.lower() in ('', 'auto'):
            content_length = str(len(body))
        if content_length:
            headers.append(f'Content-Length: {content_length}')

    extra_headers = value('headers', '').replace('\r\n', '\n').replace('\r', '\n')
    for line in extra_headers.split('\n'):
        if not line:
            continue
        if 'headers' not in illegal and ':' not in line:
            raise ValueError(f'HTTP Header 缺少冒号: {line}')
        headers.append(line)

    head = '\r\n'.join([start_line] + headers).encode('utf-8')
    return head + b'\r\n\r\n' + body


def build_someip_sd_payload(flags, entry_type, service_id, instance_id,
                            major_version, ttl, option_type, option_ip,
                            option_protocol, option_port):
    """构建含一个 Service Entry 和一个 IPv4 Endpoint Option 的 SD Payload。"""
    try:
        packed_ip = ipaddress.IPv4Address(option_ip).packed
    except ipaddress.AddressValueError as exc:
        raise ValueError(f'SOME/IP-SD Option IP 格式无效: {option_ip}') from exc

    # Entry: Type/Index1/Index2/NumOpts(4) + Service/Instance(4)
    #        + MajorVersion(1) + TTL(3) + Reserved(4) = 16 bytes。
    entry = struct.pack(
        '>BBBBHHB', entry_type, 0, 0, 0x10,
        service_id, instance_id, major_version,
    ) + (ttl & 0xFFFFFF).to_bytes(3, 'big') + b'\x00' * 4

    # IPv4 Endpoint Option: Length=9，Length 不包含自身和 Type。
    option = struct.pack(
        '>HBB4sBBH', 9, option_type, 0, packed_ip,
        0, option_protocol, option_port,
    )
    return (
        struct.pack('>B3x', flags)
        + struct.pack('>I', len(entry)) + entry
        + struct.pack('>I', len(option)) + option
    )


class PacketAssembler:
    """报文组装器"""
    
    def __init__(self):
        self.protocol_builders = {
            'ARP': self._build_arp,
            'IP': self._build_ip,
            'TCP': self._build_tcp,
            'UDP': self._build_udp,
            'ICMP': self._build_icmp,
            'SOMEIP': self._build_someip,
            'SOMEIP-SD': self._build_someip_sd,
            'DOIP': self._build_doip,
            'TLS': self._build_tls,
            'HTTP': self._build_http,
        }
        
        # 协议字段验证规则
        self.validation_rules = {
            'port': {
                'min': 0,
                'max': 65535,
                'error_msg': '端口号必须在 0-65535 之间'
            },
            'u8': {  # 8位无符号整数
                'min': 0,
                'max': 255,
                'error_msg': '值必须在 0-255 之间'
            },
            'u16': {  # 16位无符号整数
                'min': 0,
                'max': 65535,
                'error_msg': '值必须在 0-65535 之间'
            },
            'u32': {  # 32位无符号整数
                'min': 0,
                'max': 4294967295,
                'error_msg': '值必须在 0-4294967295 之间'
            }
        }
    
    def _validate_port(self, value, field_name='端口号'):
        """验证端口号"""
        try:
            port = self._parse_value(value, 0)
            if port < 0 or port > 65535:
                return False, f'{field_name}必须在 0-65535 之间，当前值: {port}'
            return True, port
        except (ValueError, TypeError):
            return False, f'{field_name}必须是有效的数字，当前值: {value}'
    
    def _validate_ip(self, ip_str, field_name='IP地址'):
        """验证IP地址格式"""
        if not ip_str or not isinstance(ip_str, str):
            return False, f'{field_name}不能为空'
        
        # 基本IP格式验证
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(ip_pattern, ip_str):
            return False, f'{field_name}格式错误，应为 xxx.xxx.xxx.xxx 格式，当前值: {ip_str}'
        
        # 验证每个段的范围
        parts = ip_str.split('.')
        for i, part in enumerate(parts):
            try:
                num = int(part)
                if num < 0 or num > 255:
                    return False, f'{field_name}第{i+1}段必须在 0-255 之间，当前值: {part}'
            except (ValueError, TypeError):
                return False, f'{field_name}包含无效数字: {part}'
        
        return True, ip_str
    
    def _validate_u8(self, value, field_name='值'):
        """验证8位无符号整数"""
        try:
            num = self._parse_value(value, 0)
            if num < 0 or num > 255:
                return False, f'{field_name}必须在 0-255 之间，当前值: {num}'
            return True, num
        except (ValueError, TypeError):
            return False, f'{field_name}必须是有效的数字，当前值: {value}'
    
    def _validate_u16(self, value, field_name='值'):
        """验证16位无符号整数"""
        try:
            num = self._parse_value(value, 0)
            if num < 0 or num > 65535:
                return False, f'{field_name}必须在 0-65535 之间，当前值: {num}'
            return True, num
        except (ValueError, TypeError):
            return False, f'{field_name}必须是有效的数字，当前值: {value}'
    
    def _validate_u32(self, value, field_name='值'):
        """验证32位无符号整数"""
        try:
            num = self._parse_value(value, 0)
            if num < 0 or num > 4294967295:
                return False, f'{field_name}必须在 0-4294967295 之间，当前值: {num}'
            return True, num
        except (ValueError, TypeError):
            return False, f'{field_name}必须是有效的数字，当前值: {value}'
    
    def _validate_mac(self, mac_str, field_name='MAC地址'):
        """验证MAC地址格式"""
        if not mac_str or not isinstance(mac_str, str):
            return False, f'{field_name}不能为空'
        
        # 支持格式: 00:11:22:33:44:55 或 00-11-22-33-44-55 或 001122334455
        mac_clean = mac_str.replace(':', '').replace('-', '').upper()
        
        if len(mac_clean) != 12:
            return False, f'{field_name}格式错误，应为6字节(12个十六进制字符)，当前: {mac_str}'
        
        if not all(c in '0123456789ABCDEF' for c in mac_clean):
            return False, f'{field_name}包含非法字符，应为十六进制字符，当前: {mac_str}'
        
        return True, mac_str
    
    def assemble(self, protocol, fields, illegal_fields=None, illegal_values=None):
        """
        组装报文
        
        Args:
            protocol: 协议类型
            fields: 字段值字典 {field_name: value}
            illegal_fields: 非法字段列表
            illegal_values: 非法字段值字典 {field_name: value}
            
        Returns:
            dict: {success, packet_hex, packet_bytes, layers, error}
        """
        illegal_fields = illegal_fields or []
        illegal_values = illegal_values or {}
        builder = self.protocol_builders.get(protocol)
        
        if not builder:
            return {
                'success': False,
                'error': f'不支持的协议: {protocol}',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
        
        # 用 illegal_values 替换 fields 中对应字段的值
        # 注意：这里不校验非法值的范围
        merged_fields = dict(fields)  # 复制一份
        for field_name in illegal_fields:
            if field_name in illegal_values:
                merged_fields[field_name] = illegal_values[field_name]
        
        # 字段名去前缀：支持 TCP.srcport -> srcport 的兼容
        prefix_map = {
            'TCP': 'TCP.',
            'UDP': 'UDP.',
            'IP': 'IP.',
            'ICMP': 'ICMP.',
            'ARP': 'ARP.',
            'SOMEIP': 'SOMEIP.',
            'SOMEIP-SD': 'SOMEIP-SD.',
            'DOIP': 'DOIP.',
            'TLS': 'TLS.',
            'HTTP': 'HTTP.',
        }
        prefix = prefix_map.get(protocol, '')
        if prefix:
            clean_fields = {}
            for k, v in merged_fields.items():
                if k.startswith(prefix):
                    clean_fields[k[len(prefix):]] = v
                else:
                    clean_fields[k] = v
            merged_fields = clean_fields
            # 同步去前缀 illegal_fields
            illegal_fields = [f[len(prefix):] if f.startswith(prefix) else f for f in illegal_fields]
        
        # 先进行输入验证（只验证非非法字段）
        validation_result = self._validate_inputs(protocol, merged_fields, illegal_fields)
        if not validation_result['valid']:
            return {
                'success': False,
                'error': validation_result['error'],
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
        
        try:
            result = builder(merged_fields, illegal_fields)
            # 将 bytes 转换为 list 以便 JSON 序列化
            if 'packet_bytes' in result and isinstance(result['packet_bytes'], bytes):
                result['packet_bytes'] = list(result['packet_bytes'])
            return result
        except struct.error as e:
            # 捕获 struct 错误并转换为友好提示
            error_msg = str(e)
            if 'requires 0 <= number' in error_msg:
                return {
                    'success': False,
                    'error': '数值超出有效范围，请检查输入值是否在允许范围内',
                    'packet_hex': '',
                    'packet_bytes': [],
                    'layers': []
                }
            return {
                'success': False,
                'error': f'数据格式错误: {error_msg}',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
        except Exception as e:
            return {
                'success': False,
                'error': f'组装失败: {str(e)}',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
    
    def _validate_inputs(self, protocol, fields, illegal_fields=None):
        """
        根据协议类型验证输入
        
        Args:
            protocol: 协议类型
            fields: 字段值
            illegal_fields: 非法字段列表（这些字段跳过验证）n        
        Returns:
            dict: {'valid': bool, 'error': str}
        """
        illegal_fields = illegal_fields or []
        
        try:
            if protocol == 'TCP':
                return self._validate_tcp_inputs(fields, illegal_fields)
            elif protocol == 'IP':
                return self._validate_ip_inputs(fields, illegal_fields)
            elif protocol == 'UDP':
                return self._validate_udp_inputs(fields, illegal_fields)
            elif protocol == 'ICMP':
                return self._validate_icmp_inputs(fields, illegal_fields)
            elif protocol == 'ARP':
                return self._validate_arp_inputs(fields, illegal_fields)
            elif protocol in ['SOMEIP', 'SOMEIP-SD']:
                return self._validate_someip_inputs(fields, illegal_fields)
            else:
                # 其他协议暂不详细验证
                return {'valid': True, 'error': None}
        except Exception as e:
            return {'valid': False, 'error': f'输入验证失败: {str(e)}'}
    
    def _validate_tcp_inputs(self, fields, illegal_fields=None):
        """验证TCP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        # 验证源端口（如果不是非法字段）
        if 'srcport' in fields and 'srcport' not in illegal_fields:
            valid, result = self._validate_port(fields['srcport'], '源端口')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证目的端口（如果不是非法字段）
        if 'dstport' in fields and 'dstport' not in illegal_fields:
            valid, result = self._validate_port(fields['dstport'], '目的端口')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证seq号（如果不是非法字段）
        if 'seq' in fields and 'seq' not in illegal_fields:
            valid, result = self._validate_u32(fields['seq'], '序列号(seq)')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证ack号（如果不是非法字段）
        if 'ack' in fields and 'ack' not in illegal_fields:
            valid, result = self._validate_u32(fields['ack'], '确认号(ack)')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证窗口大小（如果不是非法字段）
        if 'window_size' in fields and 'window_size' not in illegal_fields:
            valid, result = self._validate_u16(fields['window_size'], '窗口大小')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _validate_ip_inputs(self, fields, illegal_fields=None):
        """验证IP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        # 验证版本（如果不是非法字段）
        if 'version' in fields and 'version' not in illegal_fields:
            valid, result = self._validate_u8(fields['version'], 'IP版本')
            if not valid:
                return {'valid': False, 'error': result}
            # IP版本通常是4或6
            if result not in [4, 6]:
                return {'valid': False, 'error': f'IP版本必须是4或6，当前值: {result}'}
        
        # 验证TTL（如果不是非法字段）
        if 'ttl' in fields and 'ttl' not in illegal_fields:
            valid, result = self._validate_u8(fields['ttl'], 'TTL')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证源IP（如果不是非法字段）
        if 'src' in fields and 'src' not in illegal_fields:
            valid, result = self._validate_ip(fields['src'], '源IP地址')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证目的IP（如果不是非法字段）
        if 'dst' in fields and 'dst' not in illegal_fields:
            valid, result = self._validate_ip(fields['dst'], '目的IP地址')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证TOS（如果不是非法字段）
        if 'tos' in fields and 'tos' not in illegal_fields:
            valid, result = self._validate_u8(fields['tos'], 'TOS')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证ID（如果不是非法字段）
        if 'id' in fields and 'id' not in illegal_fields:
            valid, result = self._validate_u16(fields['id'], '标识符(ID)')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _validate_udp_inputs(self, fields, illegal_fields=None):
        """验证UDP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        if 'srcport' in fields and 'srcport' not in illegal_fields:
            valid, result = self._validate_port(fields['srcport'], '源端口')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'dstport' in fields and 'dstport' not in illegal_fields:
            valid, result = self._validate_port(fields['dstport'], '目的端口')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'length' in fields and 'length' not in illegal_fields:
            valid, result = self._validate_u16(fields['length'], '长度')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'checksum' in fields and 'checksum' not in illegal_fields:
            valid, result = self._validate_u16(fields['checksum'], '校验和')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _validate_icmp_inputs(self, fields, illegal_fields=None):
        """验证ICMP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        if 'type' in fields and 'type' not in illegal_fields:
            valid, result = self._validate_u8(fields['type'], '类型(type)')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'code' in fields and 'code' not in illegal_fields:
            valid, result = self._validate_u8(fields['code'], '代码(code)')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'id' in fields and 'id' not in illegal_fields:
            valid, result = self._validate_u16(fields['id'], '标识符(id)')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'seq' in fields and 'seq' not in illegal_fields:
            valid, result = self._validate_u16(fields['seq'], '序列号(seq)')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _validate_arp_inputs(self, fields, illegal_fields=None):
        """验证ARP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        if 'src.hw_mac' in fields and 'src.hw_mac' not in illegal_fields:
            valid, result = self._validate_mac(fields['src.hw_mac'], '源MAC地址')
            if not valid:
                return {'valid': False, 'error': result}
        
        if 'dst.hw_mac' in fields and 'dst.hw_mac' not in illegal_fields:
            valid, result = self._validate_mac(fields['dst.hw_mac'], '目的MAC地址')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _validate_someip_inputs(self, fields, illegal_fields=None):
        """验证SOME/IP输入（跳过非法字段）"""
        illegal_fields = illegal_fields or []
        
        # 验证 service ID（如果不是非法字段）
        if 'service' in fields and 'service' not in illegal_fields:
            valid, result = self._validate_u16(fields['service'], 'Service ID')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证 method ID（如果不是非法字段）
        if 'method' in fields and 'method' not in illegal_fields:
            valid, result = self._validate_u16(fields['method'], 'Method ID')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证 client ID（如果不是非法字段）
        if 'client' in fields and 'client' not in illegal_fields:
            valid, result = self._validate_u16(fields['client'], 'Client ID')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证 session ID（如果不是非法字段）
        if 'session' in fields and 'session' not in illegal_fields:
            valid, result = self._validate_u16(fields['session'], 'Session ID')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证 protocol version（如果不是非法字段）
        if 'proto_ver' in fields and 'proto_ver' not in illegal_fields:
            valid, result = self._validate_u8(fields['proto_ver'], 'Protocol Version')
            if not valid:
                return {'valid': False, 'error': result}
        
        # 验证 interface version（如果不是非法字段）
        if 'iface_ver' in fields and 'iface_ver' not in illegal_fields:
            valid, result = self._validate_u8(fields['iface_ver'], 'Interface Version')
            if not valid:
                return {'valid': False, 'error': result}
        
        return {'valid': True, 'error': None}
    
    def _parse_value(self, value_str, default=0):
        """解析字段值"""
        if value_str is None or value_str == '':
            return default
        
        value_str = str(value_str).strip()
        
        if not value_str:
            return default
        
        # 十六进制
        if value_str.startswith('0x') or value_str.startswith('0X'):
            try:
                return int(value_str, 16)
            except ValueError:
                return default
        
        # 十进制
        try:
            return int(value_str)
        except ValueError:
            return default
    
    def _parse_payload(self, value, allow_text=False):
        """解析 HEX/ASCII Payload，与 Scapy 实际发送链路保持一致。"""
        if value is None:
            return b''
        text = str(value).strip()
        if not text:
            return b''
        if text.lower().startswith('ascii:'):
            return text[6:].encode('utf-8')
        if text.lower().startswith('hex:'):
            text = text[4:].strip()
        if text.lower().startswith('0x'):
            text = text[2:]
        compact = re.sub(r'[\s,:-]', '', text)
        try:
            if len(compact) % 2:
                raise ValueError('odd byte count')
            return bytes.fromhex(compact)
        except ValueError:
            if allow_text:
                return str(value).encode('utf-8')
            raise ValueError('Payload 格式无效，请输入 HEX、hex:... 或 ascii:...')

    def _parse_ip(self, ip_str):
        """解析 IP 地址为字节"""
        try:
            parts = ip_str.split('.')
            return bytes([int(p) for p in parts])
        except (ValueError, IndexError):
            return bytes([192, 168, 1, 1])  # 默认
    
    def _mac_to_bytes(self, mac_str, field_name='MAC地址'):
        """
        将 MAC 地址转换为 6 字节，容忍非法输入。
        非法字段测试时用户可能填入 'GG:GG:...' 等无法解析的值，
        此时提取其中的十六进制字符，不足 12 位用 'F' 补齐，保证组装不中断。
        """
        cleaned = (mac_str or '').replace(':', '').replace('-', '').upper()
        hex_only = ''.join(c for c in cleaned if c in '0123456789ABCDEF')
        hex_only = (hex_only + 'F' * 12)[:12]
        try:
            return bytes.fromhex(hex_only)
        except ValueError:
            return b'\xff' * 6

    def _build_arp(self, fields, illegal_fields):
        """构建 ARP 报文（完整28字节）"""
        layers = []
        
        # ARP 字段
        proto_type = self._parse_value(fields.get('proto.type') or '0x0800')
        opcode = self._parse_value(fields.get('opcode') or '1')
        src_mac = fields.get('src.hw_mac') or '00:11:22:33:44:55'
        dst_mac = fields.get('dst.hw_mac') or '00:00:00:00:00:00'
        src_ip = fields.get('src_ip') or '192.168.1.100'
        dst_ip = fields.get('dst_ip') or '192.168.1.1'
        
        arp_fields = [
            {'name': 'Hardware Type', 'value': '0x0001 (Ethernet)', 'illegal': False},
            {'name': 'Protocol Type', 'value': f'0x{proto_type:04X}', 'illegal': 'proto.type' in illegal_fields},
            {'name': 'Hardware Size', 'value': '6', 'illegal': False},
            {'name': 'Protocol Size', 'value': '4', 'illegal': False},
            {'name': 'Opcode', 'value': f'0x{opcode:04X}', 'illegal': 'opcode' in illegal_fields},
            {'name': 'Sender MAC', 'value': src_mac, 'illegal': 'src.hw_mac' in illegal_fields},
            {'name': 'Sender IP', 'value': src_ip, 'illegal': 'src_ip' in illegal_fields},
            {'name': 'Target MAC', 'value': dst_mac, 'illegal': 'dst.hw_mac' in illegal_fields},
            {'name': 'Target IP', 'value': dst_ip, 'illegal': 'dst_ip' in illegal_fields},
        ]
        layers.append({'name': 'ARP', 'fields': arp_fields})
        
        # 构建字节：header(8) + sender_mac(6) + sender_ip(4) + target_mac(6) + target_ip(4) = 28字节
        src_mac_bytes = self._mac_to_bytes(src_mac, 'Sender MAC')
        dst_mac_bytes = self._mac_to_bytes(dst_mac, 'Target MAC')
        src_ip_bytes = self._parse_ip(src_ip)
        dst_ip_bytes = self._parse_ip(dst_ip)
        
        packet_bytes = struct.pack('>HHBBH', 0x0001, proto_type, 6, 4, opcode)
        packet_bytes += src_mac_bytes + src_ip_bytes + dst_mac_bytes + dst_ip_bytes
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_ip(self, fields, illegal_fields):
        """构建 IP 报文"""
        layers = []
        
        # IP 字段
        version = self._parse_value(fields.get('version') or '4')
        tos = self._parse_value(fields.get('tos') or '0')
        ident = self._parse_value(fields.get('id') or '0x1234')
        ttl = self._parse_value(fields.get('ttl') or '64')
        checksum = self._parse_value(fields.get('checksum') or '0')
        src_ip = self._parse_ip(fields.get('src') or '192.168.1.100')
        dst_ip = self._parse_ip(fields.get('dst') or '192.168.1.1')
        
        # 协议号：从字段获取，或由调用方通过 _ip_protocol 传入
        protocol_num = self._parse_value(fields.get('_ip_protocol') or '6')
        proto_name_map = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}
        proto_display = f'{proto_name_map.get(protocol_num, f"Unknown")} ({protocol_num})'
        
        # IP报文长度：header(20) + 上层payload长度（如有）
        payload = self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        ip_total_len = 20 + self._parse_value(fields.get('_payload_len') or str(len(payload)))
        if 'total_len' in illegal_fields:
            ip_total_len = self._parse_value(fields.get('total_len'), ip_total_len)
        
        ip_fields = [
            {'name': 'Version', 'value': str(version), 'illegal': 'version' in illegal_fields},
            {'name': 'IHL', 'value': '5', 'illegal': False},
            {'name': 'TOS', 'value': f'0x{tos:02X}', 'illegal': 'tos' in illegal_fields},
            {'name': 'Total Length', 'value': str(ip_total_len), 'illegal': False},
            {'name': 'Identification', 'value': f'0x{ident:04X}', 'illegal': 'id' in illegal_fields},
            {'name': 'Flags', 'value': '0x0000', 'illegal': False},
            {'name': 'TTL', 'value': str(ttl), 'illegal': 'ttl' in illegal_fields},
            {'name': 'Protocol', 'value': proto_display, 'illegal': False},
            {'name': 'Checksum', 'value': f'0x{checksum:04X}', 'illegal': 'checksum' in illegal_fields},
            {'name': 'Source IP', 'value': fields.get('src', '192.168.1.100'), 'illegal': 'src' in illegal_fields},
            {'name': 'Dest IP', 'value': fields.get('dst', '192.168.1.1'), 'illegal': 'dst' in illegal_fields},
        ]
        layers.append({'name': 'IP', 'fields': ip_fields})
        
        # 构建字节
        packet_bytes = struct.pack('>BBHHHBBH',
            (version << 4) | 5,  # Version + IHL
            tos,
            ip_total_len,  # Total length
            ident,
            0x0000,  # Flags + Fragment offset
            ttl,
            protocol_num,  # Protocol (动态)
            checksum
        ) + src_ip + dst_ip
        packet_bytes += self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_tcp(self, fields, illegal_fields):
        """构建 TCP 报文"""
        layers = []
        
        # TCP 字段
        src_port = self._parse_value(fields.get('srcport') or '12345')
        dst_port = self._parse_value(fields.get('dstport') or '80')
        seq = self._parse_value(fields.get('seq') or '0')
        ack = self._parse_value(fields.get('ack') or '0')
        flags = self._parse_value(fields.get('flags') or '0x02')
        window = self._parse_value(fields.get('window_size') or '65535')
        checksum = self._parse_value(fields.get('checksum') or '0')
        urgent_pointer = self._parse_value(fields.get('urgent_pointer') or '0')
        options = fields.get('options', '')  # TCP Options 字段
        
        # 对于非法字段，截断值以适应 struct 格式（模拟溢出行为）
        if 'srcport' in illegal_fields:
            src_port = src_port & 0xFFFF  # 截断到 16 位
        if 'dstport' in illegal_fields:
            dst_port = dst_port & 0xFFFF
        if 'window_size' in illegal_fields:
            window = window & 0xFFFF
        if 'urgent_pointer' in illegal_fields:
            urgent_pointer = urgent_pointer & 0xFFFF
        if not 0 <= urgent_pointer <= 0xFFFF:
            raise ValueError('TCP Urgent Pointer 必须在 0-65535 之间')

        # 先按 TLV 校验，再保留原始字节用于旧组装 API。
        options_bytes = b''
        if options:
            parse_tcp_options(options)
            options_str = str(options).strip()
            if options_str.lower().startswith('0x'):
                options_str = options_str[2:]
            options_str = re.sub(r'\s+', '', options_str)
            if options_str:
                options_bytes = bytes.fromhex(options_str)
        
        # 计算 Data Offset (以 4 字节为单位，最小是 5，即 20 字节头部)
        header_len = 20 + len(options_bytes)
        data_offset = (header_len + 3) // 4  # 向上取整到 4 字节边界
        if data_offset < 5:
            data_offset = 5
        
        # 填充 Options 到 4 字节边界
        padding_len = data_offset * 4 - header_len
        if padding_len > 0:
            options_bytes += b'\x00' * padding_len
        
        tcp_fields = [
            {'name': 'Source Port', 'value': str(src_port), 'illegal': 'srcport' in illegal_fields},
            {'name': 'Dest Port', 'value': str(dst_port), 'illegal': 'dstport' in illegal_fields},
            {'name': 'Sequence Number', 'value': f'0x{seq:08X}', 'illegal': 'seq' in illegal_fields},
            {'name': 'Ack Number', 'value': f'0x{ack:08X}', 'illegal': 'ack' in illegal_fields},
            {'name': 'Data Offset', 'value': str(data_offset), 'illegal': False},
            {'name': 'Flags', 'value': f'0x{flags:02X}', 'illegal': 'flags' in illegal_fields},
            {'name': 'Window Size', 'value': str(window), 'illegal': 'window_size' in illegal_fields},
            {'name': 'Checksum', 'value': f'0x{checksum:04X}', 'illegal': 'checksum' in illegal_fields},
            {'name': 'Urgent Pointer', 'value': str(urgent_pointer), 'illegal': 'urgent_pointer' in illegal_fields},
        ]
        
        # 如果有 Options，添加到字段列表
        if options_bytes:
            tcp_fields.append({
                'name': 'Options', 
                'value': options if options else options_bytes.hex(), 
                'illegal': 'options' in illegal_fields
            })
        
        layers.append({'name': 'TCP', 'fields': tcp_fields})
        
        # 构建字节
        packet_bytes = struct.pack('>HHIIHHHH',
            src_port,
            dst_port,
            seq,
            ack,
            (data_offset << 12) | flags,  # Data offset + flags
            window,
            checksum,
            urgent_pointer
        )
        
        # 添加 Options 与实际 Payload
        if options_bytes:
            packet_bytes += options_bytes
        packet_bytes += self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_udp(self, fields, illegal_fields):
        """构建 UDP 报文"""
        layers = []
        
        src_port = self._parse_value(fields.get('srcport') or '12345')
        dst_port = self._parse_value(fields.get('dstport') or '53')
        payload = self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        length = 8 + len(payload)
        if 'length' in illegal_fields:
            length = self._parse_value(fields.get('length'), length)
        checksum = self._parse_value(fields.get('checksum') or '0')
        
        # 对于非法字段，截断值以适应 struct 格式
        if 'srcport' in illegal_fields:
            src_port = src_port & 0xFFFF
        if 'dstport' in illegal_fields:
            dst_port = dst_port & 0xFFFF
        
        udp_fields = [
            {'name': 'Source Port', 'value': str(src_port), 'illegal': 'srcport' in illegal_fields},
            {'name': 'Dest Port', 'value': str(dst_port), 'illegal': 'dstport' in illegal_fields},
            {'name': 'Length', 'value': str(length), 'illegal': False},
            {'name': 'Checksum', 'value': f'0x{checksum:04X}', 'illegal': 'checksum' in illegal_fields},
        ]
        layers.append({'name': 'UDP', 'fields': udp_fields})
        
        packet_bytes = struct.pack('>HHHH', src_port, dst_port, length, checksum) + payload
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_icmp(self, fields, illegal_fields):
        """构建 ICMP 报文"""
        layers = []
        
        icmp_type = self._parse_value(fields.get('type') or '8')
        code = self._parse_value(fields.get('code') or '0')
        checksum = self._parse_value(fields.get('checksum') or '0')
        ident = self._parse_value(fields.get('id') or '0x1234')
        seq = self._parse_value(fields.get('seq') or '1')
        
        icmp_fields = [
            {'name': 'Type', 'value': str(icmp_type), 'illegal': 'type' in illegal_fields},
            {'name': 'Code', 'value': str(code), 'illegal': 'code' in illegal_fields},
            {'name': 'Checksum', 'value': f'0x{checksum:04X}', 'illegal': 'checksum' in illegal_fields},
            {'name': 'Identifier', 'value': f'0x{ident:04X}', 'illegal': 'id' in illegal_fields},
            {'name': 'Sequence Number', 'value': str(seq), 'illegal': 'seq' in illegal_fields},
        ]
        layers.append({'name': 'ICMP', 'fields': icmp_fields})
        
        packet_bytes = struct.pack('>BBHHH', icmp_type, code, checksum, ident, seq)
        packet_bytes += self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_someip(self, fields, illegal_fields):
        """构建 SOME/IP 报文"""
        layers = []
        
        service = self._parse_value(fields.get('service') or '0x1234')
        method = self._parse_value(fields.get('method') or '0x5678')
        client = self._parse_value(fields.get('client') or '0x0001')
        session = self._parse_value(fields.get('session') or '0x0001')
        proto_ver = self._parse_value(fields.get('proto_ver') or '0x01')
        iface_ver = self._parse_value(fields.get('iface_ver') or '0x01')
        msg_type = self._parse_value(fields.get('msg_type') or '0x00')
        retcode = self._parse_value(fields.get('retcode') or '0x00')
        
        someip_fields = [
            {'name': 'Service ID', 'value': f'0x{service:04X}', 'illegal': 'service' in illegal_fields},
            {'name': 'Method ID', 'value': f'0x{method:04X}', 'illegal': 'method' in illegal_fields},
            {'name': 'Client ID', 'value': f'0x{client:04X}', 'illegal': 'client' in illegal_fields},
            {'name': 'Session ID', 'value': f'0x{session:04X}', 'illegal': 'session' in illegal_fields},
            {'name': 'Protocol Version', 'value': f'0x{proto_ver:02X}', 'illegal': 'proto_ver' in illegal_fields},
            {'name': 'Interface Version', 'value': f'0x{iface_ver:02X}', 'illegal': 'iface_ver' in illegal_fields},
            {'name': 'Message Type', 'value': f'0x{msg_type:02X}', 'illegal': 'msg_type' in illegal_fields},
            {'name': 'Return Code', 'value': f'0x{retcode:02X}', 'illegal': 'retcode' in illegal_fields},
        ]
        layers.append({'name': 'SOME/IP', 'fields': someip_fields})
        
        # SOME/IP header: 16 bytes
        message_id = (service << 16) | method
        request_id = (client << 16) | session
        payload = self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        length = 8 + len(payload)
        if 'length' in illegal_fields:
            length = self._parse_value(fields.get('length'), length)
        
        packet_bytes = struct.pack('>IIIBBBB',
            message_id,
            length,
            request_id,
            proto_ver,
            iface_ver,
            msg_type,
            retcode
        ) + payload
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_someip_sd(self, fields, illegal_fields):
        """构建 SOME/IP-SD (Service Discovery) 报文
        
        SOME/IP-SD 格式：
        - SOME/IP Header (16 bytes)
        - SD Flags (1 byte) + Reserved (3 bytes)
        - Entries Array Length (4 bytes) + Entries Array
        - Options Array Length (4 bytes) + Options Array
        """
        layers = []
        
        # SOME/IP-SD 固定使用 Service ID 0xFFFF, Method ID 0x8100
        service = self._parse_value(fields.get('service') or '0xFFFF')
        method = 0x8100  # 固定为 SD 方法
        client = self._parse_value(fields.get('client') or '0x0001')
        session = self._parse_value(fields.get('session') or '0x0001')
        proto_ver = self._parse_value(fields.get('proto_ver') or '0x01')
        iface_ver = self._parse_value(fields.get('iface_ver') or '0x01')
        msg_type = self._parse_value(fields.get('msg_type') or '0x02')  # Notification 类型
        retcode = self._parse_value(fields.get('retcode') or '0x00')
        
        # SD 特有字段
        flags = self._parse_value(fields.get('flags') or '0xC0')
        entry_type = self._parse_value(fields.get('entry_type') or '0x01')  # 0x01=OfferService
        sd_service_id = self._parse_value(fields.get('sd_service_id') or '0x1234')
        instance_id = self._parse_value(fields.get('instance_id') or '0x0001')
        ttl = self._parse_value(fields.get('ttl') or '0x03')
        option_type = self._parse_value(fields.get('option_type') or '0x04')  # 0x04=IPv4 Endpoint
        
        # 对于非法字段，截断值以适应 struct 格式
        if 'service' in illegal_fields:
            service = service & 0xFFFF
        if 'client' in illegal_fields:
            client = client & 0xFFFF
        if 'session' in illegal_fields:
            session = session & 0xFFFF
        if 'proto_ver' in illegal_fields:
            proto_ver = proto_ver & 0xFF
        if 'iface_ver' in illegal_fields:
            iface_ver = iface_ver & 0xFF
        if 'msg_type' in illegal_fields:
            msg_type = msg_type & 0xFF
        if 'retcode' in illegal_fields:
            retcode = retcode & 0xFF
        if 'flags' in illegal_fields:
            flags = flags & 0xFF
        if 'entry_type' in illegal_fields:
            entry_type = entry_type & 0xFF
        if 'sd_service_id' in illegal_fields:
            sd_service_id = sd_service_id & 0xFFFF
        if 'instance_id' in illegal_fields:
            instance_id = instance_id & 0xFFFF
        if 'ttl' in illegal_fields:
            ttl = ttl & 0xFFFFFF
        if 'option_type' in illegal_fields:
            option_type = option_type & 0xFF
        
        someip_fields = [
            {'name': 'Service ID', 'value': f'0x{service:04X}', 'illegal': 'service' in illegal_fields},
            {'name': 'Method ID (SD)', 'value': f'0x{method:04X}', 'illegal': False},
            {'name': 'Client ID', 'value': f'0x{client:04X}', 'illegal': 'client' in illegal_fields},
            {'name': 'Session ID', 'value': f'0x{session:04X}', 'illegal': 'session' in illegal_fields},
            {'name': 'Protocol Version', 'value': f'0x{proto_ver:02X}', 'illegal': 'proto_ver' in illegal_fields},
            {'name': 'Interface Version', 'value': f'0x{iface_ver:02X}', 'illegal': 'iface_ver' in illegal_fields},
            {'name': 'Message Type', 'value': f'0x{msg_type:02X}', 'illegal': 'msg_type' in illegal_fields},
            {'name': 'Return Code', 'value': f'0x{retcode:02X}', 'illegal': 'retcode' in illegal_fields},
        ]
        
        # SD 字段
        sd_fields = [
            {'name': 'SD Flags', 'value': f'0x{flags:02X}', 'illegal': 'flags' in illegal_fields},
            {'name': 'Entry Type', 'value': f'0x{entry_type:02X}', 'illegal': 'entry_type' in illegal_fields},
            {'name': 'SD Service ID', 'value': f'0x{sd_service_id:04X}', 'illegal': 'sd_service_id' in illegal_fields},
            {'name': 'Instance ID', 'value': f'0x{instance_id:04X}', 'illegal': 'instance_id' in illegal_fields},
            {'name': 'TTL', 'value': f'0x{ttl:06X}', 'illegal': 'ttl' in illegal_fields},
            {'name': 'Option Type', 'value': f'0x{option_type:02X}', 'illegal': 'option_type' in illegal_fields},
        ]
        
        layers.append({'name': 'SOME/IP', 'fields': someip_fields})
        layers.append({'name': 'SOME/IP-SD', 'fields': sd_fields})
        
        # SOME/IP-SD 报文构建
        # 1. SOME/IP Header (16 bytes)
        message_id = (service << 16) | method
        request_id = (client << 16) | session
        
        # Flags + Reserved(3) + Entries/Options，与 Scapy 主路径共用同一实现。
        sd_payload = build_someip_sd_payload(
            flags=flags,
            entry_type=entry_type,
            service_id=sd_service_id,
            instance_id=instance_id,
            major_version=iface_ver,
            ttl=ttl,
            option_type=option_type,
            option_ip=fields.get('option_ip') or '192.168.1.1',
            option_protocol=self._parse_value(fields.get('option_proto') or '0x06'),
            option_port=self._parse_value(fields.get('option_port') or '30509'),
        )
        
        # SOME/IP Length = 后部固定 8 字节 + SD Payload。
        length = 8 + len(sd_payload)
        if 'length' in illegal_fields:
            length = self._parse_value(fields.get('length'), length)
        
        packet_bytes = struct.pack('>IIIBBBB',
            message_id,
            length,
            request_id,
            proto_ver,
            iface_ver,
            msg_type,
            retcode
        ) + sd_payload
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }
    
    def _build_doip(self, fields, illegal_fields):
        """构建 DoIP 报文"""
        layers = []
        
        version = self._parse_value(fields.get('version') or '0x02')
        inv_version = self._parse_value(fields.get('inv_version') or '0xFD')
        payload_type = self._parse_value(fields.get('payload_type') or '0x0001')
        
        payload = self._parse_payload(fields.get('payload'), True)
        payload_len = len(payload)
        if 'payload_len' in illegal_fields:
            payload_len = self._parse_value(fields.get('payload_len'), payload_len)
        doip_fields = [
            {'name': 'Version', 'value': f'0x{version:02X}', 'illegal': 'version' in illegal_fields},
            {'name': 'Inverse Version', 'value': f'0x{inv_version:02X}', 'illegal': 'inv_version' in illegal_fields},
            {'name': 'Payload Type', 'value': f'0x{payload_type:04X}', 'illegal': 'payload_type' in illegal_fields},
            {'name': 'Payload Length', 'value': str(payload_len), 'illegal': 'payload_len' in illegal_fields},
        ]
        layers.append({'name': 'DoIP', 'fields': doip_fields})
        
        # DoIP header: 8 bytes + 实际 Payload
        packet_bytes = struct.pack('>BBHI', version, inv_version, payload_type, payload_len) + payload
        
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }

    def _build_tls(self, fields, illegal_fields):
        """构建自定义 TLS Record，不执行 TLS 握手或加密。"""
        content_type_text = str(fields.get('content_type') or '0x16').split('(')[0].strip()
        version_text = str(fields.get('version') or '0x0303').split('(')[0].strip()
        content_type = self._parse_value(content_type_text)
        version = self._parse_value(version_text)
        payload = self._parse_payload(fields.get('payload'), 'payload' in illegal_fields)
        length = None
        if 'length' in illegal_fields:
            length = self._parse_value(fields.get('length'), len(payload))
        packet_bytes = build_tls_record(content_type, version, payload, length)
        record_length = len(payload) if length is None else length
        layers = [{'name': 'TLS Record', 'fields': [
            {'name': 'Content Type', 'value': f'0x{content_type:02X}', 'illegal': 'content_type' in illegal_fields},
            {'name': 'Record Version', 'value': f'0x{version:04X}', 'illegal': 'version' in illegal_fields},
            {'name': 'Length', 'value': str(record_length), 'illegal': 'length' in illegal_fields},
        ]}]
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None
        }

    def _build_http(self, fields, illegal_fields):
        """构建 HTTP/1.x 文本报文；Socket 下这些字节作为应用数据发送。"""
        packet_bytes = build_http_message(fields, illegal_fields)
        start_line = packet_bytes.split(b'\r\n', 1)[0].decode('utf-8', errors='replace')
        layers = [{'name': 'HTTP', 'fields': [
            {'name': 'Start Line', 'value': start_line, 'illegal': 'start_line' in illegal_fields},
            {'name': 'Content-Length', 'value': fields.get('content_length', 'auto'), 'illegal': 'content_length' in illegal_fields},
            {'name': 'Transfer-Encoding', 'value': fields.get('transfer_encoding', ''), 'illegal': 'transfer_encoding' in illegal_fields},
            {'name': 'Body Length', 'value': str(len(packet_bytes.split(b'\r\n\r\n', 1)[1])), 'illegal': False},
        ]}]
        return {
            'success': True,
            'packet_hex': packet_bytes.hex(),
            'packet_bytes': packet_bytes,
            'layers': layers,
            'error': None,
        }

    def assemble_multi(self, protocols, all_fields, illegal_fields_map=None, illegal_values_map=None):
        """
        多协议组装 - 按协议栈顺序逐层封装
        
        Args:
            protocols: 协议列表，按协议栈顺序如 ['IP', 'TCP']
            all_fields: {protocol: {field_name: value}} 所有字段值
            illegal_fields_map: {protocol: [field_name]} 非法字段列表
            illegal_values_map: {protocol: {field_name: value}} 非法字段值
            
        Returns:
            dict: {success, packet_hex, packet_bytes, layers, error}
        """
        illegal_fields_map = illegal_fields_map or {}
        illegal_values_map = illegal_values_map or {}
        
        if not protocols or len(protocols) == 0:
            return {
                'success': False,
                'error': '未选择任何协议',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
        
        # 如果只有一个协议，回退到单协议组装
        if len(protocols) == 1:
            protocol = protocols[0]
            fields = all_fields.get(protocol, {})
            illegal_fields = illegal_fields_map.get(protocol, [])
            illegal_values = illegal_values_map.get(protocol, {})
            return self.assemble(protocol, fields, illegal_fields, illegal_values)
        
        # 使用 Scapy 构建多协议报文
        try:
            from .scapy_sender import get_scapy_sender
            scapy_sender = get_scapy_sender()
            
            result = scapy_sender.build_multi_protocol_packet(
                protocols, all_fields, illegal_fields_map, illegal_values_map
            )
            
            if result['success']:
                # 构建显示层信息（调用各协议的 builder 获取字段详情）
                display_layers = []
                for protocol in protocols:
                    fields = all_fields.get(protocol, {})
                    illegal_fields = illegal_fields_map.get(protocol, [])
                    illegal_values = illegal_values_map.get(protocol, {})
                    
                    # 合并非法值
                    merged_fields = dict(fields)
                    for f in illegal_fields:
                        if f in illegal_values:
                            merged_fields[f] = illegal_values[f]
                    
                    # 去前缀
                    prefix_map = {
                        'TCP': 'TCP.', 'UDP': 'UDP.', 'IP': 'IP.', 'ICMP': 'ICMP.',
                        'ARP': 'ARP.', 'SOMEIP': 'SOMEIP.', 'SOMEIP-SD': 'SOMEIP-SD.', 'DOIP': 'DOIP.', 'TLS': 'TLS.'
                    }
                    prefix = prefix_map.get(protocol, '')
                    if prefix:
                        clean_fields = {}
                        for k, v in merged_fields.items():
                            if k.startswith(prefix):
                                clean_fields[k[len(prefix):]] = v
                            else:
                                clean_fields[k] = v
                        merged_fields = clean_fields
                        illegal_fields = [f[len(prefix):] if f.startswith(prefix) else f for f in illegal_fields]
                    
                    builder = self.protocol_builders.get(protocol)
                    if builder:
                        try:
                            build_result = builder(merged_fields, illegal_fields)
                            if build_result and 'layers' in build_result:
                                display_layers.extend(build_result['layers'])
                        except Exception:
                            pass
                
                result['layers'] = display_layers
            
            return result
            
        except Exception as e:
            return {
                'success': False,
                'error': f'多协议组装失败: {str(e)}',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
    
    def clear_cache(self):
        """清理缓存"""
        # 目前无需清理，保留接口供将来使用
        pass


# 全局实例
assembler = None

def get_assembler():
    """获取全局报文组装器"""
    global assembler
    if assembler is None:
        assembler = PacketAssembler()
    return assembler
