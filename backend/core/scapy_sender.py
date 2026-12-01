# -*- coding: utf-8 -*-
"""
Scapy 原始报文发送器
支持构造和发送任意畸形报文（需要管理员权限）
"""

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, ARP, Raw, Ether,
        send, conf, sr1, get_if_hwaddr, getmacbyip
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

import struct
import socket
import ipaddress
import re

from backend.core.packet_assembler import (
    build_http_message,
    build_someip_sd_payload,
    build_tls_record,
    parse_tcp_options,
)


class ScapyRawSender:
    """Scapy 原始报文发送器"""
    
    def __init__(self, logger=None):
        self.logger = logger
    
    def log(self, message):
        if self.logger:
            self.logger(message)
    
    def _detect_l3_type(self, packet_bytes):
        """
        检测报文的三层协议类型，返回 (ethertype, 描述)
        ARP: 前8字节固定为 00 01 08 00 06 04 00 xx
        IPv4: 首字节高4位为 4
        IPv6: 首字节高4位为 6
        """
        if len(packet_bytes) >= 8:
            htype, ptype, hlen, plen = struct.unpack('>HHBB', packet_bytes[:6])
            if htype == 0x0001 and ptype == 0x0800 and hlen == 6 and plen == 4:
                return 0x0806, 'ARP'
        if len(packet_bytes) >= 1:
            version = packet_bytes[0] >> 4
            if version == 4:
                return 0x0800, 'IPv4'
            if version == 6:
                return 0x86DD, 'IPv6'
        return None, '未知'

    def _resolve_ipv4_dst_mac(self, packet_bytes, interface=None):
        """
        根据 IPv4 报文实际目的地址解析二层目的 MAC。
        同网段解析目标 IP，跨网段解析下一跳网关；解析失败时抛出异常，
        不允许静默退回广播 MAC。
        """
        if len(packet_bytes) < 20:
            raise ValueError('IPv4 报文不足 20 字节，无法读取目的地址')

        dst_ip = socket.inet_ntoa(packet_bytes[16:20])
        dst_addr = ipaddress.ip_address(dst_ip)
        if dst_addr.is_multicast:
            # IPv4 组播 MAC = 01:00:5e + 目的 IP 低 23 位
            value = int(dst_addr) & 0x7FFFFF
            return f'01:00:5e:{(value >> 16) & 0x7F:02x}:{(value >> 8) & 0xFF:02x}:{value & 0xFF:02x}', dst_ip
        if dst_ip == '255.255.255.255':
            return 'ff:ff:ff:ff:ff:ff', dst_ip

        route_iface, _route_ip, gateway = conf.route.route(dst_ip)
        send_iface = interface or route_iface
        next_hop = gateway if gateway and gateway != '0.0.0.0' else dst_ip
        dst_mac = getmacbyip(next_hop)
        if not dst_mac:
            relation = '网关' if next_hop != dst_ip else '目标'
            raise ValueError(
                f'无法解析{relation} {next_hop} 的 MAC 地址。'
                '请确认目标在线、网卡选择正确，或手动指定 Ethernet 目的 MAC'
            )
        self.log(
            f'[Scapy] IPv4 目的 {dst_ip}，下一跳 {next_hop}，'
            f'网卡 {send_iface}，MAC {dst_mac}'
        )
        return dst_mac, dst_ip

    def _build_ether_header(self, packet_bytes, interface, eth_dst=None, eth_src=None):
        """
        为裸三层报文补得以太网头

        - ethertype 自动检测（ARP/IPv4/IPv6）
        - src MAC 默认取发送网卡 MAC；ARP 报文默认取 ARP Sender MAC（支持 MAC 欺骗测试）
        - dst MAC：ARP 请求默认广播；可用 eth_dst 覆盖
        """
        ethertype, desc = self._detect_l3_type(packet_bytes)

        if eth_src is None:
            if ethertype == 0x0806 and len(packet_bytes) >= 14:
                # ARP Sender MAC（字节8-13）
                eth_src = ':'.join(f'{b:02x}' for b in packet_bytes[8:14])
            else:
                try:
                    src_iface = interface
                    if not src_iface and ethertype == 0x0800 and len(packet_bytes) >= 20:
                        dst_ip = socket.inet_ntoa(packet_bytes[16:20])
                        src_iface = conf.route.route(dst_ip)[0]
                    eth_src = get_if_hwaddr(src_iface) if src_iface else '00:00:00:00:00:00'
                except Exception:
                    eth_src = '00:00:00:00:00:00'

        if eth_dst is None:
            if ethertype == 0x0806 and len(packet_bytes) >= 24:
                # ARP Target MAC（字节18-23），全零则用广播
                target = packet_bytes[18:24]
                if target != b'\x00' * 6:
                    eth_dst = ':'.join(f'{b:02x}' for b in target)
                else:
                    eth_dst = 'ff:ff:ff:ff:ff:ff'
            elif ethertype == 0x0800:
                eth_dst, _ = self._resolve_ipv4_dst_mac(packet_bytes, interface)
            else:
                eth_dst = 'ff:ff:ff:ff:ff:ff'

        if ethertype is None:
            self.log('[Scapy] 无法识别三层协议，默认按 IPv4 (0x0800) 封装')
            ethertype = 0x0800

        return Ether(dst=eth_dst, src=eth_src, type=ethertype), desc

    def send_raw_packet(self, packet_bytes, interface=None, count=1, interval=0,
                        eth_dst=None, eth_src=None):
        """
        发送原始报文

        Args:
            packet_bytes: 原始报文字节（三层报文，自动补以太网头）
            interface: 网卡接口（None使用默认）
            count: 发送次数
            interval: 发送间隔（毫秒）
            eth_dst: 可选，覆盖以太网目的 MAC
            eth_src: 可选，覆盖以太网源 MAC

        Returns:
            dict: {success, message}
        """
        if not SCAPY_AVAILABLE:
            return {
                'success': False,
                'message': 'Scapy 未安装，无法使用原始报文模式'
            }

        try:
            from scapy.all import Raw, sendp
            import time

            # 已含 Ethernet 头的报文直接发送；裸三层报文才自动补头。
            is_ethernet = False
            if len(packet_bytes) >= 15:
                frame_type = struct.unpack('>H', packet_bytes[12:14])[0]
                is_ethernet = (
                    (frame_type == 0x0800 and packet_bytes[14] >> 4 == 4)
                    or (frame_type == 0x86DD and packet_bytes[14] >> 4 == 6)
                    or (frame_type == 0x0806 and packet_bytes[14:20] == b'\x00\x01\x08\x00\x06\x04')
                )
            if is_ethernet:
                pkt = Ether(packet_bytes)
                ether = pkt
                l3_desc = '已有 Ethernet 头'
            else:
                ether, l3_desc = self._build_ether_header(
                    packet_bytes, interface, eth_dst=eth_dst, eth_src=eth_src
                )
                pkt = ether / Raw(load=packet_bytes)
            self.log(
                f'[Scapy] 封装以太网头: {ether.src} -> {ether.dst} '
                f'type=0x{ether.type:04X} ({l3_desc})'
            )

            # 发送多次
            for i in range(count):
                if interface:
                    sendp(pkt, iface=interface, verbose=0)
                else:
                    sendp(pkt, verbose=0)
                
                if i < count - 1 and interval > 0:
                    time.sleep(interval / 1000.0)
            
            self.log(f"[Scapy] 原始报文发送完成 - {count} 次")
            
            return {
                'success': True,
                'sent': count,
                'message': f'原始报文发送完成 - {count} 次',
                'ethernet': {
                    'src': ether.src,
                    'dst': ether.dst,
                    'type': f'0x{ether.type:04X}'
                }
            }
            
        except PermissionError:
            return {
                'success': False,
                'message': '需要管理员权限才能发送原始报文'
            }
            
        except Exception as e:
            return {
                'success': False,
                'message': f'发送失败: {str(e)}'
            }
    
    def build_tcp_handshake_malformed(self, target_ip, target_port, 
                                       src_port=12345,
                                       malformed_syn=None):
        """
        构造畸形的 TCP SYN 握手包
        
        Args:
            target_ip: 目标 IP
            target_port: 目标端口
            src_port: 源端口
            malformed_syn: 畸形 SYN 包参数
            
        Returns:
            bytes: 畸形 SYN 包
        """
        if not SCAPY_AVAILABLE:
            return None
        
        # 构造畸形 SYN 包
        # 可以设置错误的 flags、seq、window 等
        syn_pkt = IP(dst=target_ip)/TCP(
            sport=src_port,
            dport=target_port,
            seq=0xFFFFFFFF if malformed_syn and malformed_syn.get('bad_seq') else 0,
            flags='S',
            window=0 if malformed_syn and malformed_syn.get('zero_window') else 65535,
            options=[]
        )
        
        return bytes(syn_pkt)
    
    def build_custom_packet(self, protocol, fields):
        """
        构造自定义报文
        
        Args:
            protocol: 协议类型
            fields: 字段值
            
        Returns:
            bytes: 报文字节
        """
        if not SCAPY_AVAILABLE:
            return None
        
        # 兼容带前缀的字段名（如 IP.src -> src, TCP.srcport -> srcport）
        def _get_field(fields, *keys):
            for k in keys:
                if k in fields:
                    return fields[k]
            return None
        
        # 通用十六进制/整数解析（处理带注释的格式如 "0x0001 (Request)"）
        def _parse_int(val, default=0):
            if val is None:
                return default
            val = str(val).strip()
            # 移除括号内的注释，如 "0x0001 (Request)"
            if '(' in val:
                val = val.split('(')[0].strip()
            # 移除空格后的文字，如 "0x0001 Request"
            val = val.split()[0].strip()
            try:
                if val.startswith('0x') or val.startswith('0X'):
                    return int(val, 16)
                return int(val)
            except (ValueError, TypeError):
                return default
        
        # TCP flags 解析 - 支持字母(S/A/F/P/R/U)和数字/十六进制
        def _parse_tcp_flags(val):
            if val is None:
                return 'S'
            val = str(val).strip()
            if not val:
                return 'S'
            # 如果是纯字母格式（如 "S", "SA", "SYN+ACK"），直接返回
            if val.replace('+', '').replace(' ', '').isalpha():
                return val.replace('+', '').replace(' ', '')
            # 尝试解析为数字/十六进制
            flags_int = _parse_int(val, None)
            if flags_int is not None:
                return flags_int
            return 'S'  # 默认 SYN
        
        try:
            if protocol == 'TCP':
                src = _get_field(fields, 'IP.src', 'src') or '192.168.1.100'
                dst = _get_field(fields, 'IP.dst', 'dst') or '192.168.1.1'
                srcport = _get_field(fields, 'TCP.srcport', 'srcport') or '12345'
                dstport = _get_field(fields, 'TCP.dstport', 'dstport') or '80'
                seq = _get_field(fields, 'TCP.seq', 'seq') or '0'
                ack = _get_field(fields, 'TCP.ack', 'ack') or '0'
                flags = _get_field(fields, 'TCP.flags', 'flags') or 'S'
                window = _get_field(fields, 'TCP.window_size', 'window_size') or '65535'
                
                pkt = IP(src=src, dst=dst)/TCP(
                    sport=_parse_int(srcport, 12345),
                    dport=_parse_int(dstport, 80),
                    seq=_parse_int(seq, 0),
                    ack=_parse_int(ack, 0),
                    flags=flags,
                    window=_parse_int(window, 65535)
                )
                
            elif protocol == 'UDP':
                src = _get_field(fields, 'IP.src', 'src') or '192.168.1.100'
                dst = _get_field(fields, 'IP.dst', 'dst') or '192.168.1.1'
                srcport = _get_field(fields, 'UDP.srcport', 'srcport') or '12345'
                dstport = _get_field(fields, 'UDP.dstport', 'dstport') or '53'
                
                pkt = IP(src=src, dst=dst)/UDP(
                    sport=_parse_int(srcport, 12345),
                    dport=_parse_int(dstport, 53)
                )
                
            elif protocol == 'ICMP':
                src = _get_field(fields, 'IP.src', 'src') or '192.168.1.100'
                dst = _get_field(fields, 'IP.dst', 'dst') or '192.168.1.1'
                icmp_type = _get_field(fields, 'ICMP.type', 'type') or '8'
                code = _get_field(fields, 'ICMP.code', 'code') or '0'
                id_val = _get_field(fields, 'ICMP.id', 'id') or '0x1234'
                seq = _get_field(fields, 'ICMP.seq', 'seq') or '1'
                
                pkt = IP(src=src, dst=dst)/ICMP(
                    type=_parse_int(icmp_type, 8),
                    code=_parse_int(code, 0),
                    id=_parse_int(id_val, 0x1234),
                    seq=_parse_int(seq, 1)
                )
                
            elif protocol == 'ARP':
                # ARP 字段映射：支持带前缀和不带前缀的字段名
                opcode = _get_field(fields, 'ARP.opcode', 'opcode') or '1'
                # 协议类型：固定 0x0800 (IPv4)，也支持从字段读取
                ptype_val = _get_field(fields, 'ARP.proto.type', 'proto.type') or '0x0800'
                # 源 MAC 从网卡获取
                hwsrc = _get_field(fields, 'ARP.src.hw_mac', 'src.hw_mac') or '00:11:22:33:44:55'
                # 源 IP
                psrc = _get_field(fields, 'ARP.src_ip', 'src_ip', 'ARP.src') or '192.168.1.100'
                # 目标 MAC（广播或单播）
                hwdst = _get_field(fields, 'ARP.dst.hw_mac', 'dst.hw_mac') or 'ff:ff:ff:ff:ff:ff'
                # 目标 IP
                pdst = _get_field(fields, 'ARP.dst_ip', 'dst_ip', 'ARP.dst') or '192.168.1.1'
                
                pkt = ARP(
                    hwtype=1,           # Ethernet
                    ptype=_parse_int(ptype_val, 0x0800),
                    hwlen=6,            # MAC 地址长度
                    plen=4,             # IP 地址长度
                    op=_parse_int(opcode, 1),
                    hwsrc=hwsrc,
                    psrc=psrc,
                    hwdst=hwdst,
                    pdst=pdst
                )
                
            else:
                return None
            
            return bytes(pkt)
            
        except Exception as e:
            self.log(f"[Scapy] 构造报文失败: {e}")
            return None
    
    def build_multi_protocol_packet(self, protocols, fields_map, illegal_fields_map=None, illegal_values_map=None):
        """
        构建多协议嵌套报文（协议栈组装）
        
        Args:
            protocols: 协议列表，按顺序如 ['IP', 'TCP']
            fields_map: {protocol: {field: value}} 所有字段值
            illegal_fields_map: {protocol: [fields]} 非法字段列表
            illegal_values_map: {protocol: {field: value}} 非法字段值
            
        Returns:
            dict: {success, packet_hex, packet_bytes, layers, error}
        """
        if not SCAPY_AVAILABLE:
            return {
                'success': False,
                'error': 'Scapy 未安装，无法构建多协议报文',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }
        
        illegal_fields_map = illegal_fields_map or {}
        illegal_values_map = illegal_values_map or {}
        
        # 协议层级排序 - 确保正确的网络栈顺序
        # Layer 2: ARP, Layer 3: IP, Layer 4: TCP/UDP/ICMP, Layer 7: 应用协议
        PROTOCOL_HIERARCHY = {
            'ARP': 2,
            'IP': 3,
            'TCP': 4,
            'UDP': 4,
            'ICMP': 4,
            'SOMEIP': 7,
            'SOMEIP-SD': 7,
            'DOIP': 7,
            'TLS': 7,
            'HTTP': 8,
        }
        
        # 按协议层级排序
        sorted_protocols = sorted(protocols, key=lambda p: PROTOCOL_HIERARCHY.get(p, 99))
        
        # 合并非法值到字段中
        merged_fields_map = {}
        for protocol in sorted_protocols:
            fields = dict(fields_map.get(protocol, {}))
            illegal_fields = illegal_fields_map.get(protocol, [])
            illegal_values = illegal_values_map.get(protocol, {})
            for field_name in illegal_fields:
                if field_name in illegal_values:
                    fields[field_name] = illegal_values[field_name]
            merged_fields_map[protocol] = fields
        
        # 通用字段解析
        def _get_field(fields, *keys):
            for k in keys:
                if k in fields:
                    return fields[k]
            return None
        
        def _parse_int(val, default=0):
            if val is None:
                return default
            val = str(val).strip()
            if '(' in val:
                val = val.split('(')[0].strip()
            val = val.split()[0].strip()
            try:
                if val.startswith('0x') or val.startswith('0X'):
                    return int(val, 16)
                return int(val)
            except (ValueError, TypeError):
                return default

        def _parse_payload(value, allow_text=False):
            """解析 HEX/ASCII Payload；非法测试值可按 UTF-8 原文发送。"""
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
                    raise ValueError('十六进制 Payload 必须包含完整字节')
                return bytes.fromhex(compact)
            except ValueError:
                # 兼容工具非法值区域的默认占位符，避免标记不同步时无法组包导出。
                if allow_text or text.strip().upper() == 'INVALID':
                    return str(value).encode('utf-8')
                raise ValueError('Payload 格式无效，请输入 HEX、hex:... 或 ascii:...')

        def _is_illegal(protocol, field):
            values = illegal_fields_map.get(protocol, [])
            return field in values or f'{protocol}.{field}' in values
        
        # TCP flags 解析 - 支持字母(S/A/F/P/R/U)和数字/十六进制
        def _parse_tcp_flags(val):
            if val is None:
                return 'S'
            val = str(val).strip()
            if not val:
                return 'S'
            # 如果是纯字母格式（如 "S", "SA", "SYN+ACK"），直接返回
            if val.replace('+', '').replace(' ', '').isalpha():
                return val.replace('+', '').replace(' ', '')
            # 尝试解析为数字/十六进制
            flags_int = _parse_int(val, None)
            if flags_int is not None:
                return flags_int
            return 'S'  # 默认 SYN
        
        try:
            from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, Raw

            selected = set(sorted_protocols)
            if len(selected) != len(sorted_protocols):
                raise ValueError('同一协议不能重复加入协议栈')
            unknown = selected - set(PROTOCOL_HIERARCHY)
            if unknown:
                raise ValueError(f'不支持的协议: {", ".join(sorted(unknown))}')
            if 'ARP' in selected and len(selected) > 1:
                raise ValueError('ARP 是独立二层协议，不能与 IP、TCP、UDP 或应用层协议嵌套')
            transports = selected & {'TCP', 'UDP', 'ICMP'}
            if len(transports) > 1:
                raise ValueError('TCP、UDP、ICMP 不能同时作为同一报文的传输层')
            applications = selected & {'SOMEIP', 'SOMEIP-SD', 'DOIP', 'HTTP'}
            if len(applications) > 1:
                raise ValueError('同一报文目前只能选择一个应用层协议')
            if 'TLS' in selected and applications - {'HTTP'}:
                raise ValueError('同一报文目前只能选择一个应用层协议；TLS 仅可与 HTTP 组合')
            if applications or 'TLS' in selected:
                if 'DOIP' in selected and 'UDP' in selected:
                    raise ValueError('DoIP 使用 TCP，不能封装在 UDP 中')
                if 'TLS' in selected and 'UDP' in selected:
                    raise ValueError('TLS 使用 TCP，不能封装在 UDP 中；UDP 上对应的是 DTLS')
                if 'HTTP' in selected and 'UDP' in selected:
                    raise ValueError('HTTP/1.x 使用 TCP，不能封装在 UDP 中')
                if 'SOMEIP-SD' in selected and 'TCP' in selected:
                    raise ValueError('SOME/IP-SD 使用 UDP，不能封装在 TCP 中')
                if 'IP' in selected:
                    if 'DOIP' in selected and 'TCP' not in selected:
                        raise ValueError('DoIP 在显式 IP 协议栈中必须选择 TCP，不能省略传输层首部')
                    if 'TLS' in selected and 'TCP' not in selected:
                        raise ValueError('TLS 在显式 IP 协议栈中必须选择 TCP，不能省略传输层首部')
                    if 'HTTP' in selected and 'TCP' not in selected:
                        raise ValueError('HTTP 在显式 IP 协议栈中必须选择 TCP，不能省略传输层首部')
                    if 'SOMEIP-SD' in selected and 'UDP' not in selected:
                        raise ValueError('SOME/IP-SD 在显式 IP 协议栈中必须选择 UDP，不能省略传输层首部')
                    if 'SOMEIP' in selected and not selected.intersection({'TCP', 'UDP'}):
                        raise ValueError('SOME/IP 在显式 IP 协议栈中必须选择 TCP 或 UDP，不能省略传输层首部')
                if 'ICMP' in selected:
                    raise ValueError('应用层协议不能封装在 ICMP 中')
            if 'IP' in selected:
                ip_version = _parse_int(_get_field(merged_fields_map['IP'], 'version'), 4)
                version_is_illegal = _is_illegal('IP', 'version')
                if ip_version != 4 and not version_is_illegal:
                    raise ValueError('当前组包器仅支持 IPv4；IPv6 不能使用 IPv4 首部结构')

            pkt = None
            layers = []
            http_bytes = None
            if 'HTTP' in selected:
                http_bytes = build_http_message(
                    merged_fields_map.get('HTTP', {}),
                    illegal_fields_map.get('HTTP', []),
                )

            # 按协议层级顺序构建
            for protocol in sorted_protocols:
                fields = merged_fields_map.get(protocol, {})
                illegal_fields = illegal_fields_map.get(protocol, [])
                
                if protocol == 'ARP':
                    # ARP 直接构建，不嵌套 IP
                    opcode = _get_field(fields, 'opcode') or '1'
                    ptype_val = _get_field(fields, 'proto.type') or '0x0800'
                    hwsrc = _get_field(fields, 'src.hw_mac') or '00:11:22:33:44:55'
                    psrc = _get_field(fields, 'src_ip') or '192.168.1.100'
                    hwdst = _get_field(fields, 'dst.hw_mac') or 'ff:ff:ff:ff:ff:ff'
                    pdst = _get_field(fields, 'dst_ip') or '192.168.1.1'
                    
                    arp_layer = ARP(
                        hwtype=1,
                        ptype=_parse_int(ptype_val, 0x0800),
                        hwlen=6, plen=4,
                        op=_parse_int(opcode, 1),
                        hwsrc=hwsrc, psrc=psrc,
                        hwdst=hwdst, pdst=pdst
                    )
                    # ARP 需要显式添加以太网头，否则缺少二层封装
                    eth_layer = Ether(dst=hwdst, src=hwsrc, type=0x0806)
                    pkt = eth_layer / arp_layer
                    layers.append({'name': 'Ethernet', 'protocol': 'Ethernet'})
                    layers.append({'name': 'ARP', 'protocol': 'ARP'})
                    
                elif protocol == 'IP':
                    src = _get_field(fields, 'src') or '192.168.1.100'
                    dst = _get_field(fields, 'dst') or '192.168.1.1'
                    version = _parse_int(_get_field(fields, 'version'), 4)
                    ttl = _parse_int(_get_field(fields, 'ttl'), 64)
                    tos = _parse_int(_get_field(fields, 'tos'), 0)
                    ident = _parse_int(_get_field(fields, 'id'), 0x1234)
                    
                    # 根据下层协议自动设置 protocol 字段
                    next_proto = None
                    for p in sorted_protocols[sorted_protocols.index(protocol)+1:]:
                        if p == 'TCP':
                            next_proto = 6
                            break
                        elif p == 'UDP':
                            next_proto = 17
                            break
                        elif p == 'ICMP':
                            next_proto = 1
                            break
                        elif p in ('SOMEIP', 'SOMEIP-SD', 'DOIP', 'TLS', 'HTTP'):
                            # 应用层协议，继续查找用户选择的传输层协议
                            continue
                    
                    # 兜底：如果用户未选择传输层，根据应用层协议设置默认值
                    if next_proto is None:
                        for p in sorted_protocols[sorted_protocols.index(protocol)+1:]:
                            if p in ('SOMEIP', 'SOMEIP-SD'):
                                next_proto = 17  # 默认UDP
                                break
                            elif p in ('DOIP', 'TLS', 'HTTP'):
                                next_proto = 6  # 默认TCP
                                break
                    
                    ip_layer = IP(
                        src=src, dst=dst,
                        version=version, ttl=ttl, tos=tos, id=ident
                    )
                    if next_proto is not None:
                        ip_layer.proto = next_proto
                    if _is_illegal('IP', 'total_len'):
                        ip_layer.len = _parse_int(_get_field(fields, 'total_len'), 20)
                    if _is_illegal('IP', 'checksum'):
                        ip_layer.chksum = _parse_int(_get_field(fields, 'checksum'), 0)
                    
                    if pkt is None:
                        pkt = ip_layer
                    else:
                        pkt = pkt / ip_layer
                    if protocol == sorted_protocols[-1]:
                        ip_payload = _parse_payload(
                            _get_field(fields, 'payload'), _is_illegal('IP', 'payload')
                        )
                        if ip_payload:
                            pkt = pkt / Raw(load=ip_payload)
                    layers.append({'name': 'IP', 'protocol': 'IP'})
                    
                elif protocol == 'TCP':
                    srcport = _get_field(fields, 'srcport') or '12345'
                    dstport = _get_field(fields, 'dstport') or '80'
                    seq = _get_field(fields, 'seq') or '0'
                    ack = _get_field(fields, 'ack') or '0'
                    flags = _get_field(fields, 'flags') or 'S'
                    window = _get_field(fields, 'window_size') or '65535'
                    urgent_pointer = _parse_int(_get_field(fields, 'urgent_pointer'), 0)
                    if not 0 <= urgent_pointer <= 0xFFFF:
                        raise ValueError('TCP Urgent Pointer 必须在 0-65535 之间')
                    options = _get_field(fields, 'options') or ''
                    
                    # 解析 TCP flags - 支持字母和数字/十六进制
                    flags_val = _parse_tcp_flags(flags)
                    
                    # 按 kind/length 完整解析，格式错误必须显式失败。
                    tcp_options = parse_tcp_options(options) if options else []
                    
                    tcp_layer = TCP(
                        sport=_parse_int(srcport, 12345),
                        dport=_parse_int(dstport, 80),
                        seq=_parse_int(seq, 0),
                        ack=_parse_int(ack, 0),
                        flags=flags_val,
                        window=_parse_int(window, 65535),
                        urgptr=urgent_pointer,
                    )
                    if tcp_options:
                        tcp_layer.options = tcp_options
                    if _is_illegal('TCP', 'checksum'):
                        tcp_layer.chksum = _parse_int(_get_field(fields, 'checksum'), 0)
                    if pkt is None:
                        pkt = tcp_layer
                    else:
                        pkt = pkt / tcp_layer
                    tcp_payload = _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('TCP', 'payload')
                    )
                    if tcp_payload:
                        pkt = pkt / Raw(load=tcp_payload)
                    layers.append({'name': 'TCP', 'protocol': 'TCP'})
                    
                elif protocol == 'UDP':
                    srcport = _get_field(fields, 'srcport') or '12345'
                    dstport = _get_field(fields, 'dstport') or '53'
                    
                    udp_layer = UDP(
                        sport=_parse_int(srcport, 12345),
                        dport=_parse_int(dstport, 53)
                    )
                    if _is_illegal('UDP', 'length'):
                        udp_layer.len = _parse_int(_get_field(fields, 'length'), 8)
                    if _is_illegal('UDP', 'checksum'):
                        udp_layer.chksum = _parse_int(_get_field(fields, 'checksum'), 0)
                    if pkt is None:
                        pkt = udp_layer
                    else:
                        pkt = pkt / udp_layer
                    udp_payload = _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('UDP', 'payload')
                    )
                    if udp_payload:
                        pkt = pkt / Raw(load=udp_payload)
                    layers.append({'name': 'UDP', 'protocol': 'UDP'})
                    
                elif protocol == 'ICMP':
                    icmp_type = _get_field(fields, 'type') or '8'
                    code = _get_field(fields, 'code') or '0'
                    id_val = _get_field(fields, 'id') or '0x1234'
                    seq = _get_field(fields, 'seq') or '1'
                    
                    icmp_layer = ICMP(
                        type=_parse_int(icmp_type, 8),
                        code=_parse_int(code, 0),
                        id=_parse_int(id_val, 0x1234),
                        seq=_parse_int(seq, 1)
                    )
                    if _is_illegal('ICMP', 'checksum'):
                        icmp_layer.chksum = _parse_int(_get_field(fields, 'checksum'), 0)
                    if pkt is None:
                        pkt = icmp_layer
                    else:
                        pkt = pkt / icmp_layer
                    icmp_payload = _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('ICMP', 'payload')
                    )
                    if icmp_payload:
                        pkt = pkt / Raw(load=icmp_payload)
                    layers.append({'name': 'ICMP', 'protocol': 'ICMP'})
                    
                elif protocol == 'SOMEIP':
                    # SOME/IP 作为 payload 用 Raw 构建
                    service = _parse_int(_get_field(fields, 'service'), 0x1234)
                    method = _parse_int(_get_field(fields, 'method'), 0x5678)
                    client = _parse_int(_get_field(fields, 'client'), 0x0001)
                    session = _parse_int(_get_field(fields, 'session'), 0x0001)
                    proto_ver = _parse_int(_get_field(fields, 'proto_ver'), 0x01)
                    iface_ver = _parse_int(_get_field(fields, 'iface_ver'), 0x01)
                    msg_type = _parse_int(_get_field(fields, 'msg_type'), 0x00)
                    retcode = _parse_int(_get_field(fields, 'retcode'), 0x00)
                    
                    message_id = (service << 16) | method
                    request_id = (client << 16) | session
                    someip_payload = _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('SOMEIP', 'payload')
                    )
                    # SOME/IP Length = Request ID 起的 8 字节 + 实际 Payload。
                    length = 8 + len(someip_payload)
                    if _is_illegal('SOMEIP', 'length'):
                        length = _parse_int(_get_field(fields, 'length'), length)
                    
                    someip_bytes = struct.pack('>IIIBBBB',
                        message_id, length, request_id,
                        proto_ver, iface_ver, msg_type, retcode
                    ) + someip_payload
                    
                    if pkt is None:
                        pkt = Raw(load=someip_bytes)
                    else:
                        pkt = pkt / Raw(load=someip_bytes)
                    layers.append({'name': 'SOME/IP', 'protocol': 'SOMEIP'})
                    
                elif protocol == 'SOMEIP-SD':
                    # SOME/IP-SD 作为 payload 用 Raw 构建
                    service = _parse_int(_get_field(fields, 'service'), 0xFFFF)
                    method = 0x8100
                    client = _parse_int(_get_field(fields, 'client'), 0x0001)
                    session = _parse_int(_get_field(fields, 'session'), 0x0001)
                    proto_ver = _parse_int(_get_field(fields, 'proto_ver'), 0x01)
                    iface_ver = _parse_int(_get_field(fields, 'iface_ver'), 0x01)
                    msg_type = _parse_int(_get_field(fields, 'msg_type'), 0x02)
                    retcode = _parse_int(_get_field(fields, 'retcode'), 0x00)
                    
                    flags = _parse_int(_get_field(fields, 'flags'), 0xC0)
                    entry_type = _parse_int(_get_field(fields, 'entry_type'), 0x01)
                    sd_service_id = _parse_int(_get_field(fields, 'sd_service_id'), 0x1234)
                    instance_id = _parse_int(_get_field(fields, 'instance_id'), 0x0001)
                    ttl = _parse_int(_get_field(fields, 'ttl'), 0x03)
                    option_type = _parse_int(_get_field(fields, 'option_type'), 0x04)
                    option_ip = _get_field(fields, 'option_ip') or '192.168.1.1'
                    option_port = _parse_int(_get_field(fields, 'option_port'), 30509)
                    option_proto = _parse_int(_get_field(fields, 'option_proto'), 0x06)
                    
                    # SOME/IP header
                    message_id = (service << 16) | method
                    request_id = (client << 16) | session
                    
                    # SD Flags + Reserved(3) + 16 字节 Entry + 12 字节 IPv4 Endpoint Option。
                    sd_payload = build_someip_sd_payload(
                        flags=flags,
                        entry_type=entry_type,
                        service_id=sd_service_id,
                        instance_id=instance_id,
                        major_version=iface_ver,
                        ttl=ttl,
                        option_type=option_type,
                        option_ip=option_ip,
                        option_protocol=option_proto,
                        option_port=option_port,
                    )
                    
                    length = 8 + len(sd_payload)
                    if _is_illegal('SOMEIP-SD', 'length'):
                        length = _parse_int(_get_field(fields, 'length'), length)
                    someip_sd_bytes = struct.pack('>IIIBBBB',
                        message_id, length, request_id,
                        proto_ver, iface_ver, msg_type, retcode
                    ) + sd_payload
                    
                    if pkt is None:
                        pkt = Raw(load=someip_sd_bytes)
                    else:
                        pkt = pkt / Raw(load=someip_sd_bytes)
                    layers.append({'name': 'SOME/IP-SD', 'protocol': 'SOMEIP-SD'})
                    
                elif protocol == 'DOIP':
                    # DoIP 作为 payload 用 Raw 构建
                    version = _parse_int(_get_field(fields, 'version'), 0x02)
                    inv_version = _parse_int(_get_field(fields, 'inv_version'), 0xFD)
                    payload_type = _parse_int(_get_field(fields, 'payload_type'), 0x0001)
                    
                    doip_payload = _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('DOIP', 'payload')
                    )
                    payload_len = len(doip_payload)
                    if _is_illegal('DOIP', 'payload_len'):
                        payload_len = _parse_int(_get_field(fields, 'payload_len'), payload_len)
                    doip_bytes = struct.pack(
                        '>BBHI', version, inv_version, payload_type, payload_len
                    ) + doip_payload
                    
                    if pkt is None:
                        pkt = Raw(load=doip_bytes)
                    else:
                        pkt = pkt / Raw(load=doip_bytes)
                    layers.append({'name': 'DoIP', 'protocol': 'DOIP'})

                elif protocol == 'TLS':
                    # HTTP+TLS 的 Raw 路径只做字段级嵌套，不把明文 HTTP 冒充真实 HTTPS 密文。
                    content_type = _parse_int(
                        _get_field(fields, 'content_type'), 0x17 if http_bytes is not None else 0x16
                    )
                    version = _parse_int(_get_field(fields, 'version'), 0x0303)
                    tls_payload = http_bytes if http_bytes is not None else _parse_payload(
                        _get_field(fields, 'payload'), _is_illegal('TLS', 'payload')
                    )
                    record_length = None
                    if _is_illegal('TLS', 'length'):
                        record_length = _parse_int(_get_field(fields, 'length'), len(tls_payload))
                    tls_bytes = build_tls_record(
                        content_type, version, tls_payload, record_length
                    )
                    if pkt is None:
                        pkt = Raw(load=tls_bytes)
                    else:
                        pkt = pkt / Raw(load=tls_bytes)
                    layers.append({'name': 'TLS Record', 'protocol': 'TLS'})

                elif protocol == 'HTTP':
                    if http_bytes is None:
                        raise ValueError('HTTP 报文构建失败')
                    if 'TLS' not in selected:
                        pkt = Raw(load=http_bytes) if pkt is None else pkt / Raw(load=http_bytes)
                    layers.append({'name': 'HTTP', 'protocol': 'HTTP'})
            
            if pkt is None:
                return {
                    'success': False,
                    'error': '没有可构建的协议',
                    'packet_hex': '',
                    'packet_bytes': [],
                    'layers': []
                }
            
            # 单选传输层/应用层时自动补齐 IPv4，避免发送裸协议头。
            if 'IP' not in sorted_protocols and sorted_protocols[0] != 'ARP':
                transport = next(
                    (p for p in ('TCP', 'UDP', 'ICMP') if p in sorted_protocols), None
                )
                if transport is None:
                    uses_tcp = any(p in sorted_protocols for p in ('DOIP', 'TLS', 'HTTP'))
                    transport = 'TCP' if uses_tcp else 'UDP'
                    transport_fields = {}
                    if transport == 'TCP':
                        default_port = 443 if 'TLS' in sorted_protocols else (80 if 'HTTP' in sorted_protocols else 13400)
                        pkt = IP() / TCP(dport=default_port) / pkt
                    else:
                        pkt = IP() / UDP(dport=30490) / pkt
                    layers.insert(0, {'name': transport, 'protocol': transport})
                else:
                    transport_fields = merged_fields_map.get(transport, {})
                    pkt = IP() / pkt
                ip_fields = merged_fields_map.get('IP', {})
                pkt.src = _get_field(ip_fields, 'src') or _get_field(transport_fields, 'src') or '192.168.1.100'
                pkt.dst = _get_field(ip_fields, 'dst') or _get_field(transport_fields, 'dst') or '192.168.1.1'
                layers.insert(0, {'name': 'IP', 'protocol': 'IP'})

            packet_bytes = bytes(pkt)
            
            return {
                'success': True,
                'packet_hex': packet_bytes.hex(),
                'packet_bytes': list(packet_bytes),
                'layers': layers,
                'error': None
            }
            
        except Exception as e:
            self.log(f"[Scapy] 多协议构建失败: {e}")
            import traceback
            self.log(f"[Scapy] 详细错误: {traceback.format_exc()}")
            return {
                'success': False,
                'error': f'多协议构建失败: {str(e)}',
                'packet_hex': '',
                'packet_bytes': [],
                'layers': []
            }


# 全局实例
scapy_sender = None

def get_scapy_sender(logger=None):
    global scapy_sender
    if scapy_sender is None:
        scapy_sender = ScapyRawSender(logger)
    elif logger:
        scapy_sender.logger = logger
    return scapy_sender
