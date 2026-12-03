# -*- coding: utf-8 -*-
"""
TCP 连接管理器
管理 TCP 连接的状态，支持一键握手和畸形包攻击
"""

import errno
import ipaddress
import socket
import ssl
import threading
import uuid
import time
from datetime import datetime, timedelta
from enum import Enum

class ConnectionState(Enum):
    """连接状态"""
    CLOSED = "closed"
    SYN_SENT = "syn_sent"
    ESTABLISHED = "established"
    FIN_WAIT = "fin_wait"
    ERROR = "error"

class TCPConnectionManager:
    """TCP 连接管理器"""
    
    def __init__(self, logger=None, connection_event_handler=None):
        self.connections = {}  # conn_id -> connection info
        self.closed_connections = {}  # conn_id -> 最近关闭原因，供前端轮询读取
        self.logger = logger
        self.connection_event_handler = connection_event_handler
        self.lock = threading.Lock()
    
    def log(self, message):
        """记录日志"""
        if self.logger:
            self.logger(message)

    def _remember_connection_closed(self, conn_id, reason, connection):
        """保留短期关闭记录，避免状态轮询把具体原因吞成统一错误。"""
        with self.lock:
            self.closed_connections[conn_id] = {
                'conn_id': conn_id,
                'state': connection['state'].value,
                'reason': reason,
                'message': reason,
                'target': f"{connection['target_ip']}:{connection['target_port']}",
                'close_initiator': connection.get('close_initiator'),
                'close_signal': connection.get('close_signal'),
                'closed_at': datetime.now().isoformat(),
            }
            # 仅保留最近的诊断记录，避免长期运行时无限增长。
            while len(self.closed_connections) > 100:
                oldest_conn_id = next(iter(self.closed_connections))
                del self.closed_connections[oldest_conn_id]

    def get_connection_closure(self, conn_id):
        """读取监控线程记录的关闭原因；主动断开的语义仍由 close 接口返回。"""
        with self.lock:
            closure = self.closed_connections.get(conn_id)
            return dict(closure) if closure else None

    def _notify_connection_closed(self, conn_id, reason, connection):
        """监控线程只通过注入回调通知，避免依赖 Flask 应用上下文。"""
        if not self.connection_event_handler:
            return
        try:
            self.connection_event_handler({
                'conn_id': conn_id,
                'reason': reason,
                'message': reason,
                'target': f"{connection['target_ip']}:{connection['target_port']}",
                'mode': connection.get('mode'),
                'tls_enabled': connection.get('tls_enabled', False),
                'close_initiator': connection.get('close_initiator'),
                'close_signal': connection.get('close_signal'),
            })
        except Exception as exc:
            self.log(f'[TCP] 连接关闭事件通知失败: {exc}')

    def _cleanup_adb_listener(self, connection):
        """自动断开路径也回收由本工具创建的临时监听。"""
        listener_info = connection.get('adb_listener') if connection else None
        if not listener_info:
            return
        try:
            from backend.core.adb_listener import adb_listener
            cleaned = adb_listener.cleanup_listener(listener_info)
            self.log(f"[TCP] 临时 ADB 监听清理{'成功' if cleaned else '失败'}")
        except Exception as exc:
            self.log(f"[TCP] 临时 ADB 监听清理异常: {exc}")
    
    def one_click_handshake(self, target_ip, target_port, mode='socket', timeout=10,
                            interface=None, use_tls=False, verify_tls=False,
                            source_ip=None):
        """
        一键完成 TCP 三次握手
        
        Args:
            target_ip: 目标 IP
            target_port: 目标端口
            mode: 发送模式 - 'socket', 'simulate', 'raw', 'npcap'
            timeout: 超时时间（秒）
            interface: 网卡接口（Socket 绑定其 IPv4；raw/npcap 用于发包）
            use_tls: Socket 模式下在 TCP 连接后执行真实 TLS 握手
            verify_tls: 是否校验服务端证书；台架自签名场景默认不校验
            source_ip: 路由已完成防火墙准备时传入同一源 IPv4，避免重复选网卡地址
            
        Returns:
            dict: {success, conn_id, message, state}
        """
        conn_id = str(uuid.uuid4())[:8]
        
        # Simulate 模式 - 纯模拟，不实际发送
        if mode == 'simulate':
            self.log(f"[TCP-Simulate] 模拟握手 - {target_ip}:{target_port}")
            with self.lock:
                self.connections[conn_id] = {
                    'state': ConnectionState.ESTABLISHED,
                    'target_ip': target_ip,
                    'target_port': target_port,
                    'created_at': datetime.now(),
                    'last_activity': datetime.now(),
                    'bytes_sent': 0,
                    'bytes_received': 0,
                    'packets_sent': 0,
                    'error_count': 0,
                    'mode': 'simulate'
                }
            return {
                'success': True,
                'conn_id': conn_id,
                'message': '模拟握手成功 (simulate模式不实际发送)',
                'state': 'ESTABLISHED',
                'target': f'{target_ip}:{target_port}',
                'mode': 'simulate'
            }
        
        # Raw 模式 - 使用 Scapy 发送原始报文
        elif mode == 'raw':
            return self._handshake_raw(target_ip, target_port, conn_id, timeout, interface)
        
        # Npcap 模式 - 使用 Npcap 发送
        elif mode == 'npcap':
            return self._handshake_npcap(target_ip, target_port, conn_id, timeout, interface)
        
        # Socket 模式（默认）
        else:
            return self._handshake_socket(
                target_ip, target_port, conn_id, timeout, use_tls, verify_tls,
                interface, source_ip=source_ip
            )

    @staticmethod
    def create_tls_context(verify_certificate=False):
        """TLS 最低 1.2，允许 1.3；默认兼容台架自签名证书。"""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if verify_certificate:
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        else:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    def wrap_tls_socket(self, sock, target_ip, verify_certificate=False):
        """包装已连接的 TCP socket；失败时抛错，绝不退回普通 TCP。"""
        context = self.create_tls_context(verify_certificate)
        return context.wrap_socket(sock, server_hostname=target_ip)

    @staticmethod
    def _tls_connection_info(sock):
        cipher = sock.cipher() or (None, None, None)
        return {
            'tls_enabled': True,
            'tls_version': sock.version(),
            'cipher_suite': cipher[0],
            'cipher_protocol': cipher[1],
            'cipher_secret_bits': cipher[2],
            'certificate_verified': sock.context.verify_mode == ssl.CERT_REQUIRED,
        }

    @staticmethod
    def _interface_ipv4(interface, target_ip=None):
        """从所选网卡取 IPv4；多地址时优先选择与目标 IP 同网段的地址。"""
        if not interface:
            return None
        import psutil
        addresses = psutil.net_if_addrs().get(interface)
        if addresses is None:
            raise ValueError(f'所选网卡不存在：{interface}')
        candidates = [address for address in addresses if address.family == socket.AF_INET]
        if not candidates:
            raise ValueError(f'所选网卡没有可用 IPv4 地址：{interface}')

        if target_ip:
            target = ipaddress.ip_address(target_ip)
            for address in candidates:
                netmask = getattr(address, 'netmask', None)
                if not netmask:
                    continue
                try:
                    network = ipaddress.ip_network(
                        f'{address.address}/{netmask}', strict=False
                    )
                except ValueError:
                    continue
                if target in network:
                    return address.address
        return candidates[0].address

    def _handshake_socket(self, target_ip, target_port, conn_id, timeout,
                          use_tls=False, verify_tls=False, interface=None,
                          source_ip=None):
        """标准 Socket 握手；可选绑定网卡并在 TCP 建立后执行真实 TLS 握手。"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if source_ip is None:
                source_ip = self._interface_ipv4(interface, target_ip)
            if source_ip:
                sock.bind((source_ip, 0))
                self.log(f'[TCP-Socket] 已绑定所选网卡源地址 {source_ip}，网卡：{interface}')

            start_time = time.time()
            sock.connect((target_ip, target_port))
            tcp_handshake_time = (time.time() - start_time) * 1000
            tls_info = {
                'tls_enabled': False,
                'tls_version': None,
                'cipher_suite': None,
                'certificate_verified': False,
            }
            if use_tls:
                self.log(f"[TLS-Socket] TCP 已连接，开始 TLS 握手 - {target_ip}:{target_port}")
                sock = self.wrap_tls_socket(sock, target_ip, verify_tls)
                tls_info = self._tls_connection_info(sock)
            handshake_time = (time.time() - start_time) * 1000

            with self.lock:
                self.connections[conn_id] = {
                    'socket': sock,
                    'state': ConnectionState.ESTABLISHED,
                    'target_ip': target_ip,
                    'target_port': target_port,
                    'created_at': datetime.now(),
                    'last_activity': datetime.now(),
                    'bytes_sent': 0,
                    'bytes_received': 0,
                    'packets_sent': 0,
                    'error_count': 0,
                    'mode': 'socket',
                    'source_ip': source_ip,
                    'interface': interface,
                    **tls_info,
                }

            protocol = 'TLS' if use_tls else 'TCP'
            self.log(
                f"[{protocol}-Socket] 连接建立成功 - {conn_id} - "
                f"{target_ip}:{target_port} - 握手耗时: {handshake_time:.2f}ms"
            )
            if use_tls:
                self.log(
                    f"[TLS-Socket] 协商版本: {tls_info['tls_version']}，"
                    f"加密套件: {tls_info['cipher_suite']}，"
                    f"证书校验: {'开启' if verify_tls else '关闭（兼容自签名证书）'}"
                )

            monitor_thread = threading.Thread(
                target=self._monitor_connection,
                args=(conn_id,),
                daemon=True
            )
            monitor_thread.start()

            message = (
                f"TLS 握手成功 ({handshake_time:.2f}ms，TCP {tcp_handshake_time:.2f}ms)"
                if use_tls else f'握手成功 ({handshake_time:.2f}ms)'
            )
            return {
                'success': True,
                'conn_id': conn_id,
                'message': message,
                'state': 'ESTABLISHED',
                'target': f'{target_ip}:{target_port}',
                'mode': 'socket',
                'source_ip': source_ip,
                **tls_info,
            }

        except socket.timeout:
            if sock:
                try: sock.close()
                except OSError: pass
            protocol = 'TLS' if use_tls else 'TCP'
            self.log(f"[{protocol}-Socket] 连接超时 - {target_ip}:{target_port}")
            return {
                'success': False,
                'conn_id': None,
                'message': 'TLS 握手失败: 超时（未回退普通 TCP）' if use_tls else '连接失败: 超时',
                'state': 'TIMEOUT',
                'target': f'{target_ip}:{target_port}',
                'source_ip': source_ip,
                'interface': interface,
                'tls_enabled': bool(use_tls),
            }
        except ConnectionRefusedError:
            if sock:
                try: sock.close()
                except OSError: pass
            self.log(f"[TCP-Socket] 连接被拒绝 - {target_ip}:{target_port}")
            return {
                'success': False,
                'conn_id': None,
                'message': '连接失败: 被拒绝',
                'state': 'REFUSED',
                'target': f'{target_ip}:{target_port}',
                'source_ip': source_ip,
                'interface': interface,
                'tls_enabled': bool(use_tls),
            }
        except Exception as e:
            if sock:
                try: sock.close()
                except OSError: pass
            protocol = 'TLS' if use_tls else 'TCP'
            self.log(f"[{protocol}-Socket] 连接失败 - {target_ip}:{target_port} - {str(e)}")

            winerror = getattr(e, 'winerror', None)
            error_number = getattr(e, 'errno', None)
            host_unreachable = winerror == 10065 or error_number == errno.EHOSTUNREACH
            network_unreachable = winerror == 10051 or error_number == errno.ENETUNREACH
            error_code = winerror or error_number
            if host_unreachable or network_unreachable:
                state = 'HOST_UNREACHABLE' if host_unreachable else 'NETWORK_UNREACHABLE'
                reason = '主机不可达' if host_unreachable else '网络不可达'
                code_text = (
                    f'WinError {winerror}' if winerror
                    else errno.errorcode.get(error_number, str(error_number))
                )
                detail = (
                    f'{reason}（{code_text}）。这不是对端拒绝连接；请确认电脑所选网卡'
                    '与设备在同一网络、目标 IP 未变化，并检查热点/AP 客户端隔离及路由'
                )
                failure_message = (
                    f'TLS 握手失败: {detail}（未回退普通 TCP）'
                    if use_tls else f'连接失败: {detail}'
                )
                failure_state = state
            else:
                failure_message = (
                    f'TLS 握手失败: {str(e)}（未回退普通 TCP）'
                    if use_tls else f'连接失败: {str(e)}'
                )
                failure_state = 'TLS_HANDSHAKE_FAILED' if use_tls else 'ERROR'
            return {
                'success': False,
                'conn_id': None,
                'message': failure_message,
                'state': failure_state,
                'target': f'{target_ip}:{target_port}',
                'source_ip': source_ip,
                'interface': interface,
                'error_code': error_code,
                'tls_enabled': bool(use_tls),
            }
    
    def _handshake_raw(self, target_ip, target_port, conn_id, timeout, interface):
        """Raw 模式 - 使用 Scapy 发送原始报文"""
        try:
            from scapy.all import IP, TCP, sr1, conf
            
            # 生成随机源端口
            import random
            src_port = random.randint(40000, 60000)
            
            # 构造 SYN 包
            syn = IP(dst=target_ip)/TCP(sport=src_port, dport=target_port, flags='S', seq=random.randint(0, 65535))
            
            self.log(f"[TCP-Raw] 发送 SYN - {target_ip}:{target_port} (src_port={src_port})")
            
            # 发送 SYN 并等待 SYN-ACK
            syn_ack = sr1(syn, timeout=timeout, iface=interface, verbose=0)
            
            if syn_ack is None:
                self.log(f"[TCP-Raw] 未收到 SYN-ACK - {target_ip}:{target_port}")
                return {'success': False, 'conn_id': None, 'message': '未收到SYN-ACK响应', 'state': 'TIMEOUT', 'target': f'{target_ip}:{target_port}'}
            
            if not (syn_ack.haslayer(TCP) and syn_ack[TCP].flags == 'SA'):
                self.log(f"[TCP-Raw] 收到非预期响应 - {target_ip}:{target_port}")
                return {'success': False, 'conn_id': None, 'message': '收到非SYN-ACK响应', 'state': 'ERROR', 'target': f'{target_ip}:{target_port}'}
            
            # 发送 ACK 完成三次握手
            ack = IP(dst=target_ip)/TCP(
                sport=src_port, 
                dport=target_port, 
                flags='A', 
                seq=syn_ack[TCP].ack, 
                ack=syn_ack[TCP].seq + 1
            )
            
            from scapy.all import send
            send(ack, iface=interface, verbose=0)
            
            # Raw 模式下不保存 socket（因为是纯报文级别），但记录连接信息
            with self.lock:
                self.connections[conn_id] = {
                    'state': ConnectionState.ESTABLISHED,
                    'target_ip': target_ip,
                    'target_port': target_port,
                    'src_port': src_port,
                    'seq': syn_ack[TCP].ack,
                    'ack': syn_ack[TCP].seq + 1,
                    'created_at': datetime.now(),
                    'last_activity': datetime.now(),
                    'bytes_sent': 0,
                    'bytes_received': 0,
                    'packets_sent': 2,  # SYN + ACK
                    'error_count': 0,
                    'mode': 'raw',
                    'interface': interface
                }
            
            self.log(f"[TCP-Raw] 握手完成 - {conn_id} - {target_ip}:{target_port}")
            
            return {
                'success': True,
                'conn_id': conn_id,
                'message': 'Raw模式握手完成 (Scapy)',
                'state': 'ESTABLISHED',
                'target': f'{target_ip}:{target_port}',
                'mode': 'raw',
                'note': 'Raw模式为报文级别握手，不支持后续socket发送'
            }
            
        except ImportError:
            return {'success': False, 'conn_id': None, 'message': 'Scapy未安装，无法使用raw模式', 'state': 'ERROR', 'target': f'{target_ip}:{target_port}'}
        except PermissionError:
            return {'success': False, 'conn_id': None, 'message': 'Raw模式需要管理员权限', 'state': 'ERROR', 'target': f'{target_ip}:{target_port}'}
        except Exception as e:
            self.log(f"[TCP-Raw] 握手失败 - {target_ip}:{target_port} - {str(e)}")
            return {'success': False, 'conn_id': None, 'message': f'Raw模式握手失败: {str(e)}', 'state': 'ERROR', 'target': f'{target_ip}:{target_port}'}
    
    def _handshake_npcap(self, target_ip, target_port, conn_id, timeout, interface):
        """Npcap 模式 - 使用 Npcap 发送"""
        try:
            # 尝试导入 Npcap 相关库
            try:
                from scapy.all import conf
                # 检查是否可以使用 Npcap
                if conf.use_npcap:
                    self.log(f"[TCP-Npcap] Npcap 可用 - {target_ip}:{target_port}")
                else:
                    self.log(f"[TCP-Npcap] Npcap 未启用，尝试使用 Scapy 替代 - {target_ip}:{target_port}")
            except ImportError:
                pass
            
            # Npcap 模式底层也使用 Scapy，但会优先使用 Npcap 的驱动
            # 实际实现与 Raw 模式类似，只是标记不同
            result = self._handshake_raw(target_ip, target_port, conn_id, timeout, interface)
            
            if result['success']:
                # 更新为 npcap 模式标记
                with self.lock:
                    if conn_id in self.connections:
                        self.connections[conn_id]['mode'] = 'npcap'
                result['mode'] = 'npcap'
                result['message'] = 'Npcap模式握手完成'
            
            return result
            
        except Exception as e:
            self.log(f"[TCP-Npcap] 握手失败 - {target_ip}:{target_port} - {str(e)}")
            return {'success': False, 'conn_id': None, 'message': f'Npcap模式握手失败: {str(e)}', 'state': 'ERROR', 'target': f'{target_ip}:{target_port}'}
    
    def send_malformed_packet_batch(self, conn_id, data, count, interval_ms, is_binary=False):
        """
        批量发送畸形数据包
        
        Args:
            conn_id: 连接 ID
            data: 要发送的数据
            count: 发送次数
            interval_ms: 发送间隔（毫秒）
            is_binary: 是否为二进制数据
            
        Returns:
            dict: {success, total_sent, success_count, fail_count, message}
        """
        import time
        
        total_sent = 0
        success_count = 0
        fail_count = 0
        if count < 1:
            return {
                'success': False,
                'total_sent': 0,
                'success_count': 0,
                'fail_count': 0,
                'message': '发送次数必须大于 0',
            }
        interval_sec = interval_ms / 1000.0
        
        self.log(f"[TCP] 开始批量发送 - {conn_id} - 共 {count} 次，间隔 {interval_ms}ms")
        
        for i in range(count):
            result = self.send_malformed_packet(conn_id, data, is_binary)
            
            if result['success']:
                total_sent += result['bytes_sent']
                success_count += 1
                self.log(f"[TCP] 批量发送 [{i+1}/{count}] 成功")
            else:
                fail_count += 1
                self.log(f"[TCP] 批量发送 [{i+1}/{count}] 失败 - {result['message']}")
                
                # 如果连接断开，停止发送
                if '重置' in result.get('message', '') or '断开' in result.get('message', ''):
                    self.log(f"[TCP] 连接异常，停止批量发送")
                    break
            
            # 间隔等待（最后一次不需要等待）
            if i < count - 1 and interval_ms > 0:
                time.sleep(interval_sec)
        
        self.log(f"[TCP] 批量发送完成 - 成功:{success_count} 失败:{fail_count} 总计:{total_sent} bytes")
        
        all_succeeded = fail_count == 0 and success_count == count
        return {
            'success': all_succeeded,
            'partial_success': 0 < success_count < count,
            'total_sent': total_sent,
            'success_count': success_count,
            'fail_count': fail_count,
            'message': f'批量发送完成 - 成功:{success_count} 失败:{fail_count}'
        }
    
    def send_malformed_packet(self, conn_id, data, is_binary=False):
        """
        在已建立的连接上发送畸形数据包
        
        Args:
            conn_id: 连接 ID
            data: 要发送的数据（字符串或字节）
            is_binary: 是否为二进制数据
            
        Returns:
            dict: {success, bytes_sent, message}
        """
        with self.lock:
            conn = self.connections.get(conn_id)
            
        if not conn:
            return {
                'success': False,
                'bytes_sent': 0,
                'message': '连接不存在'
            }
        
        if conn['state'] != ConnectionState.ESTABLISHED:
            return {
                'success': False,
                'bytes_sent': 0,
                'message': f'连接状态异常: {conn["state"].value}'
            }
        
        try:
            # 防御检查：只有 socket 模式支持后续发送
            if conn.get('mode') != 'socket' or 'socket' not in conn:
                return {
                    'success': False,
                    'bytes_sent': 0,
                    'message': f'当前模式({conn.get("mode", "unknown")})不支持发送数据，仅socket模式支持'
                }
            
            # 转换数据
            if not is_binary and isinstance(data, str):
                # 十六进制字符串转字节
                if data.startswith('0x'):
                    data = data[2:]
                packet_bytes = bytes.fromhex(data.replace(' ', ''))
            else:
                packet_bytes = data if isinstance(data, bytes) else data.encode()
            
            if not packet_bytes:
                return {
                    'success': False,
                    'bytes_sent': 0,
                    'message': 'Payload 不能为空'
                }

            # sendall 要么完整写入，要么抛出异常；不能用单次 send 的部分写入冒充成功。
            conn['socket'].sendall(packet_bytes)
            bytes_sent = len(packet_bytes)
            
            # 更新统计（加锁保护）
            with self.lock:
                conn['bytes_sent'] += bytes_sent
                conn['packets_sent'] += 1
                conn['last_activity'] = datetime.now()
            
            self.log(f"[TCP] 发送攻击包 - {conn_id} - {bytes_sent} bytes")
            
            return {
                'success': True,
                'bytes_sent': bytes_sent,
                'message': f'发送成功 ({bytes_sent} bytes)'
            }
            
        except ConnectionResetError:
            with self.lock:
                conn['state'] = ConnectionState.ERROR
            self.log(f"[TCP] 连接被重置 - {conn_id}")
            return {
                'success': False,
                'bytes_sent': 0,
                'message': '连接被重置（可能触发防火墙/IDS）'
            }
            
        except BrokenPipeError:
            with self.lock:
                conn['state'] = ConnectionState.ERROR
            self.log(f"[TCP] 连接已断开 - {conn_id}")
            return {
                'success': False,
                'bytes_sent': 0,
                'message': '连接已断开'
            }
            
        except Exception as e:
            with self.lock:
                conn['error_count'] += 1
            self.log(f"[TCP] 发送失败 - {conn_id} - {str(e)}")
            return {
                'success': False,
                'bytes_sent': 0,
                'message': f'发送失败: {str(e)}'
            }
    
    def close_connection(self, conn_id):
        """
        主动关闭连接
        
        Args:
            conn_id: 连接 ID
            
        Returns:
            dict: {success, message}
        """
        with self.lock:
            conn = self.connections.get(conn_id)
            
        if not conn:
            return {
                'success': False,
                'message': '连接不存在'
            }
        
        try:
            # simulate/raw 模式没有真实 socket，直接清理
            if conn.get('mode') in ('simulate', 'raw', 'npcap'):
                conn['state'] = ConnectionState.CLOSED
                
                with self.lock:
                    del self.connections[conn_id]
                
                self.log(f"[TCP] {conn.get('mode', '')} 模式连接已清理 - {conn_id}")
                
                return {
                    'success': True,
                    'message': f"{conn.get('mode', '')} 模式连接已关闭"
                }
            
            # 发送 FIN 包开始四次挥手
            conn['socket'].shutdown(socket.SHUT_RDWR)
            conn['socket'].close()
            
            conn['state'] = ConnectionState.CLOSED
            
            with self.lock:
                del self.connections[conn_id]
            
            self.log(f"[TCP] 连接已关闭 - {conn_id}")
            
            return {
                'success': True,
                'message': '连接已关闭'
            }
            
        except (OSError, KeyError, ValueError) as e:
            self.log(f"[TCP] 关闭连接出错 - {conn_id} - {str(e)}")
            
            with self.lock:
                if conn_id in self.connections:
                    del self.connections[conn_id]
            
            return {
                'success': True,
                'message': f'连接已清理: {str(e)}'
            }
    
    def get_connection_status(self, conn_id):
        """
        获取连接状态
        
        Args:
            conn_id: 连接 ID
            
        Returns:
            dict: 连接状态信息
        """
        with self.lock:
            conn = self.connections.get(conn_id)
        
        if not conn:
            return None
        
        return {
            'conn_id': conn_id,
            'state': conn['state'].value,
            'target': f"{conn['target_ip']}:{conn['target_port']}",
            'created_at': conn['created_at'].isoformat(),
            'last_activity': conn['last_activity'].isoformat(),
            'bytes_sent': conn['bytes_sent'],
            'bytes_received': conn['bytes_received'],
            'packets_sent': conn['packets_sent'],
            'error_count': conn['error_count'],
            'mode': conn.get('mode'),
            'tls_enabled': conn.get('tls_enabled', False),
            'tls_version': conn.get('tls_version'),
            'cipher_suite': conn.get('cipher_suite'),
            'certificate_verified': conn.get('certificate_verified', False),
            'idle_time': (datetime.now() - conn['last_activity']).total_seconds()
        }
    
    def get_all_connections(self):
        """获取所有连接状态"""
        return [self.get_connection_status(conn_id) for conn_id in self.connections.keys()]
    
    def _monitor_connection(self, conn_id):
        """
        监控连接状态
        检测连接是否断开或超时
        """
        closed_connection = None
        close_reason = None
        while True:
            with self.lock:
                conn = self.connections.get(conn_id)
                if not conn:
                    break

                if conn['state'] != ConnectionState.ESTABLISHED:
                    break

                idle_time = (datetime.now() - conn['last_activity']).total_seconds()
                if idle_time > 300:
                    close_reason = '连接空闲超过 300 秒，已自动关闭'
                    self.log(f"[TCP] 连接空闲超时 - {conn_id}")
                    try:
                        conn['socket'].close()
                    except OSError:
                        pass
                    conn['state'] = ConnectionState.CLOSED
                    closed_connection = conn
                    del self.connections[conn_id]
                    break

                try:
                    conn['socket'].setblocking(False)
                    data = conn['socket'].recv(1024)
                    conn['socket'].setblocking(True)

                    if data:
                        conn['bytes_received'] += len(data)
                        conn['last_activity'] = datetime.now()
                    else:
                        # EOF 是对端 FIN 的 Socket 表现。此处 close() 只是响应 FIN 后
                        # 完成本地收尾，不是工具在 Alert 后主动发起断连。
                        close_reason = '对端已主动关闭连接（收到 FIN）'
                        conn['close_initiator'] = 'peer'
                        conn['close_signal'] = 'FIN'
                        self.log(f"[TCP] 对端主动关闭连接（收到 FIN） - {conn_id}")
                        try:
                            conn['socket'].close()
                        except OSError:
                            pass
                        conn['state'] = ConnectionState.CLOSED
                        closed_connection = conn
                        del self.connections[conn_id]
                        break

                except (BlockingIOError, ssl.SSLWantReadError):
                    conn['socket'].setblocking(True)
                except ConnectionResetError:
                    close_reason = '对端已重置连接（收到 RST）'
                    conn['close_initiator'] = 'peer'
                    conn['close_signal'] = 'RST'
                    self.log(f"[TCP] 对端重置连接（收到 RST） - {conn_id}")
                    try:
                        conn['socket'].close()
                    except OSError:
                        pass
                    conn['state'] = ConnectionState.CLOSED
                    closed_connection = conn
                    del self.connections[conn_id]
                    break
                except Exception as e:
                    close_reason = f'连接异常：{e}'
                    self.log(f"[TCP] 连接异常 - {conn_id} - {str(e)}")
                    conn['state'] = ConnectionState.ERROR
                    closed_connection = conn
                    del self.connections[conn_id]
                    break

            time.sleep(1)

        if closed_connection:
            self._remember_connection_closed(conn_id, close_reason, closed_connection)
            self._cleanup_adb_listener(closed_connection)
            self._notify_connection_closed(conn_id, close_reason, closed_connection)
    
    def disconnect_all(self):
        """关闭所有连接"""
        with self.lock:
            closed_connections = list(self.connections.values())
            for conn_id, conn in list(self.connections.items()):
                try:
                    mode = conn.get('mode', 'socket')
                    if mode in ('simulate', 'raw', 'npcap'):
                        self.log(f"[TCP] 已清理 {mode} 模式连接 - {conn_id}")
                    else:
                        conn['socket'].close()
                        self.log(f"[TCP] 已关闭连接 - {conn_id}")
                except (OSError, KeyError):
                    pass
            self.connections.clear()
            self.log("[TCP] 所有连接已关闭")

        for connection in closed_connections:
            self._cleanup_adb_listener(connection)


# 全局连接管理器实例
tcp_manager = None

def get_tcp_manager(logger=None):
    """获取全局 TCP 连接管理器"""
    global tcp_manager
    if tcp_manager is None:
        tcp_manager = TCPConnectionManager(logger)
    return tcp_manager
