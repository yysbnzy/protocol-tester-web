from flask import Blueprint, request, jsonify
from app import tcp_manager, assembler, scapy_sender, socketio, make_logger, get_tcp_manager, get_assembler, get_scapy_sender
from backend.core.adb_listener import adb_listener
import time
import ipaddress
import re

# 延迟初始化: 在 app.py 中注册时这些变量可能为 None
tcp_bp = Blueprint('tcp', __name__)


def _forward_connection_closed(data):
    socketio.emit('tcp:connection_closed', data)


def _decode_socket_payload(packet_data):
    """Socket 仅发送应用层 Payload，不把 TCP 头字段写入字节流。"""
    if packet_data is None:
        return b''
    if isinstance(packet_data, dict):
        for key in ('payload', 'hex', 'text', 'data'):
            if key in packet_data:
                return _decode_socket_payload(packet_data[key])
        raise ValueError('Socket 模式仅发送 Payload.payload，请求中未找到 Payload')
    if isinstance(packet_data, (bytes, bytearray)):
        return bytes(packet_data)
    if isinstance(packet_data, list):
        try:
            return bytes(packet_data)
        except (TypeError, ValueError) as exc:
            raise ValueError('Payload 字节数组格式无效') from exc
    if not isinstance(packet_data, str):
        raise ValueError('Payload 必须是 HEX、ASCII 字符串或字节数组')

    text = packet_data.strip()
    if text.lower().startswith('ascii:'):
        return text[len('ascii:'):].encode('utf-8')
    is_hex = text.lower().startswith('hex:')
    if is_hex:
        text = text[len('hex:'):].strip()
    if text.lower().startswith('0x'):
        text = text[2:]
        is_hex = True

    compact = re.sub(r'[\s,:-]', '', text)
    # 无显式前缀时兼容完整 HEX；普通文本仍按 UTF-8 发送。
    if is_hex or (compact and len(compact) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', compact)):
        try:
            return bytes.fromhex(compact)
        except ValueError as exc:
            raise ValueError('HEX Payload 格式无效') from exc
    if is_hex:
        raise ValueError('HEX Payload 必须包含完整字节')
    return packet_data.encode('utf-8')


def _is_standard_fatal_tls_alert(packet_bytes):
    """仅识别结构完整的 TLS Alert Record；warning 和畸形帧不算 fatal。"""
    if len(packet_bytes) < 7 or packet_bytes[0] != 0x15:
        return False
    if packet_bytes[1] != 0x03 or packet_bytes[2] not in (0x01, 0x02, 0x03):
        return False
    payload_length = int.from_bytes(packet_bytes[3:5], 'big')
    payload = packet_bytes[5:]
    if payload_length != len(payload) or payload_length < 2 or payload_length % 2:
        return False
    return any(payload[offset] == 0x02 for offset in range(0, payload_length, 2))


@tcp_bp.route('/handshake', methods=['POST'])
def api_tcp_handshake():
    """TCP三次握手"""
    global tcp_manager
    if tcp_manager is None:
        tcp_manager = get_tcp_manager(make_logger())
    tcp_manager.connection_event_handler = _forward_connection_closed

    data = request.get_json()
    target_ip = data.get('target_ip', '127.0.0.1')
    target_port = data.get('target_port', 80)
    mode = data.get('mode', 'socket')
    
    # 输入验证
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        return jsonify({'success': False, 'message': '目标IP格式无效'}), 400
    
    try:
        target_port = int(target_port)
        if target_port < 1 or target_port > 65535:
            return jsonify({'success': False, 'message': '目标端口必须在 1-65535 之间'}), 400
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': '目标端口必须是有效的数字'}), 400
    
    preparation = None
    interface = data.get('interface')
    source_ip = None
    if mode == 'socket':
        if interface:
            try:
                source_ip = tcp_manager._interface_ipv4(interface, target_ip)
            except ValueError as exc:
                return jsonify({'success': False, 'message': str(exc)}), 400
        preparation = adb_listener.prepare_for_handshake(
            target_ip, target_port, source_ip=source_ip
        )

    if preparation and not preparation.get('success') and not preparation.get('skipped'):
        if preparation.get('created') or preparation.get('firewall_rules'):
            adb_listener.cleanup_listener(preparation)
        return jsonify({
            'success': False,
            'message': preparation.get('events', ['ADB 监听未就绪'])[-1],
            'preparation': preparation.get('events', []),
            'adb_status': preparation.get('status'),
        }), 409

    use_tls = mode == 'socket' and data.get('use_tls', False) is True
    verify_tls = use_tls and data.get('verify_tls', False) is True
    result = tcp_manager.one_click_handshake(
        target_ip, target_port, mode, interface=interface,
        use_tls=use_tls, verify_tls=verify_tls, source_ip=source_ip
    )
    if preparation:
        result['preparation'] = list(preparation.get('events', []))
        result['adb_status'] = preparation.get('status')
        has_adb_resources = bool(
            preparation.get('created') or preparation.get('firewall_rules')
        )
        if (
            not result.get('success')
            and result.get('state') == 'HOST_UNREACHABLE'
            and has_adb_resources
        ):
            # 必须在失败清理前复核；否则无法区分监听失效与电脑到设备的网络不可达。
            probe = adb_listener.inspect_listener(preparation, target_ip=target_ip)
            if probe.get('success') and probe.get('ready'):
                identity = (
                    f'，PID={probe["listener_pid"]} 仍存活'
                    if probe.get('listener_pid') else ''
                )
                result['preparation'].append(
                    f'握手失败后复核：{probe["target"]} 仍处于 LISTEN{identity}；'
                    '请检查电脑侧源地址、路由及热点/AP 客户端隔离'
                )
            elif probe.get('success'):
                process_text = ''
                if probe.get('listener_pid'):
                    process_text = (
                        '，进程仍存活' if probe.get('process_alive') else '，进程已退出'
                    )
                result['preparation'].append(
                    f'握手失败后复核：{probe["target"]} 未保持有效 LISTEN{process_text}'
                )
            else:
                result['preparation'].append(
                    f'握手失败后复核失败：{probe.get("error", "未知错误")}'
                )
        if result.get('success') and result.get('conn_id') and has_adb_resources:
            connection = tcp_manager.connections.get(result['conn_id'])
            if connection is not None:
                connection['adb_listener'] = preparation
            else:
                # 对端可能在握手响应返回前就已关闭；监控线程先移除连接时，
                # 路由仍需接管清理，且不能因写入已删除的连接而返回 500。
                adb_listener.cleanup_listener(preparation)
                result['adb_status'] = adb_listener._status()
        elif has_adb_resources:
            # 失败时回收工具新增的监听和规则，手工监听及原有规则不动。
            adb_listener.cleanup_listener(preparation)
            result['adb_status'] = adb_listener._status()
    
    if result.get('success') and result.get('conn_id'):
        socketio.emit('tcp:connection_ready', {
            'conn_id': result['conn_id'],
            'target': f"{target_ip}:{target_port}",
            'mode': mode,
            'tls_enabled': result.get('tls_enabled', False),
            'tls_version': result.get('tls_version'),
            'cipher_suite': result.get('cipher_suite'),
        })
    
    return jsonify(result)

@tcp_bp.route('/attack', methods=['POST'])
def api_tcp_attack():
    """TCP畸形报文攻击 - conn_id用于检测连接是否被打断，发送走raw方式"""
    global tcp_manager, assembler, scapy_sender
    if tcp_manager is None:
        tcp_manager = get_tcp_manager(make_logger())
    if assembler is None:
        assembler = get_assembler()
    if scapy_sender is None:
        scapy_sender = get_scapy_sender(make_logger())
    
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': '请求体不能为空'}), 400
    
    conn_id = data.get('conn_id')
    packet_data = data.get('packet_data', {})
    count = int(data.get('count', 1))
    interval = int(data.get('interval', 100))
    
    # 1. 验证连接存在
    conn_info = tcp_manager.get_connection_status(conn_id)
    if not conn_info:
        return jsonify({'success': False, 'message': '连接不存在'})
    
    # 2. 提取目标地址
    target = conn_info.get('target', '')
    if ':' in target:
        target_ip, target_port = target.rsplit(':', 1)
        target_port = int(target_port)
    else:
        target_ip = target
        target_port = 80
    
    # 3. Socket 已负责 TCP 状态与首部，只发送共享 Payload 的应用层字节。
    try:
        packet_bytes = _decode_socket_payload(packet_data)
    except ValueError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400

    # 4. 通过已建立的 Socket 连接发送，禁止把自组 TCP 头写入应用数据流。
    fatal_alert_record = _is_standard_fatal_tls_alert(packet_bytes)
    try:
        conn_detail = tcp_manager.connections.get(conn_id)
        if conn_detail and conn_detail.get('mode') == 'socket' and 'socket' in conn_detail:
            result = tcp_manager.send_malformed_packet_batch(
                conn_id, packet_bytes, count, interval, is_binary=True
            )
            # fatal Alert 发送后保持本地 Socket，由监控线程等待对端 FIN／RST。
            # 这里绝不调用 close_connection()，否则会把本地主动关闭伪装成车机响应。
            time.sleep(0.5)
            conn_alive = tcp_manager.get_connection_status(conn_id) is not None
            closure = None if conn_alive else tcp_manager.get_connection_closure(conn_id)
            fatal_alert_sent = bool(
                fatal_alert_record
                and not conn_detail.get('tls_enabled', False)
                and result.get('success_count', 0) > 0
            )
            peer_close_observed = bool(
                fatal_alert_sent and closure
                and closure.get('close_initiator') == 'peer'
            )
            response = dict(result)
            response.update({
                'connection_alive': conn_alive,
                'fatal_alert_sent': fatal_alert_sent,
                'awaiting_peer_close': bool(fatal_alert_sent and conn_alive),
                'peer_close_observed': peer_close_observed,
                'closure': closure,
            })
            return jsonify(response)
        else:
            return jsonify({
                'success': False,
                'message': 'Payload 连接态发送仅支持 socket 模式，当前连接不支持'
            })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Socket Payload 发送失败: {str(e)}'
        })

@tcp_bp.route('/close', methods=['POST'])
def api_tcp_close():
    """关闭TCP连接"""
    global tcp_manager
    if tcp_manager is None:
        tcp_manager = get_tcp_manager(make_logger())
    
    data = request.get_json()
    conn_id = data.get('conn_id')
    connection = tcp_manager.connections.get(conn_id) if tcp_manager else None
    listener_info = connection.get('adb_listener') if connection else None

    result = tcp_manager.close_connection(conn_id)
    if listener_info:
        cleaned = adb_listener.cleanup_listener(listener_info)
        result['adb_listener_cleaned'] = cleaned
        result['message'] += (
            '，本次临时监听及防火墙规则已清理'
            if cleaned else '，本次临时监听或防火墙规则清理失败'
        )
    
    socketio.emit('tcp:connection_closed', {
        'conn_id': conn_id,
        'message': result.get('message', '')
    })
    
    return jsonify(result)

@tcp_bp.route('/status/<conn_id>', methods=['GET'])
def api_tcp_status(conn_id):
    """查询TCP连接状态"""
    global tcp_manager
    if tcp_manager is None:
        tcp_manager = get_tcp_manager(make_logger())
    
    status = tcp_manager.get_connection_status(conn_id)
    if status is not None:
        return jsonify(status)

    closure = tcp_manager.get_connection_closure(conn_id)
    if closure is not None:
        return jsonify(closure), 410
    return jsonify({
        'conn_id': conn_id,
        'state': 'closed',
        'reason': '连接不存在或已主动关闭',
        'message': '连接不存在或已主动关闭',
    }), 404

@tcp_bp.route('/send', methods=['POST'])
def api_tcp_send():
    """直接发送TCP报文（无需连接）- 带输入验证"""
    import socket
    global tcp_manager
    if tcp_manager is None:
        tcp_manager = get_tcp_manager(make_logger())
    
    data = request.get_json()
    target_ip = data.get('target_ip', '127.0.0.1')
    target_port = data.get('target_port', 80)
    packet_data = data.get('packet_data', '')
    count = data.get('count', 1)
    interval = data.get('interval_ms', data.get('interval', 100))
    
    # 输入验证
    if not target_ip or not isinstance(target_ip, str):
        return jsonify({'success': False, 'message': '目标IP不能为空'}), 400
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        return jsonify({'success': False, 'message': '目标IP格式无效'}), 400
    
    try:
        target_port = int(target_port)
        if target_port < 1 or target_port > 65535:
            return jsonify({'success': False, 'message': '目标端口必须在 1-65535 之间'}), 400
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': '目标端口必须是有效的数字'}), 400
    
    try:
        count = int(count)
        if count < 1 or count > 9999:
            return jsonify({'success': False, 'message': '发送次数必须在 1-9999 之间'}), 400
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': '发送次数必须是有效的数字'}), 400
    
    try:
        interval = int(interval)
        if interval < 0 or interval > 10000:
            return jsonify({'success': False, 'message': '发送间隔必须在 0-10000ms 之间'}), 400
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': '发送间隔必须是有效的数字'}), 400
    
    try:
        payload_bytes = _decode_socket_payload(packet_data)
    except ValueError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400
    if not payload_bytes:
        return jsonify({'success': False, 'message': 'Payload 不能为空'}), 400

    # Socket 自动完成三次握手；TLS 请求必须继续完成真实 TLS 握手。
    use_tls = data.get('use_tls', False) is True
    verify_tls = use_tls and data.get('verify_tls', False) is True
    sock = None
    tls_info = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((target_ip, target_port))
        if use_tls:
            sock = tcp_manager.wrap_tls_socket(sock, target_ip, verify_tls)
            tls_info = tcp_manager._tls_connection_info(sock)

        total_sent = 0
        interval_sec = interval / 1000.0
        
        for i in range(count):
            try:
                if payload_bytes:
                    sock.sendall(payload_bytes)
                    total_sent += len(payload_bytes)
                
                if i < count - 1 and interval > 0:
                    time.sleep(interval_sec)
            except Exception as e:
                return jsonify({
                    'success': False,
                    'total_sent': total_sent,
                    'success_count': i,
                    'fail_count': 1,
                    'not_sent_count': count - i - 1,
                    'message': f'{"TLS" if use_tls else "TCP"} Socket Payload 发送失败: {str(e)}'
                })
        
        protocol = 'TLS' if use_tls else 'TCP'
        return jsonify({
            'success': True,
            'total_sent': total_sent,
            'success_count': count,
            'fail_count': 0,
            'message': f'{protocol} Socket Payload 发送成功 - {target_ip}:{target_port}，共 {count} 次，{total_sent} bytes',
            **tls_info,
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'{"TLS 握手或加密发送" if use_tls else "TCP发送"}失败: {str(e)}' + ('（未回退普通 TCP）' if use_tls else '')
        })
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
