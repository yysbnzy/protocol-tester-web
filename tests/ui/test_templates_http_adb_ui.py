# -*- coding: utf-8 -*-
"""快捷模板、HTTP 分层、连接失效及 ADB 接口列表的浏览器回归。"""

from urllib.parse import urlparse

SEND_PATHS = {
    '/api/scapy/send', '/api/tcp/send', '/api/tcp/attack',
    '/api/tcp/handshake', '/api/udp/send', '/api/icmp/send',
}


def _open_app(page, app_url):
    # 等待网卡、默认值、ADB 初始状态请求结束，避免异步回写干扰后续断言。
    page.goto(app_url, wait_until='networkidle')
    page.wait_for_selector('[data-testid="quick-template-bar"]')
    page.wait_for_function(
        "typeof loadQuickTemplate === 'function' && "
        "document.querySelectorAll('.quick-template-btn').length === 23"
    )


def _is_template_enabled(page, template_id):
    return page.locator(f'[data-testid="template-{template_id}"]').is_enabled()


def _enable_plain_socket_templates(page):
    page.locator('#sendModeSelect').select_option('socket')
    page.evaluate("""() => {
        tcpConnId = 'plain-tls-test-conn';
        tcpConnectionInfo = {tls_enabled: false};
        tcpConnectionContext = getConnectionContextKey();
        updateQuickTemplateStates();
    }""")


def _intercept_socket_attacks(page):
    def handle_attack(route):
        body = route.request.post_data_json
        total_sent = len(bytes.fromhex(body['packet_data']['hex']))
        route.fulfill(
            status=200,
            content_type='application/json',
            json={
                'success': True, 'total_sent': total_sent,
                'connection_alive': True, 'message': '浏览器拦截测试',
            },
        )

    page.route('**/api/tcp/attack', handle_attack)


def _send_raw_template(page, template_id):
    page.locator(f'[data-testid="template-{template_id}"]').click()
    page.wait_for_function(
        'templateId => activeQuickTemplateId === templateId', arg=template_id
    )
    # 等上一次发送的响应处理结束，再读取本次请求，防止循环断言串到前一模板。
    page.locator('[data-testid="log-output"]').evaluate('element => { element.value = ""; }')
    with page.expect_response('**/api/assemble') as assembled:
        with page.expect_response('**/api/tcp/attack') as attacked:
            page.locator('[data-testid="send-btn"]').click()
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-output\"]').value.includes("
        "'TLS 原始 Record 已发送')"
    )
    return (
        assembled.value.request.post_data_json,
        attacked.value.request.post_data_json,
    )


def test_osi_groups_and_http_tls_auto_stack(page, app_url):
    _open_app(page, app_url)
    assert page.locator('.protocol-btn[data-protocol="TLS"]').count() == 1
    assert page.locator('.protocol-btn[data-protocol="HTTP"]').count() == 1

    groups = page.evaluate("""() => Object.fromEntries(
        [...document.querySelectorAll('.layer-group')].map(group => [
            group.querySelector('.layer-label').textContent,
            [...group.querySelectorAll('.protocol-btn')].map(btn => btn.dataset.protocol),
        ])
    )""")
    assert groups['—L7 应用层—'] == ['HTTP', 'SOMEIP', 'SOMEIP-SD', 'DOIP']
    assert groups['—L5/L6 会话与表示层—'] == ['TLS']
    assert groups['—L4 传输层—'] == ['TCP', 'UDP']
    assert groups['—L3 网络层—'] == ['IP', 'ICMP']
    assert groups['—L2 数据链路层—'] == ['ARP']

    page.evaluate("""() => {
        selectedProtocols = [];
        document.querySelectorAll('.protocol-btn').forEach(btn => btn.classList.remove('active'));
        renderFieldButtons();
    }""")
    page.locator('.protocol-btn[data-protocol="HTTP"]').click()
    assert set(page.evaluate('selectedProtocols')) == {'IP', 'TCP', 'HTTP'}
    assert page.locator('#targetPort').input_value() == '80'

    page.locator('.protocol-btn[data-protocol="TLS"]').click()
    assert set(page.evaluate('selectedProtocols')) == {'IP', 'TCP', 'HTTP', 'TLS'}
    assert page.locator('#targetPort').input_value() == '443'
    assert page.locator('#legal-TLS-content_type').input_value().startswith('0x17')


def test_http_template_only_loads_four_regions_and_never_sends(page, app_url):
    _open_app(page, app_url)
    page.locator('#targetIp').fill('192.168.2.20')
    page.locator('#targetPort').fill('8080')
    page.locator('#sendCount').fill('7')
    page.locator('#sendInterval').fill('333')
    page.locator('#sendModeSelect').select_option('simulate')
    before = page.evaluate("""() => ({
        ip: targetIp.value,
        port: targetPort.value,
        nic: nicSelect.value,
        mode: sendModeSelect.value,
        count: sendCount.value,
        interval: sendInterval.value,
    })""")
    requests = []
    page.on('request', lambda request: requests.append(urlparse(request.url).path))

    page.locator('[data-testid="template-HTTP_GET"]').click()

    assert page.evaluate('selectedProtocols') == ['IP', 'TCP', 'HTTP']
    assert page.locator('#legal-HTTP-method').input_value() == 'GET'
    assert page.locator('#legal-HTTP-uri').input_value() == '/'
    assert page.locator('#legal-HTTP-version').input_value() == 'HTTP/1.1'
    assert page.locator('#legal-HTTP-content_length').input_value() == 'auto'
    assert page.evaluate("""() => ({
        ip: targetIp.value,
        port: targetPort.value,
        nic: nicSelect.value,
        mode: sendModeSelect.value,
        count: sendCount.value,
        interval: sendInterval.value,
    })""") == before
    assert not SEND_PATHS.intersection(requests)
    log_text = page.locator('[data-testid="log-output"]').input_value()
    assert '已装载模板：HTTP-无字段' in log_text
    assert '[发送] ✓' not in log_text


def test_quick_template_buttons_show_packet_kind_without_extra_send_actions(page, app_url):
    """模板按钮自身按报文性质着色，不提供额外发送按钮，点击仍只装载。"""
    _open_app(page, app_url)
    assert page.locator('[data-testid="quick-legal-send-btn"]').count() == 0
    assert page.locator('[data-testid="quick-illegal-send-btn"]').count() == 0
    assert page.locator('.quick-template-hint').count() == 0
    page.wait_for_timeout(350)
    assert page.evaluate("""() => quickTemplates
        .filter(template => template.kind === 'abnormal')
        .every(template => template.illegalFields.length === 1)
    """)

    for template_id in ('HTTP_GET', 'TLS_ALERT'):
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text().endswith('-无字段')
        assert button.get_attribute('data-packet-kind') == 'legal'
        assert button.evaluate(
            'element => getComputedStyle(element).backgroundColor'
        ) == 'rgb(14, 165, 233)'
    abnormal_names = {
        'HTTP_INVALID': 'HTTP-start_line',
        'TLS_INVALID': 'TLS-content_type=0xFF',
        'TCP_URG_OVERFLOW': 'TCP-urgent_pointer',
        'TCP_URG_FFFF': 'TCP-urgent_pointer',
        'TCP_URG_UNSET': 'TCP-urgent_pointer',
    }
    for template_id, expected_name in abnormal_names.items():
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text() == expected_name
        assert button.get_attribute('data-packet-kind') == 'abnormal'
        assert button.evaluate(
            'element => getComputedStyle(element).backgroundColor'
        ) == 'rgb(239, 68, 68)'

    requests = []
    page.on('request', lambda request: requests.append(urlparse(request.url).path))
    page.locator('[data-testid="template-HTTP_GET"]').click()
    assert page.evaluate('legalSendMode') is True
    page.locator('[data-testid="template-HTTP_INVALID"]').click()
    assert page.evaluate('legalSendMode') is False
    assert not SEND_PATHS.intersection(requests)

    page.set_viewport_size({'width': 390, 'height': 844})
    page.wait_for_timeout(100)
    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
    abnormal_button = page.locator('[data-testid="template-HTTP_INVALID"]')
    assert abnormal_button.bounding_box()['height'] >= 44


def test_dedicated_http_abnormal_template_loads_invalid_fields_without_sending(page, app_url):
    """HTTP 异常模板只启用一个非法字段，切换时红色按钮同步联动。"""
    _open_app(page, app_url)
    button = page.locator('[data-testid="template-HTTP_INVALID"]')
    assert button.is_visible()
    assert button.is_enabled()
    assert button.inner_text() == 'HTTP-start_line'
    page.wait_for_timeout(350)
    assert button.evaluate(
        'element => getComputedStyle(element).backgroundColor'
    ) == 'rgb(239, 68, 68)'

    requests = []
    page.on('request', lambda request: requests.append(urlparse(request.url).path))
    button.click()

    assert page.evaluate('selectedProtocols') == ['IP', 'TCP', 'HTTP']
    assert page.evaluate('legalSendMode') is False
    assert page.locator('#illegal-HTTP-start_line').input_value() == 'BROKEN REQUEST LINE'
    assert page.locator('#illegal-HTTP-method').input_value() == 'G@T'
    assert page.locator('#illegal-HTTP-version').input_value() == 'HTTP/9.9'
    start_line = page.locator('[data-testid="field-btn-HTTP-start_line"]')
    method = page.locator('[data-testid="field-btn-HTTP-method"]')
    version = page.locator('[data-testid="field-btn-HTTP-version"]')
    assert 'illegal' in (start_line.get_attribute('class') or '')
    assert 'illegal' not in (method.get_attribute('class') or '')
    assert 'illegal' not in (version.get_attribute('class') or '')
    assert page.evaluate("Object.values(fieldStates).filter(Boolean).length") == 1
    page.wait_for_timeout(350)
    assert start_line.evaluate(
        'element => getComputedStyle(element).backgroundColor'
    ) == 'rgb(239, 68, 68)'
    assert method.evaluate(
        'element => getComputedStyle(element).backgroundColor'
    ) == 'rgb(14, 165, 233)'
    assert not SEND_PATHS.intersection(requests)

    # 改选 method 后，start_line 自动恢复合法，红色只跟随 method。
    method.click()
    assert page.evaluate('fieldStates["HTTP.start_line"]') is False
    assert page.evaluate('fieldStates["HTTP.method"]') is True
    assert page.evaluate('fieldStates["HTTP.version"]') is False
    assert 'illegal' not in (start_line.get_attribute('class') or '')
    assert 'illegal' in (method.get_attribute('class') or '')
    assert page.evaluate("Object.values(fieldStates).filter(Boolean).length") == 1

    page.locator('#sendModeSelect').select_option('simulate')
    with page.expect_request(
        lambda request: request.url.endswith('/api/scapy/build-multi')
    ) as build_request:
        page.locator('[data-testid="send-btn"]').click()
    body = build_request.value.post_data_json
    assert body['illegal_fields_map']['HTTP'] == ['HTTP.method']
    assert body['illegal_values_map']['HTTP']['HTTP.method'] == 'G@T'
    assert body['fields']['HTTP']['method'] == 'G@T'
    assert body['fields']['HTTP']['version'] == 'HTTP/1.1'

    # 取消唯一非法字段后，整个报文恢复合法，字段按钮恢复蓝色。
    method.click()
    assert page.evaluate('legalSendMode') is True
    assert page.evaluate("Object.values(fieldStates).filter(Boolean).length") == 0
    assert 'illegal' not in (method.get_attribute('class') or '')


def test_dedicated_tls_abnormal_template_preserves_raw_invalid_record(page, app_url):
    """独立 TLS 异常模板不经过 TLS 库修复，真实异常字节可复核。"""
    _open_app(page, app_url)
    button = page.locator('[data-testid="template-TLS_INVALID"]')
    assert button.is_visible()
    assert button.inner_text() == 'TLS-content_type=0xFF'
    assert not button.is_enabled()

    page.evaluate("""() => {
        tcpConnId = 'tls-invalid-conn';
        tcpConnectionInfo = {tls_enabled: false};
        tcpConnectionContext = getConnectionContextKey();
        updateQuickTemplateStates();
    }""")
    assert button.is_enabled()
    button.click()
    assert page.evaluate('selectedProtocols') == ['IP', 'TCP', 'TLS']
    assert page.evaluate('legalSendMode') is False
    assert page.locator('#illegal-TLS-content_type').input_value().startswith('0xFF')
    assert page.locator('#illegal-TLS-version').input_value() == '0xFFFF'
    assert page.locator('#illegal-TLS-length').input_value() == '0'
    assert page.evaluate('fieldStates["TLS.content_type"]') is True
    assert page.evaluate('fieldStates["TLS.version"]') is False
    assert page.evaluate('fieldStates["TLS.length"]') is False
    assert page.evaluate("Object.values(fieldStates).filter(Boolean).length") == 1
    assert 'illegal' in (
        page.locator('[data-testid="field-btn-TLS-content_type"]').get_attribute('class') or ''
    )

    # 改测 Length 时，Content Type 与 Version 都恢复合法，只提交一个非法字段。
    page.locator('[data-testid="field-btn-TLS-length"]').click()
    assert page.evaluate('fieldStates["TLS.content_type"]') is False
    assert page.evaluate('fieldStates["TLS.version"]') is False
    assert page.evaluate('fieldStates["TLS.length"]') is True
    assert 'illegal' not in (
        page.locator('[data-testid="field-btn-TLS-content_type"]').get_attribute('class') or ''
    )
    assert 'illegal' in (
        page.locator('[data-testid="field-btn-TLS-length"]').get_attribute('class') or ''
    )

    page.locator('#sendModeSelect').select_option('simulate')
    with page.expect_request(
        lambda request: request.url.endswith('/api/scapy/build-multi')
    ) as build_request:
        page.locator('[data-testid="send-btn"]').click()
    body = build_request.value.post_data_json
    assert body['protocols'] == ['IP', 'TCP', 'TLS']
    assert body['illegal_fields_map']['TLS'] == ['TLS.length']
    assert body['illegal_values_map']['TLS'] == {'TLS.length': '0'}
    assert body['fields']['TLS']['content_type'].startswith('0x16')
    assert body['fields']['TLS']['version'] == '0x0303'
    assert body['fields']['TLS']['length'] == '0'
    assert body['fields']['TLS']['payload'] == '010203'


def test_tls_clienthello_versions_and_common_alerts_send_exact_records(page, app_url):
    """三种 ClientHello 长度自洽，八种 Alert 均按标准七字节 Record 发送。"""
    _open_app(page, app_url)
    tls_templates = page.evaluate("""() => quickTemplates
        .filter(template => template.protocols.at(-1) === 'TLS')
        .map(template => ({id: template.id, name: getQuickTemplateName(template)}))
    """)
    assert len(tls_templates) == 15
    assert len({template['name'] for template in tls_templates}) == 15
    assert 'TLS_HELLO6' not in {template['id'] for template in tls_templates}
    assert 'TLS_ALERT6' not in {template['id'] for template in tls_templates}

    _enable_plain_socket_templates(page)
    _intercept_socket_attacks(page)
    hello_cases = (
        ('TLS_HELLO10', 'TLS-1.0', '0x0301'),
        ('TLS_HELLO11', 'TLS-1.1', '0x0302'),
        ('TLS_HELLO', 'TLS-1.2', '0x0303'),
    )
    for template_id, expected_name, version in hello_cases:
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text() == expected_name
        assert button.get_attribute('data-packet-kind') == 'legal'
        assemble, attack = _send_raw_template(page, template_id)
        assert assemble['illegal_fields'] == []
        assert assemble['fields']['version'] == version
        assert assemble['fields']['length'] == 'auto'

        record = bytes.fromhex(attack['packet_data']['hex'])
        assert record[0] == 0x16
        assert record[1:3] == int(version, 16).to_bytes(2, 'big')
        assert int.from_bytes(record[3:5], 'big') == len(record) - 5
        handshake = record[5:]
        assert handshake[0] == 0x01
        assert int.from_bytes(handshake[1:4], 'big') == len(handshake) - 4

        body = handshake[4:]
        assert body[:2] == int(version, 16).to_bytes(2, 'big')
        assert body[2:34] == bytes(range(32))
        assert body[34] == 0  # 空 Session ID
        offset = 35
        suites_length = int.from_bytes(body[offset:offset + 2], 'big')
        offset += 2
        expected_suites = (
            'c02fc030009c009d002f0035' if version == '0x0303' else '002f0035'
        )
        assert suites_length == len(bytes.fromhex(expected_suites))
        assert body[offset:offset + suites_length] == bytes.fromhex(expected_suites)
        offset += suites_length
        compression_length = body[offset]
        offset += 1
        assert body[offset:offset + compression_length] == b'\x00'
        offset += compression_length
        extensions_length = int.from_bytes(body[offset:offset + 2], 'big')
        offset += 2
        assert extensions_length == len(body) - offset

        extension_types = set()
        while offset < len(body):
            extension_type = body[offset:offset + 2].hex()
            extension_length = int.from_bytes(body[offset + 2:offset + 4], 'big')
            offset += 4
            assert offset + extension_length <= len(body)
            extension_types.add(extension_type)
            offset += extension_length
        assert offset == len(body)
        assert {'000a', '000b'}.issubset(extension_types)
        assert ('000d' in extension_types) is (version == '0x0303')

    alert_cases = (
        ('TLS_ALERT_CLOSE_NOTIFY', 'close_notify', '0100'),
        ('TLS_ALERT_UNEXPECTED_MESSAGE', 'unexpected_message', '020a'),
        ('TLS_ALERT_BAD_RECORD_MAC', 'bad_record_mac', '0214'),
        ('TLS_ALERT_RECORD_OVERFLOW', 'record_overflow', '0216'),
        ('TLS_ALERT_HANDSHAKE_FAILURE', 'handshake_failure', '0228'),
        ('TLS_ALERT_DECODE_ERROR', 'decode_error', '0232'),
        ('TLS_ALERT_PROTOCOL_VERSION', 'protocol_version', '0246'),
        ('TLS_ALERT', 'unsupported_extension', '026e'),
    )
    for template_id, alert_name, payload in alert_cases:
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text() == f'TLS-ALERT_{alert_name}-无字段'
        assert button.get_attribute('data-packet-kind') == 'legal'
        assemble, attack = _send_raw_template(page, template_id)
        assert assemble['illegal_fields'] == []
        assert assemble['fields']['content_type'] == '0x15 (Alert)'
        assert assemble['fields']['version'] == '0x0303'
        assert assemble['fields']['payload'] == payload
        assert attack['packet_data'] == {'hex': f'1503030002{payload}'}


def test_tls_single_field_error_templates_send_controlled_exact_records(page, app_url):
    """四类红色模板只错一个字段，尤其非法 Alert Payload 不再误取合法值。"""
    _open_app(page, app_url)
    _enable_plain_socket_templates(page)
    _intercept_socket_attacks(page)
    cases = (
        (
            'TLS_INVALID', 'TLS-content_type=0xFF', 'TLS.content_type',
            'TLS.content_type', 'ff03030003010203',
            {'content_type': '0xFF (INVALID)', 'version': '0x0303',
             'length': 'auto', 'payload': '010203'},
        ),
        (
            'TLS_INVALID_VERSION', 'TLS-version=0xFFFF', 'TLS.version',
            'TLS.version', '16ffff0003010203',
            {'content_type': '0x16 (Handshake)', 'version': '0xFFFF',
             'length': 'auto', 'payload': '010203'},
        ),
        (
            'TLS_INVALID_LENGTH', 'TLS-length=0', 'TLS.length',
            'TLS.length', '1603030000010203',
            {'content_type': '0x16 (Handshake)', 'version': '0x0303',
             'length': '0', 'payload': '010203'},
        ),
        (
            'TLS_INVALID_ALERT_PAYLOAD', 'TLS-payload=0300', 'Payload.payload',
            'TLS.payload', '15030300020300',
            {'content_type': '0x15 (Alert)', 'version': '0x0303',
             'length': 'auto', 'payload': '0300'},
        ),
    )
    for (
        template_id, expected_name, state_field, backend_field,
        expected_record, expected_fields,
    ) in cases:
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text() == expected_name
        assert button.get_attribute('data-packet-kind') == 'abnormal'
        assemble, attack = _send_raw_template(page, template_id)
        active_fields = page.evaluate(
            "Object.keys(fieldStates).filter(field => fieldStates[field])"
        )
        assert active_fields == [state_field]
        assert assemble['illegal_fields'] == [backend_field]
        for field, expected_value in expected_fields.items():
            assert assemble['fields'][field] == expected_value
        assert attack['packet_data'] == {'hex': expected_record}


def test_tls_alert_quick_template_sends_raw_record_over_plain_tcp_socket(page, app_url):
    """fatal Alert 发送后保持连接并等待车机，而不是由前端主动断开。"""
    _open_app(page, app_url)
    page.locator('#targetIp').fill('172.23.201.224')
    page.locator('#targetPort').fill('443')
    page.locator('#sendModeSelect').select_option('socket')
    page.evaluate("""() => {
        tcpConnId = 'plain-tcp-conn';
        tcpConnectionInfo = {tls_enabled: false};
        tcpConnectionContext = getConnectionContextKey();
        document.getElementById('handshakeBtn').classList.add('connected');
        updateQuickTemplateStates();
    }""")
    page.route('**/api/tcp/attack', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True, 'total_sent': 7, 'connection_alive': True,
            'fatal_alert_sent': True, 'awaiting_peer_close': True,
            'peer_close_observed': False, 'closure': None,
            'message': '发送成功 (7 bytes)',
        },
    ))

    page.locator('[data-testid="template-TLS_ALERT"]').click()
    with page.expect_request('**/api/tcp/attack') as attack_request:
        page.locator('[data-testid="send-btn"]').click()

    body = attack_request.value.post_data_json
    assert body['conn_id'] == 'plain-tcp-conn'
    assert body['packet_data'] == {'hex': '1503030002026e'}
    assert body['mode'] == 'socket'
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-output\"]').value.includes("
        "'等待对端主动断连')"
    )
    log_text = page.locator('[data-testid="log-output"]').input_value()
    assert 'TLS 原始 Record 已发送 - 7 bytes' in log_text
    assert '不执行 TLS 握手或二次加密' in log_text
    assert '当前是一键握手建立的普通 TCP 连接' not in log_text
    assert page.evaluate('tcpConnId') == 'plain-tcp-conn'
    assert 'connected' in page.locator('#handshakeBtn').get_attribute('class')


def test_peer_fin_response_immediately_relocks_ui_without_calling_close(page, app_url):
    """只有后端确认对端 FIN 才撤销主按钮和模板连接状态。"""
    _open_app(page, app_url)
    _enable_plain_socket_templates(page)
    page.evaluate("document.getElementById('handshakeBtn').classList.add('connected')")
    close_requests = []
    page.on('request', lambda request: close_requests.append(request.url)
            if urlparse(request.url).path == '/api/tcp/close' else None)
    page.route('**/api/tcp/attack', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True, 'total_sent': 7, 'connection_alive': False,
            'fatal_alert_sent': True, 'awaiting_peer_close': False,
            'peer_close_observed': True,
            'closure': {
                'reason': '对端已主动关闭连接（收到 FIN）',
                'message': '对端已主动关闭连接（收到 FIN）',
                'close_initiator': 'peer', 'close_signal': 'FIN',
            },
        },
    ))

    page.locator('[data-testid="template-TLS_ALERT"]').click()
    page.locator('[data-testid="send-btn"]').click()
    page.wait_for_function('tcpConnId === null')
    assert 'connected' not in page.locator('#handshakeBtn').get_attribute('class')
    assert not _is_template_enabled(page, 'TLS_ALERT')
    assert '对端已主动关闭连接（收到 FIN）' in page.locator(
        '[data-testid="log-output"]'
    ).input_value()
    assert close_requests == []


def test_close_notify_does_not_enter_fatal_peer_wait(page, app_url):
    _open_app(page, app_url)
    _enable_plain_socket_templates(page)
    page.route('**/api/tcp/attack', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True, 'total_sent': 7, 'connection_alive': True,
            'fatal_alert_sent': False, 'awaiting_peer_close': False,
            'peer_close_observed': False, 'closure': None,
        },
    ))

    page.locator('[data-testid="template-TLS_ALERT_CLOSE_NOTIFY"]').click()
    page.locator('[data-testid="send-btn"]').click()
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-output\"]').value.includes("
        "'TLS 原始 Record 已发送 - 7 bytes')"
    )
    assert page.evaluate('tcpConnId') == 'plain-tls-test-conn'
    assert '等待对端主动断连' not in page.locator(
        '[data-testid="log-output"]'
    ).input_value()


def test_connection_templates_unlock_relock_and_tls_template_preserves_send_controls(
    page, app_url,
):
    _open_app(page, app_url)
    assert not _is_template_enabled(page, 'TLS_HELLO')
    assert not _is_template_enabled(page, 'TCP_URG')
    assert _is_template_enabled(page, 'HTTP_GET')

    state = {'established': True}
    page.route('**/api/tcp/handshake', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True, 'conn_id': 'ui-conn', 'state': 'established',
            'target_ip': '192.168.2.20', 'target_port': 8080,
            'tls_enabled': False,
        },
    ))
    page.route('**/api/tcp/status/ui-conn', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True,
            'status': 'established' if state['established'] else 'closed',
            'state': 'established' if state['established'] else 'closed',
        },
    ))
    page.route('**/api/tcp/close', lambda route: route.fulfill(
        status=200, content_type='application/json', json={'success': True}
    ))
    page.locator('#targetIp').fill('192.168.2.20')
    page.locator('#targetPort').fill('8080')
    page.locator('#sendCount').fill('7')
    page.locator('#sendInterval').fill('333')

    page.locator('#handshakeBtn').click()
    page.wait_for_function("tcpConnId === 'ui-conn'")
    assert _is_template_enabled(page, 'TLS_HELLO')
    assert _is_template_enabled(page, 'TCP_URG')

    send_requests = []
    page.on('request', lambda request: send_requests.append(urlparse(request.url).path))
    page.locator('[data-testid="template-TLS_ALERT"]').click()
    assert page.evaluate('selectedProtocols') == ['IP', 'TCP', 'TLS']
    assert page.locator('#legal-TCP-dstport').input_value() == '443'
    assert page.locator('#legal-TLS-content_type').input_value().startswith('0x15')
    assert page.locator('#legal-Payload-payload').input_value() == '026e'
    assert page.locator('#targetPort').input_value() == '8080'
    assert page.locator('#sendCount').input_value() == '7'
    assert page.locator('#sendInterval').input_value() == '333'
    assert not {'/api/tcp/send', '/api/tcp/attack', '/api/scapy/send'}.intersection(
        send_requests
    )

    page.locator('#targetPort').fill('8081')
    assert page.evaluate('tcpConnId') is None
    assert not _is_template_enabled(page, 'TLS_ALERT')

    page.locator('#targetPort').fill('8080')
    page.locator('#handshakeBtn').click()
    page.wait_for_function("tcpConnId === 'ui-conn'")
    state['established'] = False
    page.wait_for_function(
        "document.querySelector('[data-testid=\"template-TLS_ALERT\"]').disabled",
        timeout=7000,
    )
    assert page.evaluate('tcpConnId') is None

    state['established'] = True
    page.locator('#handshakeBtn').click()
    page.wait_for_function("tcpConnId === 'ui-conn'")
    page.locator('#handshakeBtn').click()
    page.wait_for_function('tcpConnId === null')
    assert not _is_template_enabled(page, 'TLS_ALERT')


def test_adb_interfaces_multiple_addresses_internal_scroll_and_equal_height(page, app_url):
    _open_app(page, app_url)
    page.wait_for_selector('[data-testid="adb-interface-list"]')
    interfaces = [{
        'name': 'eth0.10', 'mac': '02:00:00:00:00:21',
        'ipv4': ['192.168.30.20/24', '192.168.30.21/24'],
    }, {
        'name': 'wlan0', 'mac': 'aa:bb:cc:dd:ee:ff', 'ipv4': [],
    }]
    interfaces.extend({
        'name': f'eth{index}', 'mac': f'02:00:00:00:01:{index:02x}',
        'ipv4': [f'10.0.{index}.2/24'],
    } for index in range(2, 22))
    page.evaluate('(items) => renderAdbInterfaces(items)', interfaces)
    page.evaluate('syncAdbPanelHeight()')

    subinterface = page.locator('[data-interface="eth0.10"]')
    assert subinterface.locator('.adb-interface-address-text').all_inner_texts() == [
        'IPv4 192.168.30.20', 'IPv4 192.168.30.21'
    ]
    assert subinterface.locator('.adb-interface-network-label').all_inner_texts() == [
        '子网掩码', '子网掩码'
    ]
    assert subinterface.locator('.adb-interface-network-value').all_inner_texts() == [
        '255.255.255.0', '255.255.255.0'
    ]
    assert subinterface.locator(
        '.adb-interface-ipv4 + .adb-interface-network'
    ).count() == 2
    assert subinterface.locator(
        '.adb-interface-address .adb-interface-network'
    ).count() == 0
    assert 'MAC 02:00:00:00:00:21' in subinterface.inner_text()
    assert 'IPv4 —' in page.locator('[data-interface="wlan0"]').inner_text()
    dimensions = page.evaluate("""() => {
        syncAdbPanelHeight();
        const list = document.getElementById('adbInterfaceList');
        const adb = document.querySelector('.adb-assist-panel');
        const send = document.querySelector('.middle-area > .panel:nth-child(5)');
        return {
            scrollHeight: list.scrollHeight,
            clientHeight: list.clientHeight,
            overflowY: getComputedStyle(list).overflowY,
            adbHeight: adb.getBoundingClientRect().height,
            sendHeight: send.getBoundingClientRect().height,
        };
    }""")
    assert dimensions['overflowY'] == 'auto'
    assert dimensions['scrollHeight'] > dimensions['clientHeight']
    assert abs(dimensions['adbHeight'] - dimensions['sendHeight']) <= 1

    page.evaluate("updateAdbStatus({connected: false})")
    assert 'ADB 连接后显示' in page.locator('#adbInterfaceList').inner_text()
    assert page.locator('.adb-interface-row').count() == 0


def test_log_copy_order_exact_content_empty_state_and_clipboard_fallback(page, app_url):
    """日志复制不改动原文；Clipboard API 不可用时走页面内复制兜底。"""
    _open_app(page, app_url)
    copy_button = page.locator('[data-testid="log-copy-btn"]')
    assert copy_button.locator('..').locator('button').all_inner_texts() == [
        '复制', '清空', '导出'
    ]
    page.evaluate("""() => {
        window.copiedLogTexts = [];
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {writeText: async text => { window.copiedLogTexts.push(text); }},
        });
    }""")
    log = page.locator('[data-testid="log-output"]')
    original = '[NIC] 已加载 11 个网卡\n[TLS] fatal Alert 已发送\n结束行：①②③\n'
    log.evaluate('(element, value) => { element.value = value; }', original)
    copy_button.click()
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-copy-btn\"]').textContent === '已复制'"
    )
    assert page.evaluate('window.copiedLogTexts') == [original]
    assert log.input_value() == original
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-copy-btn\"]').textContent === '复制'",
        timeout=3000,
    )

    log.evaluate('element => { element.value = ""; }')
    copy_button.click()
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-copy-btn\"]').textContent === '无日志'"
    )
    assert page.evaluate('window.copiedLogTexts') == [original]
    assert log.input_value() == ''
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-copy-btn\"]').textContent === '复制'",
        timeout=3000,
    )

    fallback_text = '兜底复制第一行\n兜底复制第二行\n'
    log.evaluate('(element, value) => { element.value = value; }', fallback_text)
    page.evaluate("""() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {writeText: async () => { throw new Error('Permission denied'); }},
        });
        window.fallbackCopy = null;
        document.execCommand = command => {
            window.fallbackCopy = {
                command,
                text: document.activeElement ? document.activeElement.value : '',
            };
            return command === 'copy';
        };
    }""")
    copy_button.click()
    page.wait_for_function(
        "document.querySelector('[data-testid=\"log-copy-btn\"]').textContent === '已复制'"
    )
    assert page.evaluate('window.fallbackCopy') == {
        'command': 'copy', 'text': fallback_text
    }
    assert log.input_value() == fallback_text
    assert page.locator('.adb-copy-fallback').count() == 0


def test_adb_copy_uses_log_text_style_and_copies_only_ip_on_mobile(page, app_url):
    """ADB 与日志共用无框文字样式，地址和网络信息分行且只复制纯 IP。"""
    page.set_viewport_size({'width': 390, 'height': 844})
    _open_app(page, app_url)
    ipv6 = '240e:123:456:789a:1234:5678:9abc:def0'
    page.evaluate("""({ipv6}) => {
        window.copiedAdbAddresses = [];
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {writeText: async text => { window.copiedAdbAddresses.push(text); }},
        });
        renderAdbInterfaces([{
            name: 'wlan0', mac: 'aa:bb:cc:dd:ee:ff',
            ipv4: ['10.187.233.167/24'], ipv6: [`${ipv6}/64`],
        }, {
            name: 'eth0', mac: '02:00:00:00:00:01', ipv4: [], ipv6: [],
        }]);
    }""", {'ipv6': ipv6})
    row = page.locator('[data-interface="wlan0"]')
    assert row.locator('.adb-interface-address-text').all_inner_texts() == [
        'IPv4 10.187.233.167', f'IPv6 {ipv6}'
    ]
    assert row.locator('.adb-interface-network-label').all_inner_texts() == [
        '子网掩码', '前缀长度'
    ]
    assert row.locator('.adb-interface-network-value').all_inner_texts() == [
        '255.255.255.0', '64'
    ]
    assert row.locator('.adb-interface-ipv4 + .adb-interface-network').count() == 1
    assert row.locator('.adb-interface-ipv6 + .adb-interface-network').count() == 1
    assert row.locator('.adb-interface-address .adb-interface-network').count() == 0
    assert row.locator('.adb-interface-copy').evaluate_all(
        'buttons => buttons.map(button => button.dataset.copyAddress)'
    ) == ['10.187.233.167', ipv6]
    assert page.locator('[data-interface="eth0"] .adb-interface-copy').count() == 0

    styles = page.evaluate("""() => {
        const properties = [
            'borderTopStyle', 'borderTopWidth', 'backgroundColor', 'color',
            'fontFamily', 'fontSize', 'fontWeight', 'lineHeight', 'padding',
        ];
        const read = element => Object.fromEntries(properties.map(
            property => [property, getComputedStyle(element)[property]]
        ));
        return {
            log: read(document.querySelector('[data-testid="log-clear-btn"]')),
            adb: read(document.querySelector('.adb-interface-copy')),
        };
    }""")
    assert styles['adb'] == styles['log']
    assert styles['adb']['borderTopStyle'] == 'none'
    assert styles['adb']['borderTopWidth'] == '0px'
    assert styles['adb']['backgroundColor'] == 'rgba(0, 0, 0, 0)'

    layout = page.evaluate("""() => {
        const text = document.querySelectorAll('.adb-interface-address-text')[1];
        const range = document.createRange();
        range.selectNodeContents(text);
        const list = document.getElementById('adbInterfaceList');
        return {
            ipv6Lines: range.getClientRects().length,
            listWidth: list.clientWidth,
            listScrollWidth: list.scrollWidth,
            pageWidth: document.documentElement.clientWidth,
            pageScrollWidth: document.documentElement.scrollWidth,
            copyHeights: [...document.querySelectorAll(
                '.adb-interface-copy, [data-testid="log-copy-btn"]'
            )].map(button => button.getBoundingClientRect().height),
        };
    }""")
    assert layout['ipv6Lines'] > 1
    assert layout['listScrollWidth'] <= layout['listWidth']
    assert layout['pageScrollWidth'] <= layout['pageWidth']
    assert all(height >= 44 for height in layout['copyHeights'])

    copy_buttons = row.locator('.adb-interface-copy')
    copy_buttons.nth(0).click()
    copy_buttons.nth(1).click()
    page.wait_for_function('window.copiedAdbAddresses.length === 2')
    assert page.evaluate('window.copiedAdbAddresses') == ['10.187.233.167', ipv6]
