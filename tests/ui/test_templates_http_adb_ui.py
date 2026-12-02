# -*- coding: utf-8 -*-
"""快捷模板、HTTP 分层、连接失效及 ADB 接口列表的浏览器回归。"""

from urllib.parse import urlparse

SEND_PATHS = {
    '/api/scapy/send', '/api/tcp/send', '/api/tcp/attack',
    '/api/tcp/handshake', '/api/udp/send', '/api/icmp/send',
}


def _open_app(page, app_url):
    page.goto(app_url)
    page.wait_for_selector('[data-testid="quick-template-bar"]')
    page.wait_for_function(
        "typeof loadQuickTemplate === 'function' && "
        "document.querySelectorAll('.quick-template-btn').length === 13"
    )


def _is_template_enabled(page, template_id):
    return page.locator(f'[data-testid="template-{template_id}"]').is_enabled()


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
    for template_id in (
        'HTTP_INVALID', 'TLS_INVALID', 'TCP_URG_OVERFLOW',
        'TCP_URG_FFFF', 'TCP_URG_UNSET',
    ):
        button = page.locator(f'[data-testid="template-{template_id}"]')
        assert button.inner_text().endswith((
            '-start_line', '-content_type', '-urgent_pointer'
        ))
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
    assert button.inner_text() == 'TLS-content_type'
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


def test_tls_alert_quick_template_sends_raw_record_over_plain_tcp_socket(page, app_url):
    """TLS ALERT 复用普通 TCP 连接，完整发送七字节 Record，不再误走 TLS 应用数据分支。"""
    _open_app(page, app_url)
    page.locator('#targetIp').fill('172.23.201.224')
    page.locator('#targetPort').fill('443')
    page.locator('#sendModeSelect').select_option('socket')
    page.evaluate("""() => {
        tcpConnId = 'plain-tcp-conn';
        tcpConnectionInfo = {tls_enabled: false};
        tcpConnectionContext = getConnectionContextKey();
        updateQuickTemplateStates();
    }""")
    page.route('**/api/tcp/attack', lambda route: route.fulfill(
        status=200,
        content_type='application/json',
        json={
            'success': True, 'total_sent': 7, 'connection_alive': True,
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
        "'TLS 原始 Record 已发送 - 7 bytes')"
    )
    log_text = page.locator('[data-testid="log-output"]').input_value()
    assert '不执行 TLS 握手或二次加密' in log_text
    assert '当前是一键握手建立的普通 TCP 连接' not in log_text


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
    assert subinterface.locator('.adb-interface-address').all_inner_texts() == [
        'IPv4 192.168.30.20/24', 'IPv4 192.168.30.21/24'
    ]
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
