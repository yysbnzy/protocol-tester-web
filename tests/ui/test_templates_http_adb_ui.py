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
        "document.querySelectorAll('.quick-template-btn').length === 11"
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
    assert '已装载模板：HTTP GET' in log_text
    assert '[发送] ✓' not in log_text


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
