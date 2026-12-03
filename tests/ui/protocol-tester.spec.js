const { test, expect } = require('@playwright/test');

test.describe('Protocol Tester Web UI', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/', { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="nic-select"]', { timeout: 10000 });
  });

  // 1. 页面加载
  test('page loads with correct title', async ({ page }) => {
    await expect(page).toHaveTitle(/协议字段测试工具/);
    await expect(page.locator('[data-testid="nic-select"]')).toBeVisible();
    await expect(page.locator('[data-testid="send-mode-select"]')).toBeVisible();
  });

  // 2. 网卡信息
  test('nic info is loaded', async ({ page }) => {
    await expect(page.locator('[data-testid="nic-info"]')).toBeVisible();
    await expect(page.locator('[data-testid="nic-info"]')).not.toHaveText('正在加载网卡信息...');
  });

  // 3. 发送模式切换
  test('send mode can be changed', async ({ page }) => {
    const select = page.locator('[data-testid="send-mode-select"]');
    await select.selectOption('simulate');
    await expect(select).toHaveValue('simulate');
    await select.selectOption('raw');
    await expect(select).toHaveValue('raw');
    await select.selectOption('socket');
    await expect(select).toHaveValue('socket');
  });

  // 4. ARP协议切换
  test('ARP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-ARP"]');
    await expect(page.locator('[data-testid="protocol-btn-ARP"]')).toHaveClass(/active/);
  });

  // 5. TCP协议切换
  test('TCP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-TCP"]');
    await expect(page.locator('[data-testid="protocol-btn-TCP"]')).toHaveClass(/active/);
  });

  // 6. UDP协议切换
  test('UDP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-UDP"]');
    await expect(page.locator('[data-testid="protocol-btn-UDP"]')).toHaveClass(/active/);
  });

  // 7. IP协议切换
  test('IP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-IP"]');
    await expect(page.locator('[data-testid="protocol-btn-IP"]')).toHaveClass(/active/);
  });

  // 8. ICMP协议切换
  test('ICMP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-ICMP"]');
    await expect(page.locator('[data-testid="protocol-btn-ICMP"]')).toHaveClass(/active/);
  });

  // 9. SOMEIP协议切换
  test('SOMEIP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-SOMEIP"]');
    await expect(page.locator('[data-testid="protocol-btn-SOMEIP"]')).toHaveClass(/active/);
  });

  // 10. DOIP协议切换
  test('DOIP protocol selection', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-DOIP"]');
    await expect(page.locator('[data-testid="protocol-btn-DOIP"]')).toHaveClass(/active/);
  });

  // 11. 字段按钮显示
  test('field buttons appear for selected protocol', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-TCP"]');
    await expect(page.locator('[data-testid="field-btn-TCP-srcport"]')).toBeVisible();
    await expect(page.locator('[data-testid="field-btn-TCP-dstport"]')).toBeVisible();
  });

  // 12. 合法值输入
  test('legal values input', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-ARP"]');
    const input = page.locator('[data-testid="input-legal-ARP-opcode"]');
    await input.fill('2054');
    await expect(input).toHaveValue('2054');
  });

  // 13. 非法值输入
  test('illegal values input', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-ARP"]');
    const input = page.locator('[data-testid="input-illegal-ARP-opcode"]');
    await input.fill('INVALID');
    await expect(input).toHaveValue('INVALID');
  });

  // 14. 目标IP输入
  test('target IP input', async ({ page }) => {
    const input = page.locator('[data-testid="target-ip"]');
    await input.fill('192.168.1.100');
    await expect(input).toHaveValue('192.168.1.100');
  });

  // 15. 目标端口输入
  test('target port input', async ({ page }) => {
    const input = page.locator('[data-testid="target-port"]');
    await input.fill('8080');
    await expect(input).toHaveValue('8080');
  });

  // 16. 发送次数输入
  test('send count input', async ({ page }) => {
    const input = page.locator('[data-testid="send-count"]');
    await input.fill('10');
    await expect(input).toHaveValue('10');
  });

  // 17. 发送间隔输入
  test('send interval input', async ({ page }) => {
    const input = page.locator('[data-testid="send-interval"]');
    await input.fill('500');
    await expect(input).toHaveValue('500');
  });

  // 18. 一键握手按钮
  test('handshake button exists', async ({ page }) => {
    await expect(page.locator('[data-testid="handshake-btn"]')).toBeVisible();
    await expect(page.locator('[data-testid="handshake-btn"]')).toBeEnabled();
  });

  // 19. 发送报文按钮
  test('send button exists', async ({ page }) => {
    await expect(page.locator('[data-testid="send-btn"]')).toBeVisible();
    await expect(page.locator('[data-testid="send-btn"]')).toBeEnabled();
  });

  // 20. 日志操作按钮
  test('log buttons exist in copy, clear and export order', async ({ page }) => {
    const actions = page.locator('[data-testid="log-copy-btn"]').locator('..');
    await expect(actions.locator('button')).toHaveText(['复制', '清空', '导出']);
    await expect(page.locator('[data-testid="log-copy-btn"]')).toBeVisible();
    await expect(page.locator('[data-testid="log-clear-btn"]')).toBeVisible();
    await expect(page.locator('[data-testid="log-export-btn"]')).toBeVisible();
  });

  // 21. TLS 自动选择 IPv4/TCP，并显示 Record 字段
  test('TLS protocol selects TCP and shows record fields', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-TLS"]');
    await expect(page.locator('[data-testid="protocol-btn-TLS"]')).toHaveClass(/active/);
    await expect(page.locator('[data-testid="protocol-btn-IP"]')).toHaveClass(/active/);
    await expect(page.locator('[data-testid="protocol-btn-TCP"]')).toHaveClass(/active/);
    await expect(page.locator('[data-testid="protocol-btn-UDP"]')).not.toHaveClass(/active/);
    await expect(page.locator('[data-testid="protocol-btn-ARP"]')).not.toHaveClass(/active/);
    await expect(page.locator('[data-testid="field-btn-TLS-content_type"]')).toBeVisible();
    await expect(page.locator('[data-testid="field-btn-TLS-version"]')).toBeVisible();
    await expect(page.locator('[data-testid="field-btn-TLS-length"]')).toBeVisible();
    await expect(page.locator('[data-testid="field-btn-Payload-payload"]')).toBeVisible();
    await expect(page.locator('[data-testid="input-legal-TLS-content_type"]')).toHaveValue('0x16 (Handshake)');
    await expect(page.locator('[data-testid="target-port"]')).toHaveValue('443');
  });

  // 22. TLS simulate 构建完整 IP/TCP/Record，长度按 Payload 自动计算
  test('TLS simulate builds record with automatic length', async ({ page }) => {
    await page.click('[data-testid="protocol-btn-TLS"]');
    await page.locator('[data-testid="input-legal-Payload-payload"]').fill('01020304');
    await page.locator('[data-testid="send-mode-select"]').selectOption('simulate');
    const responsePromise = page.waitForResponse(response =>
      response.url().includes('/api/scapy/build-multi') && response.request().method() === 'POST'
    );
    await page.click('[data-testid="send-btn"]');
    const response = await responsePromise;
    const body = await response.json();
    expect(body.success).toBeTruthy();
    expect(body.packet_hex.endsWith('160303000401020304')).toBeTruthy();
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/仅完成组装，未实际发送/);
  });

  // 23. TLS Socket 直连执行真实 TLS，并只发送应用 Payload（浏览器请求拦截）
  test('TLS socket sends application payload with TLS enabled', async ({ page }) => {
    let socketRequest;
    let recordAssemblyCalled = false;
    await page.route('**/api/assemble', async route => {
      recordAssemblyCalled = true;
      await route.abort();
    });
    await page.route('**/api/tcp/send', async route => {
      socketRequest = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          success: true,
          total_sent: 4,
          tls_enabled: true,
          tls_version: 'TLSv1.3',
          cipher_suite: 'TLS_AES_256_GCM_SHA384',
          message: '浏览器拦截测试',
        }),
      });
    });
    await page.click('[data-testid="protocol-btn-TLS"]');
    await page.locator('[data-testid="input-legal-Payload-payload"]').fill('01020304');
    await page.locator('[data-testid="send-mode-select"]').selectOption('socket');
    await page.click('[data-testid="send-btn"]');
    await expect.poll(() => socketRequest).toBeTruthy();
    expect(socketRequest.use_tls).toBeTruthy();
    expect(socketRequest.verify_tls).toBeFalsy();
    expect(socketRequest.packet_data).toEqual({ payload: '01020304' });
    expect(recordAssemblyCalled).toBeFalsy();
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/TLS 应用数据已加密发送/);
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/TLSv1.3 \/ TLS_AES_256_GCM_SHA384/);
  });

  // 24. 一键握手传递 TLS 参数、展示协商结果，持久连接发送应用 Payload
  test('TLS handshake shows negotiated security and reuses TLS connection', async ({ page }) => {
    let handshakeRequest;
    let attackRequest;
    await page.route('**/api/tcp/handshake', async route => {
      handshakeRequest = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          success: true,
          conn_id: 'tls00001',
          state: 'ESTABLISHED',
          tls_enabled: true,
          tls_version: 'TLSv1.2',
          cipher_suite: 'ECDHE-RSA-AES256-GCM-SHA384',
          certificate_verified: false,
          message: 'TLS 握手成功',
        }),
      });
    });
    await page.route('**/api/tcp/attack', async route => {
      attackRequest = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true, total_sent: 4, connection_alive: true }),
      });
    });
    await page.click('[data-testid="protocol-btn-TLS"]');
    await page.locator('[data-testid="send-mode-select"]').selectOption('socket');
    await page.click('[data-testid="handshake-btn"]');
    await expect.poll(() => handshakeRequest).toBeTruthy();
    expect(handshakeRequest.use_tls).toBeTruthy();
    expect(handshakeRequest.verify_tls).toBeFalsy();
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/TLSv1.2 \/ ECDHE-RSA-AES256-GCM-SHA384/);
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/未启用（台架自签名兼容模式）/);

    await page.locator('[data-testid="input-legal-Payload-payload"]').fill('A1B2C3D4');
    await page.click('[data-testid="send-btn"]');
    await expect.poll(() => attackRequest).toBeTruthy();
    expect(attackRequest.conn_id).toBe('tls00001');
    expect(attackRequest.packet_data).toEqual({ payload: 'A1B2C3D4' });
  });

  // 25. HTTP-无字段模板只装载四区，发送控制参数保持不变且没有发送/握手请求
  test('HTTP template loads fields without sending or changing send controls', async ({ page }) => {
    await page.waitForSelector('[data-testid="template-HTTP_GET"]');
    await page.locator('[data-testid="target-ip"]').fill('192.168.2.20');
    await page.locator('[data-testid="target-port"]').fill('8080');
    await page.locator('[data-testid="send-count"]').fill('7');
    await page.locator('[data-testid="send-interval"]').fill('333');
    await page.locator('[data-testid="send-mode-select"]').selectOption('simulate');
    const before = await page.evaluate(() => ({
      ip: targetIp.value,
      port: targetPort.value,
      nic: nicSelect.value,
      count: sendCount.value,
      interval: sendInterval.value,
      mode: sendModeSelect.value,
    }));
    const requests = [];
    page.on('request', request => requests.push(new URL(request.url()).pathname));
    await page.locator('[data-testid="template-HTTP_GET"]').click();

    expect(await page.evaluate(() => selectedProtocols)).toEqual(['IP', 'TCP', 'HTTP']);
    await expect(page.locator('[data-testid="input-legal-HTTP-method"]')).toHaveValue('GET');
    await expect(page.locator('[data-testid="input-legal-HTTP-uri"]')).toHaveValue('/');
    await expect(page.locator('[data-testid="input-legal-HTTP-content_length"]')).toHaveValue('auto');
    expect(await page.evaluate(() => ({
      ip: targetIp.value,
      port: targetPort.value,
      nic: nicSelect.value,
      count: sendCount.value,
      interval: sendInterval.value,
      mode: sendModeSelect.value,
    }))).toEqual(before);
    expect(requests.filter(path => [
      '/api/scapy/send', '/api/tcp/send', '/api/tcp/attack', '/api/tcp/handshake',
    ].includes(path))).toEqual([]);
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/已装载模板：HTTP-无字段.*未发送/);
  });

  // 26. 握手解锁 TLS-1.2，显式模拟发送后还原参考 Record，不重复添加 Record 头
  test('TLS legal template rebuilds exact reference record after explicit simulate send', async ({ page }) => {
    await page.route('**/api/tcp/handshake', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true, conn_id: 'template-conn', state: 'established', tls_enabled: false,
      }),
    }));
    await page.route('**/api/tcp/status/template-conn', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ success: true, state: 'established' }),
    }));
    const helloButton = page.locator('[data-testid="template-TLS_HELLO"]');
    await expect(helloButton).toHaveText('TLS-1.2');
    await expect(helloButton).toBeDisabled();
    await page.locator('[data-testid="target-port"]').fill('8443');
    await page.locator('[data-testid="send-mode-select"]').selectOption('simulate');
    await page.locator('[data-testid="handshake-btn"]').click();
    await expect(helloButton).toBeEnabled();

    const expectedRecord = await page.evaluate(() => {
      const payloadLength = TLS_HELLO_HEX.length / 2;
      return `160303${payloadLength.toString(16).padStart(4, '0')}${TLS_HELLO_HEX}`;
    });
    await helloButton.click();
    await expect(page.locator('[data-testid="target-port"]')).toHaveValue('8443');
    await expect(page.locator('[data-testid="input-legal-TCP-dstport"]')).toHaveValue('443');
    await expect(page.locator('[data-testid="field-btn-TLS-length"]')).not.toHaveClass(/selected/);
    const responsePromise = page.waitForResponse(response =>
      response.url().includes('/api/scapy/build-multi') && response.request().method() === 'POST'
    );
    await page.locator('[data-testid="send-btn"]').click();
    const body = await (await responsePromise).json();
    expect(body.success).toBeTruthy();
    expect(body.packet_hex.endsWith(expectedRecord)).toBeTruthy();
    expect(body.packet_hex.endsWith(expectedRecord + expectedRecord)).toBeFalsy();
  });

  // 27. 目标参数变化和后端连接关闭都会撤销握手并重新置灰
  test('connection templates relock after target change and backend disconnect', async ({ page }) => {
    let established = true;
    await page.route('**/api/tcp/handshake', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true, conn_id: 'gate-conn', state: 'established', tls_enabled: false,
      }),
    }));
    await page.route('**/api/tcp/status/gate-conn', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true,
        state: established ? 'established' : 'closed',
        reason: established ? undefined : '对端已关闭连接',
      }),
    }));
    const urgent = page.locator('[data-testid="template-TCP_URG_FFFF"]');
    await expect(urgent).toBeDisabled();
    await page.locator('[data-testid="handshake-btn"]').click();
    await expect(urgent).toBeEnabled();
    await urgent.click();
    await expect(page.locator('[data-testid="input-illegal-TCP-urgent_pointer"]')).toHaveValue('0xFFFF');
    await expect(page.locator('[data-testid="field-btn-TCP-urgent_pointer"]')).toHaveClass(/selected/);

    await page.locator('[data-testid="target-ip"]').fill('192.168.2.21');
    await expect(urgent).toBeDisabled();
    expect(await page.evaluate(() => tcpConnId)).toBeNull();
    await page.locator('[data-testid="handshake-btn"]').click();
    await expect(urgent).toBeEnabled();
    established = false;
    await expect(urgent).toBeDisabled({ timeout: 7000 });
    expect(await page.evaluate(() => tcpConnId)).toBeNull();
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(
      /连接状态已失效：对端已关闭连接，请重新一键握手/
    );
  });

  // 28. HTTPS Socket 走 HTTP 组包与 TLS Socket 应用数据路径（浏览器请求拦截，不是真实设备）
  test('HTTPS socket assembles HTTP then requests TLS application-data send', async ({ page }) => {
    let assembleRequest;
    let socketRequest;
    let rawBuildCalled = false;
    await page.route('**/api/assemble', async route => {
      assembleRequest = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true, packet_hex: '474554202f20485454502f312e310d0a0d0a' }),
      });
    });
    await page.route('**/api/tcp/send', async route => {
      socketRequest = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          success: true, total_sent: 18, tls_enabled: true, tls_version: 'TLSv1.2',
          cipher_suite: 'TEST-CIPHER', message: '浏览器拦截测试',
        }),
      });
    });
    await page.route('**/api/scapy/build-multi', async route => {
      rawBuildCalled = true;
      await route.abort();
    });
    await page.locator('[data-testid="template-HTTP_GET"]').click();
    await page.locator('[data-testid="protocol-btn-TLS"]').click();
    await page.locator('[data-testid="send-mode-select"]').selectOption('socket');
    await page.locator('[data-testid="send-btn"]').click();

    await expect.poll(() => socketRequest).toBeTruthy();
    expect(assembleRequest.protocol).toBe('HTTP');
    expect(assembleRequest.fields.method).toBe('GET');
    expect(socketRequest.use_tls).toBeTruthy();
    expect(socketRequest.packet_data).toEqual({ hex: '474554202f20485454502f312e310d0a0d0a' });
    expect(rawBuildCalled).toBeFalsy();
    await expect(page.locator('[data-testid="log-output"]')).toHaveValue(/HTTPS 应用数据已发送/);
  });

  // 29. ADB 多接口、多 IPv4、无地址占位及内部滚动
  test('ADB interface list renders addresses and scrolls inside equal-height panel', async ({ page }) => {
    const interfaces = [
      { name: 'eth0.10', mac: '02:00:00:00:00:21', ipv4: ['192.168.30.20/24', '192.168.30.21/24'] },
      { name: 'wlan0', mac: 'aa:bb:cc:dd:ee:ff', ipv4: [] },
      ...Array.from({ length: 20 }, (_, index) => ({
        name: `eth${index + 2}`,
        mac: `02:00:00:00:01:${(index + 2).toString(16).padStart(2, '0')}`,
        ipv4: [`10.0.${index + 2}.2/24`],
      })),
    ];
    await page.evaluate(items => {
      renderAdbInterfaces(items);
      syncAdbPanelHeight();
    }, interfaces);
    await expect(page.locator('[data-interface="eth0.10"] .adb-interface-address-text')).toHaveText([
      'IPv4 192.168.30.20', 'IPv4 192.168.30.21',
    ]);
    await expect(page.locator('[data-interface="eth0.10"] .adb-interface-network-label')).toHaveText([
      '子网掩码', '子网掩码',
    ]);
    await expect(page.locator('[data-interface="eth0.10"] .adb-interface-network-value')).toHaveText([
      '255.255.255.0', '255.255.255.0',
    ]);
    await expect(page.locator('[data-interface="eth0.10"] .adb-interface-address .adb-interface-network')).toHaveCount(0);
    await expect(page.locator('[data-interface="wlan0"]')).toContainText('IPv4 —');
    const dimensions = await page.evaluate(() => {
      syncAdbPanelHeight();
      const list = document.getElementById('adbInterfaceList');
      return {
        overflowY: getComputedStyle(list).overflowY,
        scrollHeight: list.scrollHeight,
        clientHeight: list.clientHeight,
        adbHeight: document.querySelector('.adb-assist-panel').getBoundingClientRect().height,
        sendHeight: document.querySelector('.middle-area > .panel:nth-child(5)').getBoundingClientRect().height,
      };
    });
    expect(dimensions.overflowY).toBe('auto');
    expect(dimensions.scrollHeight).toBeGreaterThan(dimensions.clientHeight);
    expect(Math.abs(dimensions.adbHeight - dimensions.sendHeight)).toBeLessThanOrEqual(1);
  });

  test('ADB IPv6 addresses wrap and copy without narrow-screen overflow', async ({ page }) => {
    const address = '240e:123:456:789a:1234:5678:9abc:def0/64';
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(value => {
      window.copiedAdbAddress = '';
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: async text => { window.copiedAdbAddress = text; },
        },
      });
      renderAdbInterfaces([{
        name: 'wlan0',
        mac: 'aa:bb:cc:dd:ee:ff',
        ipv4: ['10.187.233.167/24'],
        ipv6: [value, 'fe80::a8bb:ccff:fedd:eeff/64'],
      }]);
    }, address);

    const row = page.locator('[data-interface="wlan0"]');
    const firstAddress = row.locator('.adb-interface-address-text').first();
    const copyButton = row.locator('.adb-interface-copy').first();
    await expect(firstAddress).toHaveText('IPv4 10.187.233.167');
    await expect(row.locator('.adb-interface-network-label').first()).toHaveText('子网掩码');
    await expect(row.locator('.adb-interface-network-value').first()).toHaveText('255.255.255.0');
    await expect(row.locator('.adb-interface-address-text').nth(1)).toHaveText(`IPv6 ${address.split('/')[0]}`);
    await expect(row.locator('.adb-interface-network-label').nth(1)).toHaveText('前缀长度');
    await expect(row.locator('.adb-interface-network-value').nth(1)).toHaveText('64');
    await expect(row.locator('.adb-interface-address .adb-interface-network')).toHaveCount(0);
    await expect(copyButton).toHaveText('复制');

    const beforeCopy = await row.evaluate(element => {
      const text = element.querySelectorAll('.adb-interface-address-text')[1];
      const range = document.createRange();
      range.selectNodeContents(text);
      const list = document.getElementById('adbInterfaceList');
      const button = element.querySelector('.adb-interface-copy');
      return {
        addressLines: range.getClientRects().length,
        rowWidth: element.clientWidth,
        rowScrollWidth: element.scrollWidth,
        listWidth: list.clientWidth,
        listScrollWidth: list.scrollWidth,
        copyHeight: button.getBoundingClientRect().height,
        whiteSpace: getComputedStyle(text).whiteSpace,
      };
    });
    expect(beforeCopy.addressLines).toBeGreaterThan(1);
    expect(beforeCopy.rowScrollWidth).toBeLessThanOrEqual(beforeCopy.rowWidth);
    expect(beforeCopy.listScrollWidth).toBeLessThanOrEqual(beforeCopy.listWidth);
    expect(beforeCopy.copyHeight).toBeGreaterThanOrEqual(44);
    expect(beforeCopy.whiteSpace).toBe('normal');

    await row.locator('.adb-interface-copy').nth(1).click();
    await expect(row.locator('.adb-interface-copy').nth(1)).toHaveText('已复制');
    expect(await page.evaluate(() => window.copiedAdbAddress)).toBe(address.split('/')[0]);
    await expect(row.locator('.adb-interface-copy').nth(1)).toHaveText('复制', { timeout: 3000 });
  });
});
