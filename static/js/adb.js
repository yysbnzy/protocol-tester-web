/* ADB 连接、配对、辅助监听面板及弹窗。 */
let adbCurrentMethod = 'wired';
let adbInventory = { devices: [], pairable: [], connectable: [] };
let adbResultTimer = null;
let adbConnecting = false;

const adbMethodNames = {
    wired: '有线连接',
    wireless: '无线连接（5555）',
    wireless_pair: '无线配对连接',
};

async function adbRequest(url, options = {}) {
    const response = await fetch(url, options);
    const result = await response.json();
    if (!response.ok && !result.events) {
        throw new Error(result.message || `请求失败 (${response.status})`);
    }
    return result;
}

function clearAdbInterfaces(message = 'ADB 连接后显示 wlan*／eth* 接口') {
    const list = document.getElementById('adbInterfaceList');
    if (!list) return;
    list.replaceChildren();
    const empty = document.createElement('div');
    empty.className = 'adb-interface-empty';
    empty.textContent = message;
    list.appendChild(empty);
}

async function copyAdbInterfaceAddress(address, button) {
    clearTimeout(button._copyResetTimer);
    try {
        await copyTextToClipboard(address);
        button.textContent = '已复制';
        if (typeof showToast === 'function') showToast(`已复制地址：${address}`, 1800);
    } catch (error) {
        button.textContent = '复制失败';
        if (typeof showToast === 'function') showToast(`地址复制失败：${error.message}`, 2500);
    } finally {
        button._copyResetTimer = setTimeout(() => {
            button.textContent = '复制';
        }, 1600);
    }
}

function splitAdbInterfaceAddress(address, family) {
    const separator = address.lastIndexOf('/');
    if (separator < 0) return { ip: address, network: '' };
    const ip = address.slice(0, separator);
    const prefixText = address.slice(separator + 1);
    const prefix = Number(prefixText);
    if (!/^\d+$/.test(prefixText) || !Number.isInteger(prefix)) {
        return { ip: address, network: '' };
    }
    let network = `前缀长度 ${prefix}`;
    if (family === 'IPv4' && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
        const octets = [24, 16, 8, 0].map(shift => (mask >>> shift) & 0xff);
        network = `子网掩码 ${octets.join('.')}`;
    }
    return { ip, network };
}

function renderAdbInterfaces(interfaces = [], error = '') {
    const list = document.getElementById('adbInterfaceList');
    if (!list) return;
    list.replaceChildren();
    if (error) {
        const errorRow = document.createElement('div');
        errorRow.className = 'adb-interface-error';
        errorRow.textContent = error;
        list.appendChild(errorRow);
    }
    if (!interfaces.length) {
        if (!error) clearAdbInterfaces('未发现 wlan*／eth* 接口');
        return;
    }
    interfaces.forEach(item => {
        const row = document.createElement('div');
        row.className = 'adb-interface-row';
        row.dataset.interface = item.name;
        const name = document.createElement('div');
        name.className = 'adb-interface-name';
        name.textContent = item.name;
        const mac = document.createElement('div');
        mac.className = 'adb-interface-mac';
        mac.textContent = `MAC ${item.mac || '—'}`;
        row.append(name, mac);

        const addresses = [
            ...(item.ipv4 || []).map(address => ({ family: 'IPv4', address })),
            ...(item.ipv6 || []).map(address => ({ family: 'IPv6', address })),
        ];
        if (!addresses.length) addresses.push({ family: 'IPv4', address: '—' });
        addresses.forEach(({ family, address }) => {
            const { ip, network } = splitAdbInterfaceAddress(address, family);
            const line = document.createElement('div');
            line.className = `adb-interface-address adb-interface-${family.toLowerCase()}`;
            const text = document.createElement('span');
            text.className = 'adb-interface-address-text';
            text.textContent = `${family} ${ip}`;
            line.appendChild(text);
            if (address !== '—') {
                const copyButton = document.createElement('button');
                copyButton.type = 'button';
                copyButton.className = 'adb-interface-copy mini-btn text-action-btn';
                copyButton.textContent = '复制';
                copyButton.dataset.copyAddress = ip;
                copyButton.setAttribute(
                    'aria-label', `复制 ${item.name} 的 ${family} 地址 ${ip}`
                );
                copyButton.addEventListener('click', () => {
                    copyAdbInterfaceAddress(ip, copyButton);
                });
                line.appendChild(copyButton);
            }
            row.appendChild(line);
            if (network) {
                const separator = network.indexOf(' ');
                const networkLine = document.createElement('div');
                networkLine.className = 'adb-interface-network';
                networkLine.dataset.family = family.toLowerCase();
                networkLine.dataset.prefix = address.slice(address.lastIndexOf('/') + 1);
                const networkLabel = document.createElement('span');
                networkLabel.className = 'adb-interface-network-label';
                networkLabel.textContent = network.slice(0, separator);
                const networkValue = document.createElement('span');
                networkValue.className = 'adb-interface-network-value';
                networkValue.textContent = network.slice(separator + 1);
                networkLine.append(networkLabel, networkValue);
                row.appendChild(networkLine);
            }
        });
        list.appendChild(row);
    });
    requestAnimationFrame(syncAdbPanelHeight);
}

function syncAdbPanelHeight() {
    const sendPanel = document.querySelector('.middle-area > .panel:nth-child(5)');
    const adbPanel = document.querySelector('.adb-assist-panel');
    if (!sendPanel || !adbPanel) return;
    if (window.matchMedia('(max-width: 640px)').matches) {
        // 手机端两块面板按内容排列，不再复制发送面板的整块高度。
        adbPanel.style.height = 'auto';
        return;
    }
    adbPanel.style.height = `${sendPanel.getBoundingClientRect().height}px`;
}

function updateAdbStatus(status = {}) {
    const connected = Boolean(status.connected);
    const listening = Boolean(status.listener_active);
    const button = document.getElementById('adbConnectionBtn');
    button.textContent = connected ? 'ADB已连接' : 'ADB未连接';
    button.classList.toggle('connected', connected);
    button.classList.toggle('disconnected', !connected);
    document.getElementById('adbStatusText').textContent = connected ? '已连接' : '未连接';
    document.getElementById('adbMethodText').textContent = connected
        ? (adbMethodNames[status.connection_type] || status.connection_type || '—') : '—';

    let target = '—';
    if (status.target_ip && status.adb_port) {
        target = `${status.target_ip}:${status.adb_port}`;
    } else if (status.serial) {
        target = status.serial;
    }
    document.getElementById('adbTargetText').textContent = target;
    const listener = document.getElementById('adbListenerText');
    listener.textContent = listening ? `监听中（${status.listener_port}）` : '未监听';
    listener.classList.toggle('listening', listening);
    if (!connected) clearAdbInterfaces();
    requestAnimationFrame(syncAdbPanelHeight);
}

async function refreshAdbStatus() {
    try {
        const result = await adbRequest('/api/adb/status');
        updateAdbStatus(result.status || {});
        if (result.status?.connected) {
            renderAdbInterfaces(result.interfaces || [], result.interface_error || '');
        }
    } catch (error) {
        updateAdbStatus({});
    }
}

function setAdbDialogState(text, state = 'idle') {
    const element = document.getElementById('adbDialogState');
    if (!element) return;
    element.textContent = text;
    element.dataset.state = state;
}

function openAdbDialog() {
    const targetIp = document.getElementById('targetIp').value.trim();
    const targetPort = document.getElementById('targetPort').value;
    document.getElementById('adbListenerTarget').textContent = `${targetIp}:${targetPort}`;
    if (targetIp) {
        document.getElementById('adbWirelessIp').value = targetIp;
        if (!document.getElementById('adbPairIp').value) {
            document.getElementById('adbPairIp').value = targetIp;
        }
    }
    document.getElementById('adbDialogEvents').textContent = '';
    setAdbDialogState('待连接');
    document.getElementById('adbConnectionModal').style.display = 'flex';
    refreshAdbDevices();
    document.querySelector('#adbConnectionModal .modal-close').focus();
}

function closeAdbDialog() {
    const modal = document.getElementById('adbConnectionModal');
    if (!adbConnecting && modal.style.display !== 'none') {
        modal.style.display = 'none';
        document.getElementById('adbConnectionBtn').focus();
    }
}

function selectAdbMethod(method) {
    adbCurrentMethod = method;
    document.querySelectorAll('[data-adb-method]').forEach(button => {
        const active = button.dataset.adbMethod === method;
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
        button.tabIndex = active ? 0 : -1;
    });
    document.querySelectorAll('[data-adb-panel]').forEach(panel => {
        panel.hidden = panel.dataset.adbPanel !== method;
    });
}

function fillAdbPairDevice() {
    const select = document.getElementById('adbPairableDevice');
    const option = select.selectedOptions[0];
    if (!option || !option.dataset.ip) return;
    document.getElementById('adbPairIp').value = option.dataset.ip;
    document.getElementById('adbPairPort').value = option.dataset.port;
    const connectable = adbInventory.connectable.find(item => item.target_ip === option.dataset.ip);
    if (connectable) {
        document.getElementById('adbConnectPort').value = connectable.port;
    }
}

async function refreshAdbDevices() {
    const refreshButton = document.querySelector('[data-testid="adb-refresh-devices"]');
    const modal = document.getElementById('adbConnectionModal');
    refreshButton.disabled = true;
    refreshButton.textContent = '正在识别...';
    modal.setAttribute('aria-busy', 'true');
    setAdbDialogState('正在识别', 'working');
    try {
        const result = await adbRequest('/api/adb/devices');
        adbInventory = {
            devices: result.devices || [],
            pairable: result.pairable || [],
            connectable: result.connectable || [],
        };
        if (result.status) updateAdbStatus(result.status);

        const wired = adbInventory.devices.filter(
            device => device.connection_type === 'wired' && device.state === 'device'
        );
        const wiredSelect = document.getElementById('adbWiredDevice');
        wiredSelect.replaceChildren();
        if (!wired.length) {
            wiredSelect.add(new Option('未检测到可用的有线设备', ''));
        } else {
            wired.forEach(device => wiredSelect.add(new Option(device.serial, device.serial)));
        }

        const pairSelect = document.getElementById('adbPairableDevice');
        pairSelect.replaceChildren();
        if (!adbInventory.pairable.length) {
            pairSelect.add(new Option('未发现时可在下方手动输入', ''));
        } else {
            pairSelect.add(new Option('请选择可配对设备', ''));
            adbInventory.pairable.forEach(device => {
                const option = new Option(
                    `${device.name} — ${device.target_ip}:${device.port}`,
                    `${device.target_ip}:${device.port}`
                );
                option.dataset.ip = device.target_ip;
                option.dataset.port = device.port;
                pairSelect.add(option);
            });
            if (adbInventory.pairable.length === 1) {
                pairSelect.selectedIndex = 1;
                fillAdbPairDevice();
            }
        }
        if (!result.adb_available) {
            document.getElementById('adbDialogEvents').textContent = result.message || '未检测到 adb';
            setAdbDialogState('识别失败', 'error');
        } else {
            setAdbDialogState('待连接');
        }
    } catch (error) {
        document.getElementById('adbDialogEvents').textContent = `设备识别失败：${error.message}`;
        setAdbDialogState('识别失败', 'error');
    } finally {
        refreshButton.disabled = false;
        refreshButton.textContent = '重新识别';
        modal.setAttribute('aria-busy', 'false');
    }
}

function showAdbResult(success, title, message) {
    clearTimeout(adbResultTimer);
    const overlay = document.getElementById('adbResultModal');
    const card = document.getElementById('adbResultCard');
    card.classList.toggle('failed', !success);
    document.getElementById('adbResultIcon').textContent = success ? '✓' : '×';
    document.getElementById('adbResultTitle').textContent = title;
    document.getElementById('adbResultMessage').textContent = message || '';
    document.getElementById('adbResultHint').textContent = success ? '2 秒后自动关闭' : '2 秒后返回连接设置';
    overlay.style.display = 'flex';

    adbResultTimer = setTimeout(() => {
        overlay.style.display = 'none';
        if (success) {
            document.getElementById('adbConnectionModal').style.display = 'none';
            document.getElementById('adbConnectionBtn').focus();
        }
    }, 2000);
}

async function submitAdbConnection() {
    if (adbConnecting) return;
    const mainTargetIp = document.getElementById('targetIp').value.trim();
    const targetPort = Number(document.getElementById('targetPort').value);
    let targetIp = mainTargetIp;
    const body = {
        method: adbCurrentMethod,
        target_port: targetPort,
    };

    if (adbCurrentMethod === 'wired') {
        body.serial = document.getElementById('adbWiredDevice').value;
    } else if (adbCurrentMethod === 'wireless') {
        targetIp = document.getElementById('adbWirelessIp').value.trim();
        body.adb_port = 5555;
    } else {
        targetIp = document.getElementById('adbPairIp').value.trim();
        body.pair_port = document.getElementById('adbPairPort').value.trim();
        body.pair_code = document.getElementById('adbPairCode').value.trim();
        body.connect_port = document.getElementById('adbConnectPort').value.trim();
    }
    body.target_ip = targetIp;

    adbConnecting = true;
    clearAdbInterfaces('正在读取目标机接口...');
    const submit = document.getElementById('adbConnectSubmit');
    submit.disabled = true;
    submit.textContent = '正在连接并监听...';
    setAdbDialogState('正在连接', 'working');
    document.getElementById('adbDialogEvents').textContent = '正在识别设备，请保持手机配对／无线调试页面可用。';

    try {
        const result = await adbRequest('/api/adb/connect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        const events = result.events || [];
        document.getElementById('adbDialogEvents').textContent = events.join('\n');
        events.forEach(message => addLog(`[ADB] ${message}`));
        if (result.status) updateAdbStatus(result.status);
        if (result.status?.connected) {
            renderAdbInterfaces(result.interfaces || [], result.interface_error || '');
        }

        if (result.success) {
            setAdbDialogState('连接成功', 'success');
            showAdbResult(true, '连接成功', 'ADB 已连接，目标端口已处于监听状态');
        } else {
            setAdbDialogState('连接失败', 'error');
            showAdbResult(
                false,
                result.stage === 'listener' ? '监听启动失败' : 'ADB 连接失败',
                result.message || '请检查连接参数后重试'
            );
        }
    } catch (error) {
        document.getElementById('adbDialogEvents').textContent = error.message;
        setAdbDialogState('连接失败', 'error');
        addLog(`[ADB] ✗ ${error.message}`);
        showAdbResult(false, '操作失败', error.message);
    } finally {
        adbConnecting = false;
        submit.disabled = false;
        submit.textContent = '连接并启动监听';
    }
}

document.addEventListener('keydown', event => {
    const currentTab = event.target.closest?.('[data-adb-method]');
    if (currentTab && ['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
        const tabs = Array.from(document.querySelectorAll('[data-adb-method]'));
        const currentIndex = tabs.indexOf(currentTab);
        let nextIndex = currentIndex;
        if (event.key === 'ArrowLeft') nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
        if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % tabs.length;
        if (event.key === 'Home') nextIndex = 0;
        if (event.key === 'End') nextIndex = tabs.length - 1;
        event.preventDefault();
        selectAdbMethod(tabs[nextIndex].dataset.adbMethod);
        tabs[nextIndex].focus();
        return;
    }
    if (event.key === 'Escape') closeAdbDialog();
});

document.addEventListener('click', event => {
    if (event.target.id === 'adbConnectionModal') closeAdbDialog();
});

document.addEventListener('DOMContentLoaded', () => {
    refreshAdbStatus();
    requestAnimationFrame(syncAdbPanelHeight);
});
window.addEventListener('resize', syncAdbPanelHeight);
