/* 快捷模板：只回填协议、字段、合法值和非法值，不发送、不握手。 */
// 参考程序保存完整 Record；页面 Payload 只取五字节 Record 头之后的内容，避免重复封装。
const TLS_ALERT_RECORD_HEX = '1503030002026e';
const TLS_ALERT_HEX = TLS_ALERT_RECORD_HEX.slice(10);
const TLS_HELLO_RECORD_HEX = '160303003901000035030301c266e04c2921335a9b3c4a486d03a4f8ac74618aaafdfaf1bcb3f8b7bb6f99206d7d04459543d1688f0231358c332b3650ef3ec77db61ae9a79b768088622710003e130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f00ff010001750000001d001b0000187765696368656e78696e616e2e696470732e67782e6d616e000b000403000102000a00160014001d0017001e0019001801000101010201030104337400000010000e000c02683208687474702f312e31001600000017000000310000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d0020d44fcbdb1771b216021a4b8d322a5d771258e0cf5a6ad1e8788dd01095b8a54d001500a5000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000';
const TLS_HELLO_HEX = TLS_HELLO_RECORD_HEX.slice(10);
let activeQuickTemplateId = null;

const quickTemplates = [
    {
        id: 'HTTP_GET', name: 'HTTP GET', requiresConnection: false,
        protocols: ['IP', 'TCP', 'HTTP'],
        legal: {
            'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'HTTP.method': 'GET', 'HTTP.uri': '/', 'HTTP.version': 'HTTP/1.1',
            'HTTP.content_length': 'auto', 'HTTP.transfer_encoding': '',
        },
        payload: '',
    },
    {
        id: 'HTTP_INVALID', name: 'HTTP 异常模板', requiresConnection: false,
        kind: 'abnormal', protocols: ['IP', 'TCP', 'HTTP'],
        legal: {
            'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'HTTP.method': 'GET', 'HTTP.uri': '/', 'HTTP.version': 'HTTP/1.1',
            'HTTP.content_length': 'auto', 'HTTP.transfer_encoding': '',
        },
        illegalFields: ['HTTP.start_line', 'HTTP.method', 'HTTP.version'],
        illegal: {
            'HTTP.start_line': 'BROKEN REQUEST LINE',
            'HTTP.method': 'G@T', 'HTTP.version': 'HTTP/9.9',
        },
        payload: '',
    },
    {
        id: 'TLS_INVALID', name: 'TLS 异常模板', requiresConnection: true,
        kind: 'abnormal', rawTemplate: true, protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': '0x16 (Handshake)', 'TLS.version': '0x0303',
            'TLS.length': 'auto',
        },
        illegalFields: ['TLS.content_type', 'TLS.version', 'TLS.length'],
        illegal: {
            'TLS.content_type': '0xFF (INVALID)', 'TLS.version': '0xFFFF', 'TLS.length': '0',
        },
        payload: '010203',
    },
    {
        id: 'TLS_HELLO', name: 'TLS HELLO', requiresConnection: true,
        protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': '0x16 (Handshake)', 'TLS.version': '0x0303',
        },
        illegalFields: ['TLS.length'], illegal: { 'TLS.length': '0x0039' },
        payload: TLS_HELLO_HEX,
    },
    {
        id: 'TLS_HELLO6', name: 'TLS HELLO6', requiresConnection: true,
        protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': '0x16 (Handshake)', 'TLS.version': '0x0303',
        },
        illegalFields: ['TLS.length'], illegal: { 'TLS.length': '0x0039' },
        payload: TLS_HELLO_HEX,
    },
    {
        id: 'TLS_ALERT', name: 'TLS ALERT', requiresConnection: true,
        protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': '0x15 (Alert)', 'TLS.version': '0x0303', 'TLS.length': 'auto',
        },
        payload: TLS_ALERT_HEX,
    },
    {
        id: 'TLS_ALERT6', name: 'TLS ALERT6', requiresConnection: true,
        protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': '0x15 (Alert)', 'TLS.version': '0x0303', 'TLS.length': 'auto',
        },
        payload: TLS_ALERT_HEX,
    },
    ...[
        ['TCP_URG', 'TCP URG 标准', '0x20 (URG)', '1', []],
        ['TCP_URG_PSH', 'TCP URG＋PSH', '0x28 (URG+PSH)', '1', []],
        ['TCP_URG_ZERO', 'TCP URG 指针为 0', '0x20 (URG)', '0', []],
        ['TCP_URG_OVERFLOW', 'TCP URG 指针越界', '0x20 (URG)', '16', ['TCP.urgent_pointer']],
        ['TCP_URG_FFFF', 'TCP URG 指针 0xFFFF', '0x20 (URG)', '0xFFFF', ['TCP.urgent_pointer']],
        ['TCP_URG_UNSET', 'URG 未置位但指针非零', '0x18 (PSH+ACK)', '1', ['TCP.urgent_pointer']],
    ].map(([id, name, flags, urgentPointer, illegalFields]) => ({
        id, name, requiresConnection: true, protocols: ['IP', 'TCP'],
        legal: {
            'TCP.flags': flags, 'TCP.urgent_pointer': urgentPointer,
            'TCP.seq': '1000', 'TCP.ack': '2000', 'TCP.options': '',
        },
        illegalFields,
        illegal: { 'TCP.urgent_pointer': urgentPointer },
        payload: '41424344',
    })),
];

function hasUsableHandshake() {
    return Boolean(
        tcpConnId
        && tcpConnectionContext
        && tcpConnectionContext === getConnectionContextKey()
    );
}

function getQuickTemplateAbnormalFields(template) {
    if (!template) return [];
    if ((template.illegalFields || []).length) return [...template.illegalFields];
    // 没有预置异常字段的模板也要提供明确、可复现的异常包。
    if (template.protocols.includes('HTTP')) return ['HTTP.start_line'];
    if (template.protocols.includes('TLS')) return ['TLS.content_type'];
    if (template.protocols.includes('TCP')) return ['TCP.urgent_pointer'];
    return [];
}

function updateQuickTemplateStates() {
    const connected = hasUsableHandshake();
    document.querySelectorAll('.quick-template-btn').forEach(button => {
        const template = quickTemplates.find(item => item.id === button.dataset.templateId);
        if (!template) return;
        const locked = template.requiresConnection && !connected;
        button.disabled = locked;
        button.classList.toggle('locked', locked);
        button.classList.toggle('unlocked', template.requiresConnection && connected);
        button.classList.toggle('active', template.id === activeQuickTemplateId);
        button.classList.toggle('abnormal-template', template.kind === 'abnormal');
        button.setAttribute('aria-disabled', String(locked));
        button.title = locked
            ? '请先完成一键握手；修改目标参数后需重新握手'
            : '仅装载协议、字段和值，不发送报文';
    });

    const activeTemplate = quickTemplates.find(item => item.id === activeQuickTemplateId);
    const sendLocked = !activeTemplate || (activeTemplate.requiresConnection && !connected);
    ['quickLegalSendBtn', 'quickIllegalSendBtn'].forEach(id => {
        const button = document.getElementById(id);
        if (!button) return;
        button.disabled = sendLocked;
        button.setAttribute('aria-disabled', String(sendLocked));
        button.title = sendLocked
            ? (activeTemplate ? '请先完成一键握手；修改目标参数后需重新握手' : '请先选择快捷模板')
            : '按当前发送控制参数装载模板并发送';
    });
}

function setTemplateInput(type, field, value) {
    const separator = field.indexOf('.');
    if (separator < 0) return;
    const protocol = field.slice(0, separator);
    const fieldShort = field.slice(separator + 1);
    const input = document.getElementById(`${type}-${protocol}-${fieldShort}`);
    if (input) input.value = value ?? '';
}

function loadQuickTemplate(templateId) {
    const template = quickTemplates.find(item => item.id === templateId);
    if (!template) return false;
    if (template.requiresConnection && !hasUsableHandshake()) {
        updateQuickTemplateStates();
        showToast('连接已失效，请重新一键握手后再装载该模板', 2500);
        return false;
    }
    activeQuickTemplateId = template.id;

    // 直接设置四区状态，不调用 toggleProtocol()，避免联动发送控制参数。
    selectedProtocols = [...template.protocols];
    fieldStates = {};
    const selectedFields = [];
    template.protocols.forEach(protocol => {
        (protocolFields[protocol] || []).forEach(field => {
            selectedFields.push(field);
            setTemplateInput('legal', field, legalDefaults[protocol]?.[field] ?? '');
            setTemplateInput('illegal', field, illegalDefaults[protocol]?.[field] ?? '');
            fieldStates[field] = false;
        });
    });
    selectedFields.push(PAYLOAD_FIELD);
    fieldStates[PAYLOAD_FIELD] = false;
    setTemplateInput('legal', PAYLOAD_FIELD, template.payload || '');
    setTemplateInput('illegal', PAYLOAD_FIELD, template.payload || '');

    Object.entries(template.legal || {}).forEach(([field, value]) => setTemplateInput('legal', field, value));
    Object.entries(template.illegal || {}).forEach(([field, value]) => setTemplateInput('illegal', field, value));
    (template.illegalFields || []).forEach(field => {
        if (selectedFields.includes(field)) fieldStates[field] = true;
    });
    legalSendMode = !(template.illegalFields || []).length;
    updateLegalSendBtn();

    document.querySelectorAll('.protocol-btn').forEach(button => {
        button.classList.toggle('active', selectedProtocols.includes(button.dataset.protocol));
    });
    renderFieldButtons();
    updateFieldButtons();
    updateValuesDisplay();
    updateQuickTemplateStates();
    addLog(`[模板] 已装载模板：${template.name}（仅更新协议、字段和值，未发送）`);
    return true;
}

async function sendQuickTemplate(templateId, abnormal = false) {
    const template = quickTemplates.find(item => item.id === templateId);
    if (!template) {
        showToast('请先选择快捷模板');
        return;
    }
    if (!loadQuickTemplate(templateId)) return;

    const abnormalFields = abnormal ? getQuickTemplateAbnormalFields(template) : [];
    if (abnormal && !abnormalFields.length) {
        showToast(`${template.name} 暂无可用的异常字段`);
        return;
    }
    Object.keys(fieldStates).forEach(field => {
        fieldStates[field] = abnormalFields.includes(field);
    });
    legalSendMode = !abnormal;
    updateLegalSendBtn();
    updateFieldButtons();
    addLog(`[模板] ${abnormal ? '发送异常包' : '发送合法包'}：${template.name}`);
    await sendPacket();
}

function initQuickTemplates() {
    const container = document.getElementById('quickTemplateList');
    if (!container) return;
    container.replaceChildren();
    quickTemplates.forEach(template => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'quick-template-btn';
        button.dataset.templateId = template.id;
        button.dataset.testid = `template-${template.id}`;
        button.textContent = template.name;
        button.addEventListener('click', () => loadQuickTemplate(template.id));
        container.appendChild(button);
    });
    document.getElementById('quickLegalSendBtn')?.addEventListener(
        'click', () => sendQuickTemplate(activeQuickTemplateId, false)
    );
    document.getElementById('quickIllegalSendBtn')?.addEventListener(
        'click', () => sendQuickTemplate(activeQuickTemplateId, true)
    );
    updateQuickTemplateStates();
}
