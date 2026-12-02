/* 快捷模板：只回填协议、字段、合法值和非法值，不发送、不握手。 */
// 参考程序保存完整 Record；页面 Payload 只取五字节 Record 头之后的内容，避免重复封装。
const TLS_ALERT_HEX = '026e';
function tlsHexLength(byteLength, digits) {
    return byteLength.toString(16).padStart(digits, '0');
}

function tlsExtension(type, data) {
    return type + tlsHexLength(data.length / 2, 4) + data;
}

function buildTlsClientHelloPayload(version) {
    const random = Array.from({ length: 32 }, (_, index) =>
        index.toString(16).padStart(2, '0')
    ).join('');
    const suites = version === '0x0303'
        ? 'c02fc030009c009d002f0035' : '002f0035';
    let extensions = tlsExtension('000a', '00020017')
        + tlsExtension('000b', '0100');
    if (version === '0x0303') {
        extensions += tlsExtension('000d', '00080401050106010403');
    }
    const body = version.slice(2) + random + '00'
        + tlsHexLength(suites.length / 2, 4) + suites + '0100'
        + tlsHexLength(extensions.length / 2, 4) + extensions;
    return '01' + tlsHexLength(body.length / 2, 6) + body;
}

const TLS_HELLO_HEX = buildTlsClientHelloPayload('0x0303');
let activeQuickTemplateId = null;

function getQuickTemplateName(template) {
    // TLS 模板需要同时区分协议版本、Alert 用途和错误值，使用显式完整名称。
    if (template.label) return template.label;
    const protocol = template.protocols.at(-1) || 'UNKNOWN';
    const illegalField = (template.illegalFields || [])[0];
    if (template.kind === 'abnormal' && illegalField) {
        const separator = illegalField.indexOf('.');
        const field = separator >= 0 ? illegalField.slice(separator + 1) : illegalField;
        return `${protocol}-${field}`;
    }
    return `${protocol}-无字段`;
}

function makeTlsTemplate({
    id, label, version = '0x0303', contentType = '0x16 (Handshake)',
    payload, kind = 'legal', illegalFields = [], illegal = {},
}) {
    return {
        id, name: label, label, kind, requiresConnection: true,
        rawTemplate: true, protocols: ['IP', 'TCP', 'TLS'],
        legal: {
            'TCP.dstport': '443', 'TCP.flags': '0x18 (PSH+ACK)', 'TCP.options': '',
            'TLS.content_type': contentType, 'TLS.version': version, 'TLS.length': 'auto',
        },
        illegalFields,
        illegal: {
            'TLS.content_type': '0xFF (INVALID)', 'TLS.version': '0xFFFF', 'TLS.length': '0',
            ...illegal,
        },
        payload,
    };
}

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
        illegalFields: ['HTTP.start_line'],
        illegal: {
            'HTTP.start_line': 'BROKEN REQUEST LINE',
            'HTTP.method': 'G@T', 'HTTP.version': 'HTTP/9.9',
        },
        payload: '',
    },
    ...[
        ['TLS_HELLO10', 'TLS-1.0', '0x0301'],
        ['TLS_HELLO11', 'TLS-1.1', '0x0302'],
        ['TLS_HELLO', 'TLS-1.2', '0x0303'],
    ].map(([id, label, version]) => makeTlsTemplate({
        id, label, version, payload: buildTlsClientHelloPayload(version),
    })),
    // 标准 Alert 是合法编码的错误通知，不属于字段格式异常，因此保持蓝色。
    ...[
        ['TLS_ALERT_CLOSE_NOTIFY', 'close_notify', '0100'],
        ['TLS_ALERT_UNEXPECTED_MESSAGE', 'unexpected_message', '020a'],
        ['TLS_ALERT_BAD_RECORD_MAC', 'bad_record_mac', '0214'],
        ['TLS_ALERT_RECORD_OVERFLOW', 'record_overflow', '0216'],
        ['TLS_ALERT_HANDSHAKE_FAILURE', 'handshake_failure', '0228'],
        ['TLS_ALERT_DECODE_ERROR', 'decode_error', '0232'],
        ['TLS_ALERT_PROTOCOL_VERSION', 'protocol_version', '0246'],
        ['TLS_ALERT', 'unsupported_extension', TLS_ALERT_HEX],
    ].map(([id, alertName, payload]) => makeTlsTemplate({
        id, label: `TLS-ALERT_${alertName}-无字段`,
        contentType: '0x15 (Alert)', payload,
    })),
    // 每个异常模板只启用一个非法字段；其他非法值仅供手动切换，不叠加使用。
    makeTlsTemplate({
        id: 'TLS_INVALID', label: 'TLS-content_type=0xFF', kind: 'abnormal',
        illegalFields: ['TLS.content_type'], payload: '010203',
    }),
    makeTlsTemplate({
        id: 'TLS_INVALID_VERSION', label: 'TLS-version=0xFFFF', kind: 'abnormal',
        illegalFields: ['TLS.version'], payload: '010203',
    }),
    makeTlsTemplate({
        id: 'TLS_INVALID_LENGTH', label: 'TLS-length=0', kind: 'abnormal',
        illegalFields: ['TLS.length'], payload: '010203',
    }),
    makeTlsTemplate({
        id: 'TLS_INVALID_ALERT_PAYLOAD', label: 'TLS-payload=0300', kind: 'abnormal',
        contentType: '0x15 (Alert)', payload: '0100',
        illegalFields: [PAYLOAD_FIELD], illegal: { [PAYLOAD_FIELD]: '0300' },
    }),
    ...[
        ['TCP_URG', 'TCP URG 标准', '0x20 (URG)', '1', []],
        ['TCP_URG_PSH', 'TCP URG＋PSH', '0x28 (URG+PSH)', '1', []],
        ['TCP_URG_ZERO', 'TCP URG 指针为 0', '0x20 (URG)', '0', []],
        ['TCP_URG_OVERFLOW', 'TCP URG 指针越界', '0x20 (URG)', '16', ['TCP.urgent_pointer']],
        ['TCP_URG_FFFF', 'TCP URG 指针 0xFFFF', '0x20 (URG)', '0xFFFF', ['TCP.urgent_pointer']],
        ['TCP_URG_UNSET', 'URG 未置位但指针非零', '0x18 (PSH+ACK)', '1', ['TCP.urgent_pointer']],
    ].map(([id, name, flags, urgentPointer, illegalFields]) => ({
        id, name, requiresConnection: true, protocols: ['IP', 'TCP'],
        kind: illegalFields.length ? 'abnormal' : 'legal',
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
        button.classList.toggle('legal-template', template.kind !== 'abnormal');
        button.classList.toggle('abnormal-template', template.kind === 'abnormal');
        button.dataset.packetKind = template.kind === 'abnormal' ? 'abnormal' : 'legal';
        button.setAttribute('aria-disabled', String(locked));
        button.title = locked
            ? '请先完成一键握手；修改目标参数后需重新握手'
            : '仅装载协议、字段和值，不发送报文';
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
    // 控制变量：每次组包最多启用一个非法字段，其他字段一律取合法值。
    const activeIllegalField = (template.illegalFields || [])
        .find(field => selectedFields.includes(field));
    if (activeIllegalField) fieldStates[activeIllegalField] = true;
    legalSendMode = !activeIllegalField;
    updateLegalSendBtn();

    document.querySelectorAll('.protocol-btn').forEach(button => {
        button.classList.toggle('active', selectedProtocols.includes(button.dataset.protocol));
    });
    renderFieldButtons();
    updateFieldButtons();
    updateValuesDisplay();
    updateQuickTemplateStates();
    addLog(`[模板] 已装载模板：${getQuickTemplateName(template)}（仅更新协议、字段和值，未发送）`);
    return true;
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
        button.textContent = getQuickTemplateName(template);
        button.addEventListener('click', () => loadQuickTemplate(template.id));
        container.appendChild(button);
    });
    updateQuickTemplateStates();
}
