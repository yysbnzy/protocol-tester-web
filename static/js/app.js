        async function init() {
            // 先渲染 UI，不阻塞 API 加载
            renderFieldButtons();
            renderValueInputs();
            updateValuesDisplay(); // 确保只显示选中的协议字段
            bindEvents();
            initQuickTemplates();
            loadNics(); // Load NICs dynamically
            
            // 后台加载默认值（不阻塞 UI 初始化）
            loadDefaultValues().catch(e => console.warn('[init] loadDefaultValues failed:', e));
            
            // 页面加载时强制停止之前的捕获（防止刷新后状态不一致）
            try {
                await fetch('/api/capture/stop', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ force: true })
                });
            } catch (e) {
                // 忽略错误
            }
        }

        // 更新发送模式文字
        function updateSendModeText() {
            const select = document.getElementById('sendModeSelect');
            const textSpan = document.getElementById('sendModeText');
            const adminHint = document.getElementById('adminHint');
            const mode = select ? select.value : 'socket';
            
            const modeTexts = {
                'simulate': '纯模拟',
                'raw': '',
                'socket': '推荐',
                'npcap': ''
            };
            
            if (textSpan) {
                textSpan.textContent = mode in modeTexts ? modeTexts[mode] : mode;
                textSpan.className = 'mode-text mode-' + mode;
            }
            
            if (adminHint) {
                if (mode === 'raw' || mode === 'npcap') {
                    adminHint.style.display = 'inline';
                } else {
                    adminHint.style.display = 'none';
                }
            }
        }

        // 渲染字段按钮 (多协议支持) - 按协议顺序显示
        function bindEvents() {
            // 协议按钮
            document.querySelectorAll('.protocol-btn').forEach(btn => {
                btn.onclick = () => toggleProtocol(btn.dataset.protocol);
            });

            // 合法发送按钮
            document.getElementById('legalSendBtn').onclick = () => {
                legalSendMode = true;
                updateLegalSendBtn();
                // 重置所有字段
                Object.keys(fieldStates).forEach(f => fieldStates[f] = false);
                updateFieldButtons();
            };

            // 网卡选择 - 修复：使用addEventListener
            const invalidateChangedConnection = () => {
                if (tcpConnId) invalidateConnection('目标 IP、端口、网卡或发送模式已改变');
            };
            ['targetIp', 'targetPort'].forEach(id => {
                const input = document.getElementById(id);
                if (input) input.addEventListener('input', invalidateChangedConnection);
            });

            const nicSelect = document.getElementById('nicSelect');
            if (nicSelect) {
                nicSelect.addEventListener('change', updateNicInfo);
                nicSelect.addEventListener('change', invalidateChangedConnection);
            }

            // 发送模式选择
            const sendModeSelect = document.getElementById('sendModeSelect');
            if (sendModeSelect) {
                sendModeSelect.addEventListener('change', updateSendModeText);
                sendModeSelect.addEventListener('change', invalidateChangedConnection);
                // 初始化时立即更新一次
                updateSendModeText();
            }
            requestAnimationFrame(syncAdbPanelHeight);
        }

// --- unknown classified blocks ---
        function reservedFunction() {
            addLog('[预留功能] 此功能待后续开发');
            alert('预留功能 - 待实现');
        }

        // 启动
        init();

// ===== 全局状态（捕获相关） =====
// 使用 window 对象挂载，避免重复声明导致的 SyntaxError
if (typeof window.captureRunning === 'undefined') {
    window.captureRunning = false;
}
if (typeof window.capturePollInterval === 'undefined') {
    window.capturePollInterval = null;
}
if (typeof window.capturedPackets === 'undefined') {
    window.capturedPackets = [];
}
        
        // 开始/停止捕获
