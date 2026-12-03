        function updateSendModeText() {
            const select = document.getElementById('sendModeSelect');
            const textSpan = document.getElementById('sendModeText');
            const adminHint = document.getElementById('adminHint');
            const mode = select.value;

            const modeTexts = {
                'simulate': '纯模拟',
                'raw': '原始报文',
                'socket': '普通Socket(推荐)',
                'npcap': 'Npcap模式'
            };

            textSpan.textContent = modeTexts[mode];
            textSpan.className = 'mode-text mode-' + mode;

            if (adminHint) {
                if (mode === 'raw' || mode === 'npcap') {
                    adminHint.style.display = 'inline';
                } else {
                    adminHint.style.display = 'none';
                }
            }
        }

        // 刷新网卡
        async function refreshNic() {
            addLog('[NIC] 正在刷新网卡列表...');
            await loadNics(); // Reload from API (defined in utils.js)
            updateNicInfo(); // 确保更新显示
            addLog('[NIC] 网卡列表已刷新');
        }

        // 协议选择统一由 protocol.js 提供，避免后加载副本覆盖。

        // 显示提示弹窗
        function assemblePacket() {
            // Legacy function - now just logs
            const protocol = selectedProtocols[0] || "ARP";
            const illegalFields = Object.keys(fieldStates).filter(f => fieldStates[f] && !legalSendMode);
            addLog(`[组装] ${selectedProtocols.join(",")} - 点击发送按钮发送报文`);
        }

        // 存储连接 ID 与安全状态，避免把 TLS 应用数据写进普通 TCP 连接。
        let tcpConnId = null;
        let tcpConnectionInfo = null;
        let tcpConnectionContext = null;
        let connectionStatusTimer = null;
        let connectionStatusPending = false;

        function getConnectionContextKey() {
            return JSON.stringify({
                targetIp: document.getElementById('targetIp')?.value.trim() || '',
                targetPort: document.getElementById('targetPort')?.value || '',
                nic: document.getElementById('nicSelect')?.value || '',
                mode: document.getElementById('sendModeSelect')?.value || '',
            });
        }

        function updateConnectionDependentUi() {
            if (typeof updateQuickTemplateStates === 'function') updateQuickTemplateStates();
        }

        function stopConnectionStatusMonitor() {
            if (connectionStatusTimer) clearInterval(connectionStatusTimer);
            connectionStatusTimer = null;
            connectionStatusPending = false;
        }

        function invalidateConnection(reason = '', logReason = true) {
            const previousConnId = tcpConnId;
            tcpConnId = null;
            tcpConnectionInfo = null;
            tcpConnectionContext = null;
            stopConnectionStatusMonitor();
            document.getElementById('handshakeBtn')?.classList.remove('connected');
            updateConnectionDependentUi();
            if (previousConnId && reason && logReason) {
                addLog(`[TCP] 连接状态已失效：${reason}，请重新一键握手`);
            }
        }

        function startConnectionStatusMonitor() {
            stopConnectionStatusMonitor();
            connectionStatusTimer = setInterval(async () => {
                if (!tcpConnId || connectionStatusPending) return;
                if (tcpConnectionContext !== getConnectionContextKey()) {
                    invalidateConnection('目标 IP、端口、网卡或发送模式已改变');
                    return;
                }
                connectionStatusPending = true;
                const monitoringConnId = tcpConnId;
                try {
                    const response = await fetch(`/api/tcp/status/${encodeURIComponent(monitoringConnId)}`);
                    const status = await response.json().catch(() => null);
                    if (tcpConnId !== monitoringConnId) return;
                    if (!response.ok || !status || status.state !== 'established') {
                        const reason = status?.reason || status?.message
                            || (response.ok
                                ? `后端返回了异常连接状态：${status?.state || '未知'}`
                                : `连接状态查询失败（HTTP ${response.status}）`);
                        invalidateConnection(reason);
                    }
                } catch (error) {
                    if (tcpConnId === monitoringConnId) {
                        invalidateConnection(`无法读取后端连接状态：${error.message}`);
                    }
                } finally {
                    connectionStatusPending = false;
                }
            }, 2000);
        }

        function activateConnection(result) {
            tcpConnId = result.conn_id;
            tcpConnectionInfo = result;
            tcpConnectionContext = getConnectionContextKey();
            document.getElementById('handshakeBtn')?.classList.add('connected');
            updateConnectionDependentUi();
            startConnectionStatusMonitor();
        }

        // 发送报文
        async function sendPacket() {
            const count = parseInt(document.getElementById('sendCount').value) || 1;
            const interval = parseInt(document.getElementById('sendInterval').value) || 100;
            const targetIp = document.getElementById('targetIp').value || '192.168.1.1';
            const targetPort = parseInt(document.getElementById('targetPort').value) || 80;
            const nic = document.getElementById('nicSelect').value;
            const mode = document.getElementById('sendModeSelect').value;
            const illegalFields = Object.keys(fieldStates).filter(f => fieldStates[f] && !legalSendMode);

            const modeStr = illegalFields.length > 0 ? '混合模式' : '合法模式';

            // Socket 由操作系统处理 ARP/IP/TCP 首部，自动带出的 ARP/IP 不再走裸包组装。
            const isSocketTcpStack = mode === 'socket'
                && selectedProtocols.includes('TCP')
                && selectedProtocols.every(p => ['ARP', 'IP', 'TCP'].includes(p));
            const isSocketTlsStack = mode === 'socket'
                && selectedProtocols.includes('TCP')
                && selectedProtocols.includes('TLS')
                && selectedProtocols.every(p => ['ARP', 'IP', 'TCP', 'TLS'].includes(p));
            const isSocketHttpStack = mode === 'socket'
                && selectedProtocols.includes('TCP')
                && selectedProtocols.includes('HTTP')
                && selectedProtocols.every(p => ['ARP', 'IP', 'TCP', 'TLS', 'HTTP'].includes(p));

            // HTTP/HTTPS Socket 复用已有 TCP/TLS 连接；线上字节由后端 HTTP 组包器生成。
            if (isSocketHttpStack) {
                const useTls = selectedProtocols.includes('TLS');
                const protocolName = useTls ? 'HTTPS' : 'HTTP';
                if (tcpConnId && Boolean(tcpConnectionInfo?.tls_enabled) !== useTls) {
                    addLog(`[${protocolName}] ✗ 当前握手连接的安全状态不匹配，请先断开后重新一键握手`);
                    return;
                }
                try {
                    const httpFields = buildPacketData('HTTP', illegalFields);
                    const httpIllegalFields = illegalFields
                        .filter(field => field.startsWith('HTTP.'));
                    if (illegalFields.includes(PAYLOAD_FIELD)) httpIllegalFields.push('HTTP.payload');
                    const buildResponse = await fetch('/api/assemble', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            protocol: 'HTTP',
                            fields: httpFields,
                            illegal_fields: httpIllegalFields,
                        })
                    });
                    const buildResult = await buildResponse.json();
                    if (!buildResult.success) {
                        addLog(`[${protocolName}] ✗ 构建失败 - ${buildResult.error || '未知错误'}`);
                        return;
                    }
                    addLog(`[发送请求] ${protocolName} 应用数据 - 次数:${count} 间隔:${interval}ms，模式:socket`);
                    if (useTls) addLog('[HTTPS] HTTP 字节由已建立的 TLS Socket 加密，Raw Record 字段不参与加密连接');

                    const socketPayload = { hex: buildResult.packet_hex };
                    let response;
                    if (tcpConnId) {
                        response = await fetch('/api/tcp/attack', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                conn_id: tcpConnId,
                                packet_data: socketPayload,
                                count,
                                interval,
                                target_ip: targetIp,
                                target_port: targetPort,
                                mode,
                                interface: nic,
                            })
                        });
                    } else {
                        response = await fetch('/api/tcp/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                target_ip: targetIp,
                                target_port: targetPort,
                                mode,
                                interface: nic,
                                count,
                                interval_ms: interval,
                                use_tls: useTls,
                                verify_tls: false,
                                packet_data: socketPayload,
                            })
                        });
                    }
                    const result = await response.json();
                    if (result.success) {
                        addLog(`[发送] ✓ ${protocolName} 应用数据已发送 - ${result.total_sent || 0} bytes`);
                        if (result.tls_version) addLog(`[TLS] ${result.tls_version} / ${result.cipher_suite}`);
                    } else {
                        addLog(`[发送] ✗ ${protocolName} 失败 - ${result.message || result.error || '未知错误'}`);
                    }
                } catch (error) {
                    addLog(`[发送] ✗ HTTP Socket 错误 - ${error.message}`);
                }
                return;
            }

            // 快捷 TLS 模板保存的是完整原始 Record；普通 TCP Socket 只负责传输这些字节。
            const activeTemplate = quickTemplates.find(
                template => template.id === activeQuickTemplateId
            );
            if (isSocketTlsStack && activeTemplate?.rawTemplate) {
                if (!tcpConnId) {
                    addLog('[TLS] ✗ 原始 Record 发送需要已建立的普通 TCP 连接，请先一键握手');
                    return;
                }
                if (tcpConnectionInfo?.tls_enabled) {
                    addLog('[TLS] ✗ 原始 Record 模板需要普通 TCP Socket；当前是 TLS 加密连接，请先断开后执行普通 TCP 握手');
                    return;
                }

                const tlsIllegalFields = illegalFields
                    .filter(field => field.startsWith('TLS.'));
                if (illegalFields.includes(PAYLOAD_FIELD)) tlsIllegalFields.push('TLS.payload');
                try {
                    const buildResponse = await fetch('/api/assemble', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            protocol: 'TLS',
                            // 字段值读取必须看到原始 Payload.payload 状态；后端列表仍使用 TLS.payload。
                            fields: buildPacketData('TLS', illegalFields),
                            illegal_fields: tlsIllegalFields,
                        })
                    });
                    const buildResult = await buildResponse.json();
                    if (!buildResponse.ok || !buildResult.success) {
                        addLog(`[TLS] ✗ 原始 Record 构建失败 - ${buildResult.error || buildResult.message || `HTTP ${buildResponse.status}`}`);
                        return;
                    }

                    addLog(`[发送请求] TLS 原始 Record - 次数:${count} 间隔:${interval}ms，模式:socket`);
                    addLog('[TLS] 复用普通 TCP Socket 发送完整 Record，不执行 TLS 握手或二次加密');
                    const response = await fetch('/api/tcp/attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            conn_id: tcpConnId,
                            packet_data: { hex: buildResult.packet_hex },
                            count,
                            interval,
                            target_ip: targetIp,
                            target_port: targetPort,
                            mode,
                            interface: nic,
                        })
                    });
                    const result = await response.json();
                    if (result.success) {
                        addLog(`[发送] ✓ TLS 原始 Record 已发送 - ${result.total_sent || 0} bytes`);
                        if (result.message) addLog(`[发送] ${result.message}`);
                    } else {
                        addLog(`[发送] ✗ TLS 原始 Record 失败 - ${result.message || result.error || '未知错误'}`);
                    }
                    if (result.awaiting_peer_close) {
                        addLog('[TLS] fatal Alert 已发送；本工具保持 Socket，等待对端主动断连，不会主动关闭');
                    }
                    // 只有后端已经观察到关闭并留下原因时才撤销连接状态。
                    // 发送成功本身不代表车机已处理 Alert，更不能用来模拟对端 FIN。
                    if (result.connection_alive === false && result.closure) {
                        invalidateConnection(result.closure.reason || result.closure.message || '对端已关闭连接');
                        if (typeof refreshAdbStatus === 'function') refreshAdbStatus();
                    }
                } catch (error) {
                    addLog(`[发送] ✗ TLS 原始 Record 错误 - ${error.message}`);
                }
                return;
            }

            // 非模板 TLS Socket 发送应用数据，由 SSL Socket 生成并加密 Record。
            if (isSocketTlsStack) {
                const useIllegalPayload = fieldStates[PAYLOAD_FIELD] && !legalSendMode;
                const payloadInput = document.getElementById(
                    useIllegalPayload ? 'illegal-Payload-payload' : 'legal-Payload-payload'
                );
                const applicationPayload = payloadInput ? payloadInput.value.trim() : '';
                if (tcpConnId && !tcpConnectionInfo?.tls_enabled) {
                    addLog('[TLS] ✗ 当前是一键握手建立的普通 TCP 连接，请先断开后重新执行 TLS 握手');
                    return;
                }
                addLog(`[发送请求] TLS 应用数据 - 次数:${count} 间隔:${interval}ms，模式:socket`);
                addLog('[TLS] Payload 由 TLS 库加密发送；Record 字段设置不用于加密连接');
                try {
                    const socketPayload = { payload: applicationPayload };
                    let response;
                    if (tcpConnId) {
                        response = await fetch('/api/tcp/attack', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                conn_id: tcpConnId,
                                packet_data: socketPayload,
                                count: count,
                                interval: interval,
                                target_ip: targetIp,
                                target_port: targetPort,
                                mode: mode,
                                interface: nic
                            })
                        });
                    } else {
                        response = await fetch('/api/tcp/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                target_ip: targetIp,
                                target_port: targetPort,
                                mode: mode,
                                interface: nic,
                                count: count,
                                interval_ms: interval,
                                use_tls: true,
                                verify_tls: false,
                                packet_data: socketPayload
                            })
                        });
                    }
                    const result = await response.json();
                    if (result.success) {
                        addLog(`[发送] ✓ TLS 应用数据已加密发送 - ${result.total_sent || 0} bytes`);
                        if (result.tls_version) {
                            addLog(`[TLS] ${result.tls_version} / ${result.cipher_suite}`);
                        }
                        if (result.message) addLog(`[发送] ${result.message}`);
                    } else {
                        addLog(`[发送] ✗ 失败 - ${result.message || result.error || '未知错误'}`);
                    }
                } catch (error) {
                    addLog(`[发送] ✗ TLS Socket 错误 - ${error.message}`);
                }
                return;
            }

            // ========== 多协议组装发送 ==========
            if (selectedProtocols.length > 1 && !isSocketTcpStack) {
                if (mode === 'socket') {
                    addLog('[发送] ✗ 多协议自定义报文不支持 socket 模式，请使用 raw、npcap 或 simulate');
                    return;
                }
                addLog(`[发送请求] 多协议组装: ${selectedProtocols.join(' -> ')} ${modeStr} - 次数:${count} 间隔:${interval}ms，模式:${mode}`);
                
                // 收集所有协议的字段数据
                const allFields = {};
                const illegalFieldsMap = {};
                const illegalValuesMap = {};
                
                for (const protocol of selectedProtocols) {
                    const protocolIllegalFields = [];
                    const protocolIllegalValues = {};
                    
                    // 找出该协议的非法字段
                    const fields = protocolFields[protocol] || [];
                    for (const field of fields) {
                        if (illegalFields.includes(field)) {
                            protocolIllegalFields.push(field);
                            // 获取非法值
                            const fieldShort = field.startsWith(`${protocol}.`) ? field.slice(protocol.length + 1) : field;
                            const illegalInput = document.getElementById(`illegal-${protocol}-${fieldShort}`);
                            if (illegalInput) {
                                protocolIllegalValues[field] = illegalInput.value;
                            }
                        }
                    }

                    if (protocol === getPayloadProtocol() && illegalFields.includes(PAYLOAD_FIELD)) {
                        protocolIllegalFields.push(`${protocol}.payload`);
                        const payloadInput = document.getElementById('illegal-Payload-payload');
                        if (payloadInput) protocolIllegalValues[`${protocol}.payload`] = payloadInput.value;
                    }
                    
                    illegalFieldsMap[protocol] = protocolIllegalFields;
                    illegalValuesMap[protocol] = protocolIllegalValues;
                    allFields[protocol] = buildPacketData(protocol, protocolIllegalFields);
                }
                
                try {
                    // 构建多协议报文
                    const buildResponse = await fetch('/api/scapy/build-multi', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            protocols: selectedProtocols,
                            fields: allFields,
                            illegal_fields_map: illegalFieldsMap,
                            illegal_values_map: illegalValuesMap
                        })
                    });
                    
                    const buildResult = await buildResponse.json();
                    if (!buildResult.success) {
                        addLog(`[发送] 多协议构建失败 - ${buildResult.error || buildResult.message || '未知错误'}`);
                        return;
                    }
                    
                    addLog(`[组装] ✓ 多协议报文构建成功 - ${buildResult.layers?.length || 0} 层, ${buildResult.packet_bytes?.length || 0} bytes`);

                    if (mode === 'simulate') {
                        addLog(`[模拟] ✓ 多协议报文仅完成组装，未实际发送 - ${buildResult.packet_bytes?.length || 0} bytes`);
                        return;
                    }

                    // 发送构建好的报文
                    const sendResponse = await fetch('/api/scapy/send', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            packet_hex: buildResult.packet_hex,
                            interface: nic,
                            count: count,
                            interval: interval,
                            mode: mode,
                            target_ip: targetIp
                        })
                    });
                    
                    const result = await sendResponse.json();
                    if (result.success) {
                        addLog(`[发送] ✓ 成功 - 多协议报文已发送 ${count} 次`);
                        if (result.message) {
                            addLog(`[发送] ${result.message}`);
                        }
                    } else {
                        addLog(`[发送] ✗ 失败 - ${result.message || result.error || '未知错误'}`);
                    }
                    
                } catch (error) {
                    addLog(`[发送] ✗ 错误 - ${error.message}`);
                }
                return;
            }

            // ========== 单协议发送（原有逻辑）==========
            const protocol = isSocketTcpStack ? 'TCP' : (selectedProtocols[0] || 'ARP');
            addLog(`[发送请求] ${protocol} ${modeStr} - 次数:${count} 间隔:${interval}ms`);

            // Build packet data based on selected protocol
            let packetData = {};
            try {
                packetData = buildPacketData(protocol, illegalFields);
            } catch (e) {
                addLog(`[发送] 构建报文数据失败: ${e.message}`);
                packetData = {};
            }

            try {
                let response;
                const payload = {
                    target_ip: targetIp,
                    target_port: targetPort,
                    mode: mode,
                    interface: nic,
                    count: count,
                    interval_ms: interval,
                    packet_data: packetData
                };

                // Add conn_id for TCP if available
                if (protocol === 'TCP' && tcpConnId) {
                    payload.conn_id = tcpConnId;
                }

                // raw/npcap/simulate 以及所有自定义二层/三层协议统一走 build → send。
                // socket 仅保留 TCP/UDP/ICMP 原生套接字路径，禁止静默切换模式。
                const requiresCustomPath = mode !== 'socket' || !['TCP', 'UDP', 'ICMP'].includes(protocol);
                if (requiresCustomPath) {
                    if (mode === 'socket') {
                        addLog(`[发送] ✗ ${protocol} 自定义报文不支持 socket 模式，请使用 raw、npcap 或 simulate`);
                        return;
                    }

                    // 使用多协议构建器的单协议形式：TCP/UDP/ICMP 会自动带 IP 层，
                    // 避免只发传输层/应用层裸头。
                    const buildResp = await fetch('/api/scapy/build-multi', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            protocols: [protocol],
                            fields: { [protocol]: packetData },
                            illegal_fields_map: { [protocol]: illegalFields.map(field =>
                                field === PAYLOAD_FIELD ? `${protocol}.payload` : field
                            ) },
                            illegal_values_map: { [protocol]: {} }
                        })
                    });
                    const customBuild = await buildResp.json();
                    if (!customBuild.success) {
                        addLog(`[发送] ${protocol} 构建报文失败 - ${customBuild.error || customBuild.message || '未知错误'}`);
                        return;
                    }

                    if (mode === 'simulate') {
                        addLog(`[模拟] ✓ ${protocol} 仅完成组装，未实际发送 - ${customBuild.packet_bytes?.length || 0} bytes`);
                        return;
                    }

                    response = await fetch('/api/scapy/send', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            packet_hex: customBuild.packet_hex,
                            interface: nic,
                            count: count,
                            interval: interval,
                            mode: mode,
                            target_ip: targetIp
                        })
                    });
                    const customResult = await response.json();
                    if (customResult.success) {
                        addLog(`[发送] ✓ 成功 - ${customResult.message || `已发送 ${count} 个报文`}`);
                        if (customResult.ethernet) {
                            const eth = customResult.ethernet;
                            addLog(`[以太网] ${eth.src} -> ${eth.dst}，type=${eth.type}`);
                        }
                    } else {
                        addLog(`[发送] ✗ 失败 - ${customResult.message || customResult.error || '未知错误'}`);
                    }
                    return;
                }

                switch (protocol) {
                    case 'TCP':
                        if (tcpConnId) {
                            // 使用已有连接发送攻击包
                            const tcpPayload = {
                                conn_id: tcpConnId,
                                packet_data: packetData,
                                count: count,
                                interval: interval,
                                target_ip: targetIp,
                                target_port: targetPort,
                                mode: mode,
                                interface: nic
                            };
                            response = await fetch('/api/tcp/attack', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify(tcpPayload)
                            });
                        } else {
                            // 无连接时直接发送
                            response = await fetch('/api/tcp/send', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify(payload)
                            });
                        }
                        break;
                    case 'UDP':
                        response = await fetch('/api/udp/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                        break;
                    case 'ICMP':
                        response = await fetch('/api/icmp/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                target_ip: targetIp,
                                mode: mode,
                                interface: nic,
                                count: count,
                                interval_ms: interval,
                                packet_data: packetData
                            })
                        });
                        break;
                    case 'ARP':
                        // ARP 走 build → send 两步，修复 buildPacketHex 空壳问题
                        const arpBuildResp = await fetch('/api/scapy/build', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                protocol: protocol,
                                fields: packetData
                            })
                        });
                        
                        const arpBuildResult = await arpBuildResp.json();
                        if (!arpBuildResult.success) {
                            addLog(`[发送] ${protocol} 构建报文失败 - ${arpBuildResult.error || arpBuildResult.message || '未知错误'}`);
                            return;
                        }
                        
                        response = await fetch('/api/scapy/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                packet_hex: arpBuildResult.packet_hex,
                                interface: nic,
                                count: count,
                                interval: interval
                            })
                        });
                        break;
                    default:
                        // 其他协议使用 scapy 发送
                        response = await fetch('/api/scapy/build', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                protocol: protocol,
                                fields: packetData
                            })
                        });
                        
                        const buildResult = await response.json();
                        if (!buildResult.success) {
                            addLog(`[发送] ${protocol} 构建报文失败 - ${buildResult.error || buildResult.message || '未知错误'}`);
                            return;
                        }
                        
                        // 发送构建好的报文
                        response = await fetch('/api/scapy/send', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                packet_hex: buildResult.packet_hex,
                                interface: nic,
                                count: count,
                                interval: interval
                            })
                        });
                        break;
                }

                const result = await response.json();

                const actualCount = result.success_count ?? result.sent ?? count;
                const actualBytes = result.total_sent;
                if (result.success) {
                    addLog(`[发送] ✓ 成功 - 实际发送 ${actualCount} 次` +
                        (actualBytes !== undefined ? `，${actualBytes} bytes` : ''));
                    if (result.message) {
                        addLog(`[发送] ${result.message}`);
                    }
                } else {
                    addLog(`[发送] ✗ 失败 - ${result.message || result.error || '未知错误'}`);
                    if (result.success_count !== undefined || result.fail_count !== undefined) {
                        addLog(`[发送] 实际结果：成功 ${result.success_count || 0} 次，失败 ${result.fail_count || 0} 次` +
                            (actualBytes !== undefined ? `，已发送 ${actualBytes} bytes` : ''));
                    }
                }
            } catch (error) {
                addLog(`[发送] ✗ 错误 - ${error.message}`);
            }
        }

        // Build packet data from field values
        async function oneClickHandshake() {
            const handshakeBtn = document.getElementById('handshakeBtn');
            const targetIp = document.getElementById('targetIp').value || '192.168.1.1';
            const targetPort = parseInt(document.getElementById('targetPort').value) || 80;
            const mode = document.getElementById('sendModeSelect').value;
            const nic = document.getElementById('nicSelect').value;
            
            // 如果已有连接，则断开
            if (tcpConnId) {
                addLog(`[TCP握手] 正在断开连接...`);
                try {
                    const response = await fetch('/api/tcp/close', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            conn_id: tcpConnId
                        })
                    });
                    
                    const result = await response.json();
                    if (result.success) {
                        invalidateConnection('', false);
                        addLog(`[TCP握手] ✓ 已断开连接`);
                        refreshAdbStatus();
                    } else {
                        addLog(`[TCP握手] ✗ 断开失败 - ${result.message}`);
                    }
                } catch (error) {
                    addLog(`[TCP握手] ✗ 断开错误 - ${error.message}`);
                }
                return;
            }
            
            // Raw/Npcap 保持自组 Record；只有 Socket 执行真实 TLS 握手。
            const useTls = mode === 'socket' && selectedProtocols.includes('TLS');
            addLog(`[${useTls ? 'TLS' : 'TCP'}握手] 正在连接 ${targetIp}:${targetPort} (模式: ${mode})...`);
            if (useTls) addLog('[TLS] 最低版本 TLS 1.2，允许 TLS 1.3；默认不校验自签名证书');

            try {
                const response = await fetch('/api/tcp/handshake', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        target_ip: targetIp,
                        target_port: targetPort,
                        mode: mode,
                        interface: nic,
                        use_tls: useTls,
                        verify_tls: false
                    })
                });
                
                const result = await response.json();
                (result.preparation || []).forEach(message => addLog(`[ADB监听] ${message}`));
                if (result.adb_status) updateAdbStatus(result.adb_status);
                if (result.source_ip) {
                    addLog(`[TCP握手] 源地址: ${result.source_ip}，网卡: ${result.interface || nic || '系统默认'}`);
                }
                if (result.success) {
                    activateConnection(result);
                    addLog(`[TCP握手] ✓ 成功 - 连接ID: ${result.conn_id}, 状态: ${result.state}`);
                    if (result.message) {
                        addLog(`[TCP握手] ${result.message}`);
                    }
                    if (result.tls_enabled) {
                        addLog(`[TLS握手] ✓ ${result.tls_version} / ${result.cipher_suite}`);
                        addLog(`[TLS握手] 证书校验：${result.certificate_verified ? '已通过' : '未启用（台架自签名兼容模式）'}`);
                    }
                } else {
                    addLog(`[TCP握手] ✗ 失败 - ${result.message}`);
                }
            } catch (error) {
                addLog(`[TCP握手] ✗ 错误 - ${error.message}`);
            }
        }

        // 预留功能（待实现）
