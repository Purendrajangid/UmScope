import type { CallRecord, PacketDetailRecord, SmsRecord } from './types';

/**
 * Format raw hex string into a canonical 16-byte Wireshark-style Hex + ASCII dump.
 */
export function formatHexAsciiDump(hexStr: string): string {
  const clean = hexStr.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (!clean) return '(No raw binary bytes available for this input source)';

  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    bytes.push(parseInt(clean.slice(i, i + 2), 16));
  }

  const lines: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const slice = bytes.slice(offset, offset + 16);
    const addr = offset.toString(16).padStart(4, '0').toUpperCase();

    const hexLeft: string[] = [];
    const hexRight: string[] = [];
    for (let i = 0; i < 16; i++) {
      const h = i < slice.length ? slice[i].toString(16).padStart(2, '0').toUpperCase() : '  ';
      if (i < 8) hexLeft.push(h);
      else hexRight.push(h);
    }

    const ascii = slice
      .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
      .join('');

    lines.push(`${addr}  ${hexLeft.join(' ')}  ${hexRight.join(' ')}  |${ascii.padEnd(16, ' ')}|`);
  }

  return lines.join('\n');
}

/**
 * Render a discovered GSM SMS record in clean, forensic TEXT data format.
 */
export function formatSmsAsText(sms: SmsRecord, index?: number): string {
  const headerTag = index !== undefined ? `SMS DISCOVERY #${index + 1}` : sms.id;
  const flags: string[] = [];
  if (sms.isSilentType0) flags.push('SILENT TYPE 0 (TP-PID 0x40)');
  if (sms.isFlashClass0) flags.push('FLASH CLASS 0 (IMMEDIATE DISPLAY)');
  for (const f of sms.sensitiveFlags) flags.push(f);
  if (sms.multipartInfo) flags.push(`MULTIPART: ${sms.multipartInfo}`);

  const lines = [
    `========================================================================`,
    `${headerTag}  |  FRAME #${sms.frame}  |  ${sms.direction}`,
    `------------------------------------------------------------------------`,
    `Timestamp (SCTS) : ${sms.scts || sms.timestamp}`,
    `Sender (TP-OA)   : ${sms.sender || '(local handset / none)'}`,
    `Recipient (TP-DA): ${sms.recipient || sms.subscriber || '(local handset)'}`,
    `SMSC (RP-Addr)   : ${sms.smsc || '(not signaled)'}`,
    `Subscriber       : ${sms.subscriber || '(uncorrelated)'}`,
    `Protocol / DCS   : TP-PID ${sms.tpPid} | TP-DCS ${sms.tpDcs} | ${sms.encoding} (${sms.messageClass})`,
    `Ciphering State  : ${sms.cipherState}  [${sms.cipherRisk}]`,
    `Security Flags   : ${flags.length > 0 ? flags.join(' ; ') : 'None (Nominal)'}`,
    `Decoder Engine   : ${sms.decoder}`,
    `------------------------------------------------------------------------`,
    `DECODED MESSAGE TEXT:`,
    sms.text || '(empty user data payload)',
    `------------------------------------------------------------------------`,
    `RAW TP-UD HEX    : ${sms.rawHex ? sms.rawHex.toUpperCase() : '(none)'}`,
    `========================================================================`,
  ];

  return lines.join('\n');
}

/**
 * Render all discovered SMS messages as a single consolidated TEXT document.
 */
export function formatAllSmsAsText(messages: SmsRecord[], sourceFile: string): string {
  const header = [
    `UMSCOPE GSM SMS FORENSICS — TEXT EXPORT`,
    `Source Capture : ${sourceFile}`,
    `Total SMS PDUs : ${messages.length}`,
    ``,
  ].join('\n');

  if (messages.length === 0) {
    return `${header}No GSM SMS PDUs discovered in capture.`;
  }

  return `${header}${messages.map((m, idx) => formatSmsAsText(m, idx)).join('\n\n')}`;
}

/**
 * Render a voice call discovery (Calling Party -> Called Party) in plain-TEXT dossier format.
 */
export function formatCallAsText(call: CallRecord): string {
  const stepLines =
    call.lifecycleSteps.length > 0
      ? call.lifecycleSteps.map(
          (st) =>
            `  [Frame #${st.frame}] ${st.timestamp} | ${st.direction} | ${st.message}${st.detail ? ` — ${st.detail}` : ''}`
        )
      : [`  [Frame #${call.frame}] ${call.timestamp} | CC Setup`];

  return [
    `========================================================================`,
    `VOICE CALL DISCOVERY ${call.id}  |  SETUP FRAME #${call.frame}  |  ${call.direction}`,
    `------------------------------------------------------------------------`,
    `Calling Party (0x5C) : ${call.callingNumber || '-'} (${call.callingTon} · ${call.callingNpi})`,
    `CLIR Presentation    : ${call.callingPresentation || 'Default'}`,
    `Called Party  (0x5E) : ${call.calledNumber || '-'} (${call.calledTon} · ${call.calledNpi})`,
    `Connected Num (0x4C) : ${call.connectedNumber || '(not signaled)'}`,
    `E.164 MSISDN         : ${call.msisdn || '-'}`,
    `Subscriber           : ${call.subscriber || '(uncorrelated)'}`,
    `Radio Channel        : ${call.channel}`,
    `Lifecycle State      : ${call.callState}${call.durationSec !== null ? ` (${call.durationSec.toFixed(1)}s)` : ''}`,
    `Disconnect Cause     : ${call.causeLabel}`,
    `Ciphering State      : ${call.cipherState}  [${call.cipherRisk}]`,
    `Raw Calling BCD Hex  : ${call.rawCallingHex ? call.rawCallingHex.toUpperCase() : '-'}`,
    `Raw Called BCD Hex   : ${call.rawCalledHex ? call.rawCalledHex.toUpperCase() : '-'}`,
    `------------------------------------------------------------------------`,
    `CALL SIGNALING SEQUENCE:`,
    ...stepLines,
    `========================================================================`,
  ].join('\n');
}

/**
 * Render a full PacketDetailRecord into a clean plain-TEXT forensic packet report.
 */
export function formatPacketAsText(
  packet: PacketDetailRecord,
  title?: string,
  findingSummary?: Array<{ label: string; value: string }>
): string {
  const lines: string[] = [
    `========================================================================`,
    `${title ? `${title.toUpperCase()}  |  ` : ''}FRAME #${packet.frameNumber}  |  ${packet.protocolLayer} (${packet.messageLabel})`,
    `------------------------------------------------------------------------`,
    `Timestamp (UTC) : ${packet.timestamp}`,
    `Direction       : ${packet.direction}`,
    `Radio Channel   : ${packet.channel}`,
    `Capture Size    : ${packet.capturedBytes} bytes (${packet.linkTypeLabel})`,
  ];

  if (findingSummary && findingSummary.length > 0) {
    lines.push(`------------------------------------------------------------------------`);
    lines.push(`FINDING SUMMARY:`);
    for (const item of findingSummary) {
      lines.push(`  ${item.label.padEnd(20, ' ')} : ${item.value}`);
    }
  }

  for (const layer of packet.layers) {
    lines.push(`------------------------------------------------------------------------`);
    lines.push(`[${layer.name}] ${layer.summary}`);
    for (const f of layer.fields) {
      const hexSuffix = f.hex ? `  [0x${f.hex}]` : '';
      lines.push(`  - ${f.name}: ${f.value}${hexSuffix}`);
    }
  }

  if (packet.l3Hex) {
    lines.push(`------------------------------------------------------------------------`);
    lines.push(`3GPP LAYER 3 HEX + ASCII DUMP:`);
    lines.push(formatHexAsciiDump(packet.l3Hex));
  }

  if (packet.rawFrameHex) {
    lines.push(`------------------------------------------------------------------------`);
    lines.push(`FULL CAPTURED FRAME HEX + ASCII DUMP (${packet.capturedBytes} bytes):`);
    lines.push(formatHexAsciiDump(packet.rawFrameHex));
  }

  lines.push(`========================================================================`);
  return lines.join('\n');
}

function escapeHtml(raw: string): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Generate a tailored Wireshark / tshark display filter targeting discovered IMSIs,
 * weak ciphering, SMS, USSD, and TCH voice channels in the active capture.
 */
export function buildWiresharkDisplayFilter(report: import('./types').ForensicsReport): string {
  const clauses: string[] = [];
  if (report.smsMessages.length > 0) clauses.push('gsm_sms');
  if (report.calls.length > 0) clauses.push('gsm_a.dtap.msg_cc_type == 0x05');
  if ((report.ussdMessages?.length ?? 0) > 0) clauses.push('gsm_a.dtap.protocol_discriminator == 0x0b');
  if (report.cipherEvents.some((c) => c.status !== 'OK')) clauses.push('gsm_a.rr.msg_type == 0x35');
  if ((report.voiceFrameTotal ?? 0) > 0) clauses.push('gsmtap.chan_type == 0x10 || gsmtap.chan_type == 0x11');
  if (report.imsis.length > 0) {
    const sampleImsis = report.imsis
      .slice(0, 5)
      .map((i) => `e212.imsi == "${i.imsi}"`)
      .join(' || ');
    clauses.push(`(${sampleImsis})`);
  }
  return clauses.length > 0 ? clauses.join(' || ') : 'gsmtap || gsm_a || gsm_sms';
}

/**
 * Render a complete plain-TEXT forensic dossier across every UmScope module.
 */
export function formatFullForensicDossierText(
  report: import('./types').ForensicsReport,
  alertsOnly: boolean
): string {
  const lines: string[] = [
    `========================================================================`,
    `UMSCOPE — A FORENSIC SCOPE FOR THE GSM UM AIR INTERFACE${alertsOnly ? ' (ALERTS-ONLY)' : ''}`,
    `========================================================================`,
    `Source Capture  : ${report.metadata.sourceFile} (${report.metadata.sourceFormat})`,
    `File Size       : ${report.metadata.fileSizeBytes.toLocaleString()} bytes`,
    `Packets Scanned : ${report.metadata.totalPacketsInFile.toLocaleString()} (${report.metadata.analyzedFrames.toLocaleString()} GSM frames)`,
    `Generated (UTC) : ${report.metadata.parsedAt}`,
    `Alerts Summary  : CRITICAL=${report.metadata.alertCounts.CRITICAL} | HIGH=${report.metadata.alertCounts.HIGH} | MEDIUM=${report.metadata.alertCounts.MEDIUM} | LOW=${report.metadata.alertCounts.LOW}`,
    `Wireshark Filter: ${buildWiresharkDisplayFilter(report)}`,
    ``,
    `------------------------------------------------------------------------`,
    `1. SECURITY ANOMALIES & IMSI-CATCHER FINDINGS (${report.alerts.length})`,
    `------------------------------------------------------------------------`,
  ];

  if (report.alerts.length === 0) {
    lines.push('No security anomalies flagged.');
  } else {
    for (const a of report.alerts) {
      lines.push(`[${a.severity}] ${a.category} | Frame #${a.frame} | ${a.summary}`);
      lines.push(`    ${a.details}`);
    }
  }

  if (!alertsOnly) {
    lines.push(
      ``,
      `------------------------------------------------------------------------`,
      `2. SUBSCRIBERS & HARDWARE (${report.imsis.length} IMSIs · ${report.imeis.length} IMEIs · ${report.tmsiMappings.length} TMSI Mappings)`,
      `------------------------------------------------------------------------`
    );
    for (const i of report.imsis.slice(0, 100)) {
      lines.push(`IMSI ${i.imsi}  (Frames #${i.firstFrame}..#${i.lastFrame}, ${i.count}x)`);
    }
    for (const d of report.imeis.slice(0, 100)) {
      lines.push(`${d.type} ${d.value}  TAC ${d.tac} — ${d.vendor}`);
    }
    for (const m of report.tmsiMappings.slice(0, 100)) {
      lines.push(`TMSI ${m.tmsi} -> IMSI ${m.imsi}  [Frame #${m.frame}, ${m.sourceMessage}, ${m.confidence}]`);
    }

    lines.push(
      ``,
      `------------------------------------------------------------------------`,
      `3. DISCOVERED VOICE CALLS (${report.calls.length})`,
      `------------------------------------------------------------------------`
    );
    for (const c of report.calls) {
      lines.push(formatCallAsText(c));
    }

    lines.push(
      ``,
      `------------------------------------------------------------------------`,
      `4. DISCOVERED GSM SMS MESSAGES (${report.smsMessages.length})`,
      `------------------------------------------------------------------------`
    );
    report.smsMessages.forEach((s, idx) => {
      lines.push(formatSmsAsText(s, idx));
    });

    lines.push(
      ``,
      `------------------------------------------------------------------------`,
      `5. VOICE TRAFFIC STREAMS & TCH HANDOFFS (${report.voiceFrameTotal} frames · ${report.tchAssignments.length} handoffs)`,
      `------------------------------------------------------------------------`
    );
    for (const vs of report.voiceStreams) {
      lines.push(
        `${vs.id} | ${vs.channelType} ARFCN ${vs.arfcn}/TS ${vs.timeslot} | ${vs.direction} | ${vs.codec} | ${vs.frameCount} frames (~${vs.estimatedDurationSec.toFixed(2)}s) | ${vs.cipherState}`
      );
    }
    for (const ta of report.tchAssignments.slice(0, 100)) {
      lines.push(
        `Frame #${ta.frame} | ${ta.sourceChannel} -> ${ta.targetChannelType} TS ${ta.targetTimeslot} | ${ta.hopping ? `Hopping MAIO ${ta.maio}/HSN ${ta.hsn}` : `ARFCN ${ta.targetArfcn}`} | ${ta.speechMode}`
      );
    }

    lines.push(
      ``,
      `------------------------------------------------------------------------`,
      `6. BROADCAST PAGING, TIMING ADVANCE & USSD (${report.pagingStats?.totalRequests ?? 0} paging · ${report.immAssignmentTotal ?? 0} imm. assign · ${report.ussdMessages?.length ?? 0} USSD)`,
      `------------------------------------------------------------------------`
    );
    for (const u of report.ussdMessages ?? []) {
      lines.push(`USSD #${u.frame} | ${u.direction} | ${u.operation} | ${u.cipherState} | "${u.text}"`);
    }
    for (const p of (report.pagingEvents ?? []).slice(0, 50)) {
      lines.push(
        `Paging #${p.frame} | ${p.pagingType} | ${p.identityType} ${p.identity}${p.resolvedImsi && p.identityType === 'TMSI' ? ` (IMSI ${p.resolvedImsi})` : ''} | ARFCN ${p.arfcn}`
      );
    }
  }

  return lines.join('\n') + '\n';
}

/**
 * Render a standalone, print-ready HTML executive forensic report (safe escaped markup).
 */
export function formatForensicHtmlReport(
  report: import('./types').ForensicsReport,
  alertsOnly: boolean
): string {
  const wsFilter = buildWiresharkDisplayFilter(report);
  const alertsRows = report.alerts
    .map(
      (a) =>
        `<tr><td class="sev sev-${a.severity.toLowerCase()}">${escapeHtml(a.severity)}</td><td>${escapeHtml(a.category)}</td><td class="mono">#${escapeHtml(a.frame)}</td><td><strong>${escapeHtml(a.summary)}</strong><div class="sub">${escapeHtml(a.details)}</div></td></tr>`
    )
    .join('');

  const smsRows = report.smsMessages
    .map(
      (s) =>
        `<tr><td class="mono">#${escapeHtml(s.frame)}</td><td class="mono">${escapeHtml(s.direction)}</td><td class="mono">${escapeHtml(s.sender || '-')} → ${escapeHtml(s.recipient || s.subscriber || '-')}</td><td class="mono">${escapeHtml(s.cipherState)}</td><td>${escapeHtml(s.text || '(empty)')}</td></tr>`
    )
    .join('');

  const callRows = report.calls
    .map(
      (c) =>
        `<tr><td class="mono">#${escapeHtml(c.frame)}</td><td class="mono">${escapeHtml(c.direction)}</td><td class="mono">${escapeHtml(c.callingNumber || '-')}</td><td class="mono">${escapeHtml(c.calledNumber || '-')}</td><td class="mono">${escapeHtml(c.callState)}${c.durationSec !== null ? ` (${c.durationSec.toFixed(1)}s)` : ''}</td><td class="mono">${escapeHtml(c.cipherState)}</td></tr>`
    )
    .join('');

  const ussdRows = (report.ussdMessages ?? [])
    .map(
      (u) =>
        `<tr><td class="mono">#${escapeHtml(u.frame)}</td><td class="mono">${escapeHtml(u.direction)}</td><td class="mono">${escapeHtml(u.operation)}</td><td class="mono">${escapeHtml(u.cipherState)}</td><td class="mono">${escapeHtml(u.text || '-')}</td></tr>`
    )
    .join('');

  const towerRows = report.cellTowers
    .map(
      (t) =>
        `<tr><td class="mono">${escapeHtml(t.mcc)}</td><td class="mono">${escapeHtml(t.mnc)}</td><td class="mono">${escapeHtml(t.lac)}</td><td class="mono">${escapeHtml(t.cellId)}</td><td class="mono">${escapeHtml(t.arfcn)}</td><td class="mono">${t.packetCount}</td></tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>UmScope Forensic Report — ${escapeHtml(report.metadata.sourceFile)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 32px; line-height: 1.5; }
    h1 { font-size: 22px; margin: 0 0 4px; }
    h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: #334155; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin: 28px 0 12px; }
    .meta { font-size: 12px; color: #475569; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; }
    .kpi .k { font-size: 11px; color: #64748b; }
    .kpi .v { font-size: 20px; font-weight: 700; font-family: ui-monospace, monospace; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f8fafc; font-weight: 600; color: #475569; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .sub { color: #475569; margin-top: 2px; font-size: 11px; }
    .sev { font-weight: 700; font-family: ui-monospace, monospace; }
    .sev-critical { color: #b91c1c; }
    .sev-high { color: #c2410c; }
    .sev-medium { color: #b45309; }
    .sev-low { color: #334155; }
    .filter { background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px 12px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }
    @media print { body { padding: 16px; } h2 { page-break-after: avoid; } }
  </style>
</head>
<body>
  <h1>UmScope — A Forensic Scope for the GSM Um Air Interface${alertsOnly ? ' (Alerts-Only)' : ''}</h1>
  <div class="meta">Source: ${escapeHtml(report.metadata.sourceFile)} (${escapeHtml(report.metadata.sourceFormat)}) · ${report.metadata.totalPacketsInFile.toLocaleString()} packets · Generated ${escapeHtml(report.metadata.parsedAt)}</div>

  <div class="grid">
    <div class="kpi"><div class="k">Security Alerts</div><div class="v">${report.alerts.length}</div></div>
    <div class="kpi"><div class="k">Unique IMSIs / IMEIs</div><div class="v">${report.imsis.length} / ${report.imeis.length}</div></div>
    <div class="kpi"><div class="k">Calls / SMS PDUs</div><div class="v">${report.calls.length} / ${report.smsMessages.length}</div></div>
    <div class="kpi"><div class="k">Voice Frames / TCH Handoffs</div><div class="v">${(report.voiceFrameTotal ?? 0).toLocaleString()} / ${(report.tchAssignments?.length ?? 0).toLocaleString()}</div></div>
  </div>

  <div class="filter"><strong>Suggested Wireshark Display Filter:</strong> ${escapeHtml(wsFilter)}</div>

  <h2>Security Anomalies &amp; IMSI-Catcher Findings (${report.alerts.length})</h2>
  ${
    alertsRows
      ? `<table><thead><tr><th>Severity</th><th>Category</th><th>Frame</th><th>Finding</th></tr></thead><tbody>${alertsRows}</tbody></table>`
      : '<p class="meta">No security anomalies flagged.</p>'
  }

  ${
    alertsOnly
      ? ''
      : `
  <h2>Voice Call Flows (${report.calls.length})</h2>
  ${
    callRows
      ? `<table><thead><tr><th>Frame</th><th>Direction</th><th>Calling (0x5C)</th><th>Called (0x5E)</th><th>Lifecycle</th><th>Ciphering</th></tr></thead><tbody>${callRows}</tbody></table>`
      : '<p class="meta">No voice call setups recorded.</p>'
  }

  <h2>GSM SMS Transcripts (${report.smsMessages.length})</h2>
  ${
    smsRows
      ? `<table><thead><tr><th>Frame</th><th>Dir</th><th>Sender → Recipient</th><th>Cipher</th><th>Decoded Text</th></tr></thead><tbody>${smsRows}</tbody></table>`
      : '<p class="meta">No GSM SMS PDUs extracted.</p>'
  }

  <h2>USSD / Supplementary Services (${report.ussdMessages?.length ?? 0})</h2>
  ${
    ussdRows
      ? `<table><thead><tr><th>Frame</th><th>Direction</th><th>Operation</th><th>Cipher</th><th>Decoded USSD Payload</th></tr></thead><tbody>${ussdRows}</tbody></table>`
      : '<p class="meta">No USSD sessions extracted.</p>'
  }

  <h2>Observed Cell Towers (${report.cellTowers.length})</h2>
  ${
    towerRows
      ? `<table><thead><tr><th>MCC</th><th>MNC</th><th>LAC</th><th>Cell ID</th><th>ARFCN</th><th>Packets</th></tr></thead><tbody>${towerRows}</tbody></table>`
      : '<p class="meta">No cell broadcasts recorded.</p>'
  }
  `
  }
</body>
</html>`;
}

