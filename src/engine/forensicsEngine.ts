import {
  A5_ALGORITHMS,
  CC_CAUSE_CODES,
  decodeBcdDetailed,
  decodePartyNumber,
  decodeSmsPayload,
  formatUtcTimestamp,
  lookupTacVendor,
  normalizeHex,
  normalizeTmsi,
  parseIntAuto,
} from './decoders';
import type {
  AuthVector,
  CallRecord,
  CellTower,
  CipherEvent,
  CipherStatus,
  CommPairSummary,
  DissectedRow,
  FillFrameAuditSummary,
  ForensicsReport,
  GmmEventRecord,
  ImmediateAssignmentRecord,
  ImeiRecord,
  ImsiRecord,
  LacTransition,
  PacketDetailRecord,
  PagingRecord,
  RfMeasurementRecord,
  SecurityAlert,
  SeverityLevel,
  SmsRecord,
  SystemInfoProfile,
  TchAssignmentRecord,
  TimelineEvent,
  TmsiMapping,
  TmsiRecord,
  UssdRecord,
  VoiceFrameRecord,
  VoiceStreamSummary,
} from './types';

const SUSPICIOUS_LACS = new Set([0x0000, 0x0001, 0xfffe, 0xffff]);

interface ChannelContext {
  imsi: string;
  tmsi: string;
  ciphered: boolean;
  cipherLabel: string;
  cipherRisk: CipherStatus;
  lastTs: number;
}

interface ActiveCallTracker {
  record: CallRecord;
  setupEpoch: number;
  connectEpoch: number | null;
}

export function normalizeArfcn(raw: string): string {
  const val = parseIntAuto(raw);
  if (val === null) return raw.trim();
  return String(val & 0x3fff);
}

function classifySmsDcs(dcsRaw: string): {
  encoding: string;
  messageClass: string;
  isFlashClass0: boolean;
} {
  const dcs = parseIntAuto(dcsRaw);
  if (dcs === null) {
    return { encoding: 'GSM 7-bit', messageClass: 'None', isFlashClass0: false };
  }
  let encoding = 'GSM 7-bit';
  let messageClass = 'None';
  let isFlashClass0 = false;

  if ((dcs & 0xc0) === 0x00) {
    const alpha = (dcs >> 2) & 0x03;
    if (alpha === 0x01) encoding = '8-bit Binary';
    else if (alpha === 0x02) encoding = 'UCS-2 (UTF-16BE)';
    else encoding = 'GSM 7-bit';

    if ((dcs & 0x10) !== 0) {
      const cls = dcs & 0x03;
      if (cls === 0) {
        messageClass = 'Class 0 (Flash)';
        isFlashClass0 = true;
      } else if (cls === 1) messageClass = 'Class 1 (ME)';
      else if (cls === 2) messageClass = 'Class 2 (SIM)';
      else messageClass = 'Class 3 (TE)';
    }
  } else if ((dcs & 0xf0) === 0xf0) {
    encoding = (dcs & 0x04) !== 0 ? '8-bit Binary' : 'GSM 7-bit';
    const cls = dcs & 0x03;
    if (cls === 0) {
      messageClass = 'Class 0 (Flash)';
      isFlashClass0 = true;
    } else if (cls === 1) messageClass = 'Class 1 (ME)';
    else if (cls === 2) messageClass = 'Class 2 (SIM)';
    else messageClass = 'Class 3 (TE)';
  }

  return { encoding, messageClass, isFlashClass0 };
}

function detectSensitiveSmsFlags(text: string): string[] {
  const flags: string[] = [];
  if (!text) return flags;
  if (/\b(?:otp|code|pin|passcode|verification|2fa|token|mfa)\b/i.test(text) && /\b\d{4,8}\b/.test(text)) {
    flags.push('OTP / Verification Code');
  } else if (/\b\d{6}\b/.test(text) && /valid|expire|login|verify|auth|bank/i.test(text)) {
    flags.push('Auth Code');
  }
  if (/https?:\/\/\S+/i.test(text)) {
    flags.push('Embedded URL');
  }
  if (/\b(?:password|passwd|reset|credential|iban|swift|cvv)\b/i.test(text)) {
    flags.push('Sensitive Keyword');
  }
  return flags;
}

export function runForensicsAnalysis(
  rows: DissectedRow[],
  meta: {
    sourceFile: string;
    sourceFormat: 'PCAP' | 'PCAPNG' | 'TSHARK_TSV' | 'JSON';
    fileSizeBytes: number;
    totalPacketsInFile: number;
  }
): ForensicsReport {
  const imsis = new Map<string, ImsiRecord>();
  const imeis = new Map<string, ImeiRecord>();
  const tmsis = new Map<string, TmsiRecord>();
  const tmsiMap = new Map<string, TmsiMapping>();
  const calls: CallRecord[] = [];
  const smsMessages: SmsRecord[] = [];
  const voiceFrames: VoiceFrameRecord[] = [];
  const voiceStreamMap = new Map<string, VoiceStreamSummary & { signalSum: number }>();
  const tchAssignments: TchAssignmentRecord[] = [];
  const pagingEvents: PagingRecord[] = [];
  let totalPagingRequests = 0;
  let imsiPageCount = 0;
  let tmsiPageCount = 0;
  const uniquePagedImsis = new Set<string>();
  const uniquePagedTmsis = new Set<string>();
  const immAssignments: ImmediateAssignmentRecord[] = [];
  let immAssignmentTotal = 0;
  const ussdMessages: UssdRecord[] = [];
  const sysInfoMap = new Map<
    string,
    {
      arfcn: string;
      siTypesSeen: Set<string>;
      t3212Minutes: number | null;
      croDb: number | null;
      attAllowed: boolean | null;
      radioLinkTimeout: number | null;
      cellAllocationArfcns: Set<number>;
      neighborArfcns: Set<number>;
      firstFrame: string;
    }
  >();
  const rfMeasurements: RfMeasurementRecord[] = [];
  let rfMeasurementTotal = 0;
  const gmmEvents: GmmEventRecord[] = [];
  let totalLapdmFrames = 0;
  let static2bFillFrames = 0;
  let staticFillOnWeakCipher = 0;
  const staticFillSampleFrames: string[] = [];
  const cipherEvents: CipherEvent[] = [];
  const authVectors: AuthVector[] = [];
  const cellTowers = new Map<string, CellTower>();
  const lacTimeline: LacTransition[] = [];
  const timeline: TimelineEvent[] = [];
  const alerts: SecurityAlert[] = [];

  const protocolCounts: ForensicsReport['protocolCounts'] = {
    RR: 0,
    MM: 0,
    CC: 0,
    SMS: 0,
    BCCH: 0,
    OTHER: 0,
  };
  const packetsByFrame: Record<string, PacketDetailRecord> = {};

  const channelCtx = new Map<string, ChannelContext>();
  const activeCalls = new Map<string, ActiveCallTracker>();
  const pendingAuth = new Map<string, AuthVector[]>();
  const randOccurrences = new Map<string, Array<{ frame: string; epoch: number }>>();
  const arfcnCells = new Map<string, Set<string>>();
  const unencryptedImsiReqs: Array<{ frame: string; timestamp: string; channel: string }> = [];

  let lastImsi: { value: string; epoch: number } = { value: '', epoch: 0 };
  let alertSeq = 1;
  let callSeq = 1;
  let smsSeq = 1;
  let voiceStreamSeq = 1;
  let voiceFrameTotal = 0;

  const pushAlert = (a: Omit<SecurityAlert, 'id'>) => {
    alerts.push({ id: `ALT-${String(alertSeq++).padStart(3, '0')}`, ...a });
  };

  const getChannelKey = (row: DissectedRow): string => {
    const arfcn = row.arfcn ? normalizeArfcn(row.arfcn) : '';
    const ts = row.timeslot?.trim() ?? '';
    const sub = row.subSlot?.trim() ?? '';
    if (arfcn || ts) {
      return `ARFCN:${arfcn || '?'}/TS:${ts || '?'}/SS:${sub || '0'}`;
    }
    return 'GLOBAL';
  };

  const getCtx = (chKey: string): ChannelContext => {
    let ctx = channelCtx.get(chKey);
    if (!ctx) {
      ctx = {
        imsi: '',
        tmsi: '',
        ciphered: false,
        cipherLabel: 'Unencrypted (No Cipher Cmd)',
        cipherRisk: 'CRITICAL',
        lastTs: 0,
      };
      channelCtx.set(chKey, ctx);
    }
    return ctx;
  };

  const activeSubscriber = (chKey: string, epoch: number): string => {
    const ctx = getCtx(chKey);
    if (ctx.imsi) return `IMSI:${ctx.imsi}`;
    if (ctx.tmsi) {
      const mapped = tmsiMap.get(ctx.tmsi);
      if (mapped) return `TMSI:${ctx.tmsi} (IMSI:${mapped.imsi})`;
      return `TMSI:${ctx.tmsi}`;
    }
    if (lastImsi.value && Math.abs(epoch - lastImsi.epoch) <= 15) {
      return `IMSI:${lastImsi.value}`;
    }
    return '';
  };

  for (const row of rows) {
    const frame = row.frameNumber;
    const epoch = row.timeEpoch || Number(frame) || 0;
    const tsStr = formatUtcTimestamp(epoch);
    const chKey = getChannelKey(row);
    const ctx = getCtx(chKey);

    if (ctx.lastTs && epoch - ctx.lastTs > 45) {
      ctx.imsi = '';
      ctx.tmsi = '';
      ctx.ciphered = false;
      ctx.cipherLabel = 'Unencrypted (No Cipher Cmd)';
      ctx.cipherRisk = 'CRITICAL';
    }
    ctx.lastTs = epoch;

    const layer = row.protocolLayer ?? 'OTHER';
    protocolCounts[layer] += 1;
    let frameSev: TimelineEvent['severity'] = 'OK';
    if (row.packetDetail) {
      packetsByFrame[frame] = row.packetDetail;
    }

    // 1. Subscriber & Hardware Identification (IMSI / IMEI / TMSI)
    for (const imsi of row.imsis) {
      const existing = imsis.get(imsi);
      if (!existing) {
        imsis.set(imsi, { imsi, firstFrame: frame, lastFrame: frame, count: 1 });
      } else {
        existing.lastFrame = frame;
        existing.count += 1;
      }
      ctx.imsi = imsi;
      lastImsi = { value: imsi, epoch };

      if (row.mmTypes.includes(0x19) && ctx.tmsi && !tmsiMap.has(ctx.tmsi)) {
        tmsiMap.set(ctx.tmsi, {
          tmsi: ctx.tmsi,
          imsi,
          frame,
          timestamp: tsStr,
          sourceMessage: 'Identity Response (IMSI) following TMSI session',
          confidence: chKey !== 'GLOBAL' ? 'HIGH' : 'MEDIUM',
        });
      }
    }

    const hwItems: Array<{ value: string; kind: 'IMEI' | 'IMEISV' }> = [
      ...row.imeis.map((v) => ({ value: v, kind: 'IMEI' as const })),
      ...row.imeisvs.map((v) => ({ value: v, kind: 'IMEISV' as const })),
    ];
    for (const { value, kind } of hwItems) {
      const existing = imeis.get(value);
      if (!existing) {
        const info = lookupTacVendor(value);
        imeis.set(value, {
          value,
          type: kind,
          tac: info.tac,
          vendor: info.vendor,
          luhnValid: info.luhnValid,
          firstFrame: frame,
          count: 1,
        });
      } else {
        existing.count += 1;
      }
    }

    for (const rawTmsi of row.tmsis) {
      const tmsi = normalizeTmsi(rawTmsi);
      const existing = tmsis.get(tmsi);
      if (!existing) {
        tmsis.set(tmsi, { tmsi, firstFrame: frame, lastFrame: frame, count: 1 });
      } else {
        existing.lastFrame = frame;
        existing.count += 1;
      }

      const isLuAccept = row.mmTypes.includes(0x02);
      const isTmsiRealloc = row.mmTypes.includes(0x1a);

      if (isLuAccept || isTmsiRealloc) {
        const srcMsg = isTmsiRealloc ? 'TMSI Reallocation Command' : 'Location Updating Accept';
        let matchedImsi = '';
        let confidence: 'HIGH' | 'MEDIUM' | 'LOW' = 'LOW';
        if (row.imsis.length > 0) {
          matchedImsi = row.imsis[0];
          confidence = 'HIGH';
        } else if (ctx.imsi) {
          matchedImsi = ctx.imsi;
          confidence = chKey !== 'GLOBAL' ? 'HIGH' : 'MEDIUM';
        } else if (lastImsi.value && Math.abs(epoch - lastImsi.epoch) <= 10) {
          matchedImsi = lastImsi.value;
          confidence = 'MEDIUM';
        }

        if (matchedImsi) {
          tmsiMap.set(tmsi, {
            tmsi,
            imsi: matchedImsi,
            frame,
            timestamp: tsStr,
            sourceMessage: srcMsg,
            confidence,
          });
        }
      } else if (row.imsis.length > 0 && !tmsiMap.has(tmsi)) {
        tmsiMap.set(tmsi, {
          tmsi,
          imsi: row.imsis[0],
          frame,
          timestamp: tsStr,
          sourceMessage: 'Same-frame co-occurrence',
          confidence: 'HIGH',
        });
      }

      ctx.tmsi = tmsi;
    }

    // 2. Enhanced Calling Party & Called Party Metadata + CC Lifecycle Correlation
    const callKey = `${chKey}|TI:${row.ccTi ?? 0}`;
    const isCcSetup = row.ccTypes.includes(0x05);
    const hasPartyFields =
      row.clgPartyBcd.length > 0 || row.cldPartyBcd.length > 0 || row.msisdns.length > 0;

    if (isCcSetup || (hasPartyFields && !row.ccTypes.includes(0x07))) {
      const clgRaw = row.clgPartyBcd[0] ?? '';
      const cldRaw = row.cldPartyBcd[0] ?? '';
      const connRaw = row.connectedPartyBcd[0] ?? '';
      const msisdnRaw = row.msisdns[0] ?? '';

      const clg = clgRaw ? decodePartyNumber(clgRaw) : { number: '', source: 'none' };
      const cld = cldRaw ? decodePartyNumber(cldRaw) : { number: '', source: 'none' };
      const conn = connRaw ? decodePartyNumber(connRaw) : { number: '', source: 'none' };
      const msisdn = msisdnRaw ? decodePartyNumber(msisdnRaw) : { number: '', source: 'none' };

      const clgDetail =
        clgRaw && clg.source === 'bcd-decoder'
          ? decodeBcdDetailed(clgRaw, clgRaw.toLowerCase().startsWith('0x') ? true : undefined)
          : null;
      const cldDetail =
        cldRaw && cld.source === 'bcd-decoder'
          ? decodeBcdDetailed(cldRaw, cldRaw.toLowerCase().startsWith('0x') ? true : undefined)
          : null;

      const decoders = Array.from(
        new Set([clg.source, cld.source, msisdn.source].filter((s) => s !== 'none'))
      );

      const direction: CallRecord['direction'] =
        row.uplink === true
          ? 'MO (Outgoing)'
          : row.uplink === false
            ? 'MT (Incoming)'
            : 'Unknown';

      const callRec: CallRecord = {
        id: `CALL-${String(callSeq++).padStart(3, '0')}`,
        frame,
        timestamp: tsStr,
        direction,
        callingNumber: clg.number,
        callingTon: clgDetail?.tonLabel ?? (clg.number.startsWith('+') ? 'International (001)' : '-'),
        callingNpi: clgDetail?.npiLabel ?? (clg.number ? 'ISDN / E.164 Telephony (0001)' : '-'),
        callingPresentation: clgDetail?.presentationLabel ?? 'Default',
        rawCallingHex: normalizeHex(clgRaw),
        calledNumber: cld.number,
        calledTon: cldDetail?.tonLabel ?? (cld.number.startsWith('+') ? 'International (001)' : '-'),
        calledNpi: cldDetail?.npiLabel ?? (cld.number ? 'ISDN / E.164 Telephony (0001)' : '-'),
        rawCalledHex: normalizeHex(cldRaw),
        connectedNumber: conn.number,
        msisdn: msisdn.number,
        decoder: decoders.join(', ') || 'bcd-decoder',
        subscriber: activeSubscriber(chKey, epoch),
        channel: chKey,
        callState: 'Setup',
        causeLabel: '-',
        durationSec: null,
        cipherState: ctx.cipherLabel,
        cipherRisk: ctx.cipherRisk,
        relatedFrames:
          row.lapdmSegments && row.lapdmSegments.length > 0 ? [...row.lapdmSegments] : [frame],
        lifecycleSteps: [
          {
            frame,
            timestamp: tsStr,
            message: 'CC Setup',
            direction:
              row.uplink === true
                ? 'Uplink (MS -> BTS)'
                : row.uplink === false
                  ? 'Downlink (BTS -> MS)'
                  : 'Unknown',
            detail: `${clg.number || 'Unknown'} -> ${cld.number || 'Unknown'}`,
          },
        ],
      };
      calls.push(callRec);
      activeCalls.set(callKey, { record: callRec, setupEpoch: epoch, connectEpoch: null });

      if (ctx.cipherRisk === 'CRITICAL') frameSev = 'HIGH';
    } else if (row.ccTypes.length > 0) {
      const tracker = activeCalls.get(callKey);
      if (tracker) {
        const stepDir =
          row.uplink === true
            ? 'Uplink (MS -> BTS)'
            : row.uplink === false
              ? 'Downlink (BTS -> MS)'
              : 'Unknown';
        if (!tracker.record.relatedFrames.includes(frame)) {
          tracker.record.relatedFrames.push(frame);
        }
        if (row.ccTypes.includes(0x01)) {
          tracker.record.callState = 'Alerting';
          tracker.record.lifecycleSteps.push({
            frame,
            timestamp: tsStr,
            message: 'CC Alerting',
            direction: stepDir,
            detail: 'Ringing / remote party alerted',
          });
        }
        if (row.ccTypes.includes(0x07)) {
          tracker.record.callState = 'Connected';
          tracker.connectEpoch = epoch;
          if (row.connectedPartyBcd[0] && !tracker.record.connectedNumber) {
            tracker.record.connectedNumber = decodePartyNumber(row.connectedPartyBcd[0]).number;
          }
          tracker.record.lifecycleSteps.push({
            frame,
            timestamp: tsStr,
            message: 'CC Connect',
            direction: stepDir,
            detail: tracker.record.connectedNumber
              ? `Connected: ${tracker.record.connectedNumber}`
              : 'Call answered',
          });
        }
        if (row.ccTypes.includes(0x25) || row.ccTypes.includes(0x2d) || row.ccTypes.includes(0x2a)) {
          if (tracker.connectEpoch !== null && epoch >= tracker.connectEpoch) {
            tracker.record.callState = 'Completed';
            tracker.record.durationSec = Math.round((epoch - tracker.connectEpoch) * 10) / 10;
          } else {
            tracker.record.callState = 'Disconnected';
          }
          if (row.ccCause !== undefined) {
            tracker.record.causeLabel = `${row.ccCause} (${CC_CAUSE_CODES[row.ccCause] ?? 'Cause'})`;
          }
          tracker.record.lifecycleSteps.push({
            frame,
            timestamp: tsStr,
            message: row.ccTypes.includes(0x25)
              ? 'CC Disconnect'
              : row.ccTypes.includes(0x2d)
                ? 'CC Release'
                : 'CC Release Complete',
            direction: stepDir,
            detail:
              tracker.record.causeLabel !== '-'
                ? `Cause ${tracker.record.causeLabel}`
                : 'Call cleared',
          });
        }
      }
    }

    // 3. Enhanced GSM SMS Extraction, Metadata & Critical Security Triage
    if (row.smsOa || row.smsDa || row.smsScts || row.smsText || row.smsTpUd) {
      const { text, decoder } = decodeSmsPayload(
        row.smsText ?? '',
        row.smsTpUd ?? '',
        row.smsDcs ?? '',
        row.smsUdl ?? '',
        row.smsUdhi ?? ''
      );
      const oa = row.smsOa ? decodePartyNumber(row.smsOa).number : '';
      const da = row.smsDa ? decodePartyNumber(row.smsDa).number : '';
      const pidNum = parseIntAuto(row.smsPid ?? '');
      const isSilentType0 = pidNum === 0x40;
      const dcsInfo = classifySmsDcs(row.smsDcs ?? '');
      const sensitiveFlags = detectSensitiveSmsFlags(text);
      const multipartInfo = row.smsUdhConcat
        ? `Part ${row.smsUdhConcat.part}/${row.smsUdhConcat.total} (ref 0x${row.smsUdhConcat.ref.toString(16).toUpperCase()})`
        : '';

      const direction: SmsRecord['direction'] =
        row.smsDirection === 'MT'
          ? 'MT (Deliver)'
          : row.smsDirection === 'MO'
            ? 'MO (Submit)'
            : oa
              ? 'MT (Deliver)'
              : da
                ? 'MO (Submit)'
                : 'Unknown';

      const smsRec: SmsRecord = {
        id: `SMS-${String(smsSeq++).padStart(3, '0')}`,
        frame,
        timestamp: tsStr,
        direction,
        sender: oa,
        recipient: da,
        smsc: row.smsSmsc ?? '',
        scts: row.smsScts ?? '',
        text,
        rawHex: normalizeHex(row.smsTpUd ?? ''),
        decoder,
        encoding: dcsInfo.encoding,
        tpPid: row.smsPid || '0x00',
        tpDcs: row.smsDcs || '0x00',
        messageClass: dcsInfo.messageClass,
        isSilentType0,
        isFlashClass0: dcsInfo.isFlashClass0,
        hasSensitiveContent: sensitiveFlags.length > 0,
        sensitiveFlags,
        multipartInfo,
        cipherState: ctx.cipherLabel,
        cipherRisk: ctx.cipherRisk,
        subscriber: activeSubscriber(chKey, epoch),
        relatedFrames: row.lapdmSegments && row.lapdmSegments.length > 0 ? row.lapdmSegments : [frame],
      };
      smsMessages.push(smsRec);

      // Generate Critical GSM SMS Security Alerts
      if (isSilentType0) {
        frameSev = 'CRITICAL';
        pushAlert({
          severity: 'CRITICAL',
          category: 'SMS_SECURITY',
          frame,
          timestamp: tsStr,
          summary: 'Silent Type 0 SMS (TP-PID 0x40) detected',
          details: `Stealth Type 0 SMS from ${oa || 'unknown'} on ${chKey}. Handsets silently acknowledge Type 0 SMS without user notification—commonly used for covert location pings.`,
        });
      }
      if (dcsInfo.isFlashClass0) {
        frameSev = frameSev === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
        pushAlert({
          severity: 'HIGH',
          category: 'SMS_SECURITY',
          frame,
          timestamp: tsStr,
          summary: 'Class 0 Flash SMS detected',
          details: `Flash SMS (DCS ${smsRec.tpDcs}) from ${oa || 'unknown'} displays directly on screen without standard inbox storage.`,
        });
      }
      if (sensitiveFlags.length > 0 && ctx.cipherRisk !== 'OK') {
        frameSev = 'CRITICAL';
        pushAlert({
          severity: 'CRITICAL',
          category: 'SMS_SECURITY',
          frame,
          timestamp: tsStr,
          summary: `Sensitive SMS (${sensitiveFlags.join(', ')}) exposed over ${ctx.cipherLabel}`,
          details: `SMS from ${oa || 'unknown'} to ${da || activeSubscriber(chKey, epoch) || 'handset'} carried sensitive data (${sensitiveFlags.join(', ')}) without strong ciphering.`,
        });
      } else if (ctx.cipherRisk === 'CRITICAL' && !isSilentType0) {
        frameSev = 'HIGH';
        pushAlert({
          severity: 'HIGH',
          category: 'SMS_SECURITY',
          frame,
          timestamp: tsStr,
          summary: `Cleartext GSM SMS transmitted over ${ctx.cipherLabel}`,
          details: `SMS ${direction} (${oa || da || 'party'}) on ${chKey} was intercepted in cleartext without A5/3 encryption.`,
        });
      }
    }

    // 4. Ciphering & Encryption Audit (A5/0, A5/1, A5/2, A5/3+)
    if (row.rrTypes.includes(0x35) || row.rrSc.length > 0 || row.rrAlgId.length > 0) {
      const sc = row.rrSc.length > 0 ? row.rrSc[0] : row.rrAlgId.length > 0 ? 1 : 0;
      const algId = row.rrAlgId.length > 0 ? row.rrAlgId[0] : null;
      let algorithm = 'Unknown';
      let status: CipherStatus = 'OK';

      if (sc === 0) {
        algorithm = 'A5/0 (No Encryption / Cleartext)';
        status = 'CRITICAL';
        ctx.ciphered = false;
        ctx.cipherLabel = 'A5/0 (Cleartext)';
        ctx.cipherRisk = 'CRITICAL';
        frameSev = 'CRITICAL';
        pushAlert({
          severity: 'CRITICAL',
          category: 'CIPHERING',
          frame,
          timestamp: tsStr,
          summary: 'Cleartext A5/0 Cipher Mode Command detected',
          details: `Cipher Mode Command set SC=0 (unencrypted) on ${chKey}. Strong indicator of encryption downgrade, rogue BTS, or misconfigured network.`,
        });
      } else {
        algorithm = algId !== null ? (A5_ALGORITHMS[algId] ?? `Unknown (alg_id=${algId})`) : 'Unknown';
        ctx.ciphered = true;
        ctx.cipherLabel = algorithm;
        if (algId === 1) {
          status = 'CRITICAL';
          ctx.cipherRisk = 'CRITICAL';
          frameSev = 'CRITICAL';
          pushAlert({
            severity: 'CRITICAL',
            category: 'CIPHERING',
            frame,
            timestamp: tsStr,
            summary: 'Deprecated A5/2 cipher downgrade detected',
            details: `Cipher Mode Command selected A5/2 on ${chKey}. A5/2 is cryptographically broken in real time and prohibited by 3GPP.`,
          });
        } else if (algId === 0) {
          status = 'WARNING';
          ctx.cipherRisk = 'WARNING';
          frameSev = 'HIGH';
          pushAlert({
            severity: 'HIGH',
            category: 'CIPHERING',
            frame,
            timestamp: tsStr,
            summary: 'Weak legacy A5/1 ciphering in use',
            details: `Cipher Mode Command selected A5/1 on ${chKey}; susceptible to rainbow-table / time-memory trade-off attacks.`,
          });
        } else {
          status = 'OK';
          ctx.cipherRisk = 'OK';
        }
      }

      cipherEvents.push({
        frame,
        timestamp: tsStr,
        sc,
        algorithm,
        status,
        channel: chKey,
        subscriber: activeSubscriber(chKey, epoch),
      });
    }

    // 5. Authentication Vector Extraction (RAND / SRES)
    for (const rawRand of row.rands) {
      const rand = normalizeHex(rawRand);
      if (!rand) continue;
      const vec: AuthVector = {
        reqFrame: frame,
        respFrame: '',
        timestamp: tsStr,
        rand,
        sres: '',
        subscriber: activeSubscriber(chKey, epoch),
        replayed: false,
      };
      authVectors.push(vec);
      const q = pendingAuth.get(chKey) ?? [];
      q.push(vec);
      pendingAuth.set(chKey, q);

      const occ = randOccurrences.get(rand) ?? [];
      occ.push({ frame, epoch });
      randOccurrences.set(rand, occ);
    }

    for (const rawSres of row.sress) {
      const sres = normalizeHex(rawSres);
      if (!sres) continue;
      let matched: AuthVector | undefined;
      const chQueue = pendingAuth.get(chKey);
      if (chQueue && chQueue.length > 0) {
        matched = chQueue.shift();
      } else {
        for (const q of pendingAuth.values()) {
          if (q.length > 0) {
            matched = q.shift();
            break;
          }
        }
      }

      if (matched) {
        matched.respFrame = frame;
        matched.sres = sres;
        if (!matched.subscriber) matched.subscriber = activeSubscriber(chKey, epoch);
      } else {
        authVectors.push({
          reqFrame: '',
          respFrame: frame,
          timestamp: tsStr,
          rand: '',
          sres,
          subscriber: activeSubscriber(chKey, epoch),
          replayed: false,
        });
      }
    }

    // 6. Cell Tower Fingerprinting & Unencrypted Identity Request Tracking
    if (row.mmTypes.includes(0x18) && row.idTypes.includes(1) && !ctx.ciphered) {
      unencryptedImsiReqs.push({ frame, timestamp: tsStr, channel: chKey });
      frameSev = 'MEDIUM';
    }

    if (row.mccs.length || row.mncs.length || row.lacs.length || row.cellIds.length) {
      const mcc = row.mccs[0] ?? '-';
      const mnc = row.mncs[0] ?? '-';
      const lacRaw = row.lacs[0] ?? '-';
      const ciRaw = row.cellIds[0] ?? '-';
      const arfcn = row.arfcn ? normalizeArfcn(row.arfcn) : '-';

      const lacInt = lacRaw !== '-' ? parseIntAuto(lacRaw) : null;
      const ciInt = ciRaw !== '-' ? parseIntAuto(ciRaw) : null;
      const lacFmt = lacInt !== null ? `${lacInt} (0x${lacInt.toString(16).toUpperCase().padStart(4, '0')})` : lacRaw;
      const ciFmt = ciInt !== null ? `${ciInt} (0x${ciInt.toString(16).toUpperCase().padStart(4, '0')})` : ciRaw;

      const towerKey = `${mcc}|${mnc}|${lacFmt}|${ciFmt}|${arfcn}`;
      const existing = cellTowers.get(towerKey);
      if (!existing) {
        cellTowers.set(towerKey, {
          mcc,
          mnc,
          lac: lacFmt,
          cellId: ciFmt,
          arfcn,
          firstSeenFrame: frame,
          lastSeenFrame: frame,
          packetCount: 1,
        });
      } else {
        existing.lastSeenFrame = frame;
        existing.packetCount += 1;
      }

      if (lacInt !== null) {
        const lastLac = lacTimeline[lacTimeline.length - 1];
        if (!lastLac || lastLac.lac !== lacFmt || lastLac.cellId !== ciFmt || lacTimeline.length < 250) {
          lacTimeline.push({ frame, timestamp: tsStr, lac: lacFmt, cellId: ciFmt, arfcn });
        }
      }
      if (arfcn !== '-' && lacFmt !== '-' && ciFmt !== '-') {
        const set = arfcnCells.get(arfcn) ?? new Set<string>();
        set.add(`${lacFmt} / CI ${ciFmt}`);
        arfcnCells.set(arfcn, set);
      }
    }

    // 6. Voice Traffic Data Frames (TCH/F, TCH/H, VOICE_F, VOICE_H) & RR TCH Assignments
    if (row.tchAssignment) {
      const ta = row.tchAssignment;
      tchAssignments.push({
        frame,
        timestamp: tsStr,
        sourceChannel: chKey,
        targetTimeslot: ta.targetTimeslot,
        targetChannelType: ta.targetChannelType,
        hopping: ta.hopping,
        targetArfcn: ta.targetArfcn,
        maio: ta.maio,
        hsn: ta.hsn,
        speechMode: ta.speechMode,
        cipherState: ctx.cipherLabel,
      });
    }

    if (row.voiceFrame) {
      const vf = row.voiceFrame;
      voiceFrameTotal += 1;
      const dir: VoiceFrameRecord['direction'] =
        row.uplink === true
          ? 'Uplink (MS -> BTS)'
          : row.uplink === false
            ? 'Downlink (BTS -> MS)'
            : 'Unknown';
      const arfcnStr = row.arfcn ? normalizeArfcn(row.arfcn) : '-';
      const tsField = row.timeslot ?? '-';
      const ssField = row.subSlot ?? '0';
      const vfCipherState = !vf.isEncrypted ? 'Cleartext Speech Frame' : ctx.cipherLabel;
      const vfCipherRisk: CipherStatus = !vf.isEncrypted ? 'CRITICAL' : ctx.cipherRisk;

      if (voiceFrames.length < 500) {
        voiceFrames.push({
          frame,
          timestamp: tsStr,
          epochSec: epoch,
          direction: dir,
          arfcn: arfcnStr,
          timeslot: tsField,
          subSlot: ssField,
          gsmFn: vf.gsmFn,
          channelType: vf.channelType,
          codec: vf.codec,
          isEncrypted: vf.isEncrypted,
          isExportableGsmFr: vf.isExportableGsmFr,
          payloadBytes: vf.payloadBytes,
          payloadHex: vf.payloadHex,
          signalDbm: vf.signalDbm,
          snrDb: vf.snrDb,
          cipherState: vfCipherState,
          cipherRisk: vfCipherRisk,
        });
      }

      const streamKey = `${arfcnStr}|TS:${tsField}|SS:${ssField}|${dir}|${vf.subType}`;
      let stream = voiceStreamMap.get(streamKey);
      if (!stream) {
        stream = {
          id: `TCH-${String(voiceStreamSeq++).padStart(3, '0')}`,
          arfcn: arfcnStr,
          timeslot: tsField,
          subSlot: ssField,
          direction: dir,
          channelType: vf.channelType,
          codec: vf.codec,
          frameCount: 0,
          estimatedDurationSec: 0,
          totalPayloadBytes: 0,
          firstFrame: frame,
          lastFrame: frame,
          sampleFrames: [],
          avgSignalDbm: vf.signalDbm,
          cipherState: vfCipherState,
          cipherRisk: vfCipherRisk,
          isExportableGsmFr: vf.isExportableGsmFr,
          gsmFrHexFrames: [],
          signalSum: 0,
        };
        voiceStreamMap.set(streamKey, stream);
      }
      stream.frameCount += 1;
      stream.estimatedDurationSec = Math.round(stream.frameCount * 20) / 1000;
      stream.totalPayloadBytes += vf.payloadBytes;
      stream.lastFrame = frame;
      stream.signalSum += vf.signalDbm;
      stream.avgSignalDbm = Math.round(stream.signalSum / stream.frameCount);
      if (stream.sampleFrames.length < 25) {
        stream.sampleFrames.push(frame);
      }
      if (vf.isExportableGsmFr && stream.gsmFrHexFrames.length < 15000) {
        stream.isExportableGsmFr = true;
        stream.gsmFrHexFrames.push(vf.payloadHex);
      }
      if (!vf.isEncrypted) {
        stream.cipherRisk = 'CRITICAL';
        stream.cipherState = 'Cleartext Speech Frame';
      }
    }

    // ---- Paging Requests (RR Type 1 / 2 / 3) ----
    if (row.pagingEntries && row.pagingEntries.length > 0) {
      totalPagingRequests += 1;
      for (const pe of row.pagingEntries) {
        if (pe.identityType === 'IMSI') {
          imsiPageCount += 1;
          uniquePagedImsis.add(pe.identity);
          frameSev = frameSev === 'OK' ? 'MEDIUM' : frameSev;
        } else {
          tmsiPageCount += 1;
          uniquePagedTmsis.add(pe.identity);
        }
        if (pagingEvents.length < 2000) {
          pagingEvents.push({
            frame,
            timestamp: tsStr,
            arfcn: normalizeArfcn(row.arfcn ?? ''),
            pagingType: pe.pagingType,
            identityType: pe.identityType,
            identity: pe.identity,
            channelNeeded: pe.channelNeeded,
            resolvedImsi: pe.identityType === 'IMSI' ? pe.identity : '',
          });
        }
      }
    }

    // ---- Immediate Assignments (RR 0x3F + Timing Advance) ----
    if (row.immAssignment) {
      immAssignmentTotal += 1;
      const ia = row.immAssignment;
      if (immAssignments.length < 2000) {
        immAssignments.push({
          frame,
          timestamp: tsStr,
          sourceArfcn: normalizeArfcn(row.arfcn ?? ''),
          isGprsTbf: ia.isGprsTbf,
          channelType: ia.channelType,
          timeslot: ia.timeslot,
          hopping: ia.hopping,
          targetArfcn: ia.targetArfcn,
          maio: ia.maio,
          hsn: ia.hsn,
          timingAdvance: ia.timingAdvance,
          estimatedDistanceMeters: Math.round(ia.timingAdvance * 553.85),
          requestReference: ia.requestReference,
        });
      }
    }

    // ---- Supplementary Services / USSD (PD = 0x0B) ----
    if (row.ussd) {
      const u = row.ussd;
      const uCipherState = ctx.cipherLabel;
      const uCipherRisk: CipherStatus = ctx.ciphered ? ctx.cipherRisk : 'CRITICAL';
      const uSub = ctx.imsi || ctx.tmsi || '';
      if (uCipherRisk !== 'OK') {
        frameSev = uCipherRisk === 'CRITICAL' ? 'HIGH' : 'MEDIUM';
      }
      ussdMessages.push({
        id: `USSD-${ussdMessages.length + 1}`,
        frame,
        timestamp: tsStr,
        direction: u.direction,
        messageType: u.messageType,
        operation: u.operation,
        dcs: u.dcs,
        text: u.text,
        rawHex: u.rawHex,
        channel: chKey,
        subscriber: uSub,
        cipherState: uCipherState,
        cipherRisk: uCipherRisk,
      });
    }

    // ---- System Information 1-6 Aggregation (Cell Allocation, Neighbors, T3212, CRO) ----
    if (row.sysInfo) {
      const si = row.sysInfo;
      const arfcnKey = row.arfcn ? normalizeArfcn(row.arfcn) : 'Unknown';
      let prof = sysInfoMap.get(arfcnKey);
      if (!prof) {
        prof = {
          arfcn: arfcnKey,
          siTypesSeen: new Set<string>(),
          t3212Minutes: null,
          croDb: null,
          attAllowed: null,
          radioLinkTimeout: null,
          cellAllocationArfcns: new Set<number>(),
          neighborArfcns: new Set<number>(),
          firstFrame: frame,
        };
        sysInfoMap.set(arfcnKey, prof);
      }
      prof.siTypesSeen.add(si.siType);
      if (si.t3212Minutes !== undefined) prof.t3212Minutes = si.t3212Minutes;
      if (si.croDb !== undefined) prof.croDb = si.croDb;
      if (si.attAllowed !== undefined) prof.attAllowed = si.attAllowed;
      if (si.radioLinkTimeout !== undefined) prof.radioLinkTimeout = si.radioLinkTimeout;
      if (si.arfcns && si.arfcns.length > 0) {
        if (si.siType === 'SI1') {
          for (const a of si.arfcns) prof.cellAllocationArfcns.add(a);
        } else {
          for (const a of si.arfcns) prof.neighborArfcns.add(a);
        }
      }
    }

    // ---- SACCH RR Measurement Reports (RxLev dBm / RxQual BER) ----
    if (row.rfMeasurement) {
      rfMeasurementTotal += 1;
      if (rfMeasurements.length < 1000) {
        rfMeasurements.push({
          frame,
          timestamp: tsStr,
          epochSec: epoch,
          arfcn: row.arfcn ? normalizeArfcn(row.arfcn) : '-',
          timeslot: row.timeslot ?? '-',
          rxlevFullDbm: row.rfMeasurement.rxlevFull,
          rxlevSubDbm: row.rfMeasurement.rxlevSub,
          rxqualFull: row.rfMeasurement.rxqualFull,
          rxqualSub: row.rfMeasurement.rxqualSub,
          dtxUsed: row.rfMeasurement.dtxUsed,
          neighborCount: row.rfMeasurement.neighborCount,
        });
      }
    }

    // ---- GPRS Mobility Management & Session Management (PD = 0x08 / 0x0A) ----
    if (row.gmmEvent) {
      if (gmmEvents.length < 1000) {
        gmmEvents.push({
          frame,
          timestamp: tsStr,
          direction:
            row.uplink === true
              ? 'Uplink (MS -> BTS)'
              : row.uplink === false
                ? 'Downlink (BTS -> MS)'
                : 'Unknown',
          protocol: row.gmmEvent.protocol,
          messageType: row.gmmEvent.messageType,
          identity: row.gmmEvent.identity || activeSubscriber(chKey, epoch) || '-',
          rai: row.gmmEvent.rai || '-',
          channel: chKey,
        });
      }
    }

    // ---- Defensive L2 Fill-Frame Randomization Audit (3GPP TS 44.006 §5.2) ----
    if (layer !== 'BCCH' && !row.voiceFrame && !row.pagingEntries && !row.immAssignment) {
      totalLapdmFrames += 1;
      if (row.staticFillFrame) {
        static2bFillFrames += 1;
        if (ctx.cipherRisk === 'WARNING' || (ctx.ciphered && ctx.cipherRisk === 'CRITICAL')) {
          staticFillOnWeakCipher += 1;
        }
        if (staticFillSampleFrames.length < 15) {
          staticFillSampleFrames.push(frame);
        }
      }
    }

    // Record Timeline Event (always include CC, SMS, USSD, RR, MM and alerts; avoid flooding SVG with 200k identical BCCH/TCH/Paging bursts)
    const isCriticalTimeline =
      layer === 'SMS' || layer === 'CC' || Boolean(row.ussd) || Boolean(row.gmmEvent) || frameSev !== 'OK';
    const isImportantNonBcch =
      layer !== 'BCCH' &&
      !row.voiceFrame &&
      !row.rfMeasurement &&
      !row.pagingEntries &&
      !row.immAssignment &&
      timeline.length < 600;
    const isFirstOrShiftBcch =
      layer === 'BCCH' && (timeline.length < 60 || Boolean(row.packetDetail));
    const isFirstVoiceInStream =
      Boolean(row.voiceFrame) && voiceFrameTotal <= 20;
    if (isCriticalTimeline || isImportantNonBcch || isFirstOrShiftBcch || isFirstVoiceInStream) {
      timeline.push({
        frame,
        epochSec: epoch,
        timestamp: tsStr,
        layer,
        label: row.messageLabel ?? `${layer} Frame`,
        channel: chKey,
        severity: frameSev,
      });
    }
  }

  // ---- Cross-Frame Heuristic Anomaly Detection ----
  const replayedRands = new Set<string>();
  for (const [rand, occurrences] of randOccurrences.entries()) {
    if (occurrences.length > 1) {
      replayedRands.add(rand);
      const frameList = occurrences.slice(0, 8).map((o) => `#${o.frame}`).join(', ');
      const extra = occurrences.length > 8 ? ` (+${occurrences.length - 8} more)` : '';
      pushAlert({
        severity: 'CRITICAL',
        category: 'AUTH_REPLAY',
        frame: occurrences[0].frame,
        timestamp: formatUtcTimestamp(occurrences[0].epoch),
        summary: `Duplicate/Replayed RAND challenge detected (${occurrences.length}x)`,
        details: `RAND ${rand} appeared in frames ${frameList}${extra}. Repeated authentication challenges are a primary indicator of active SIM cloning or COMP128 collision harvesting.`,
      });
    }
  }
  for (const vec of authVectors) {
    if (vec.rand && replayedRands.has(vec.rand)) {
      vec.replayed = true;
      const tEv = timeline.find((e) => e.frame === vec.reqFrame);
      if (tEv) tEv.severity = 'CRITICAL';
    }
  }

  if (unencryptedImsiReqs.length >= 2) {
    const framesStr = unencryptedImsiReqs.slice(0, 8).map((r) => `#${r.frame}`).join(', ');
    pushAlert({
      severity: 'CRITICAL',
      category: 'IMSI_CATCHER',
      frame: unencryptedImsiReqs[0].frame,
      timestamp: unencryptedImsiReqs[0].timestamp,
      summary: `Repeated unencrypted Identity Request (IMSI) (${unencryptedImsiReqs.length}x)`,
      details: `Observed ${unencryptedImsiReqs.length} cleartext IMSI requests in frames ${framesStr}. Active IMSI-catchers force subscribers to disclose permanent IMSIs before ciphering.`,
    });
  } else if (unencryptedImsiReqs.length === 1) {
    pushAlert({
      severity: 'MEDIUM',
      category: 'IMSI_CATCHER',
      frame: unencryptedImsiReqs[0].frame,
      timestamp: unencryptedImsiReqs[0].timestamp,
      summary: 'Unencrypted Identity Request (IMSI) observed',
      details: `Cleartext IMSI request on ${unencryptedImsiReqs[0].channel} prior to ciphering activation.`,
    });
  }

  const flaggedLacs = new Set<string>();
  const flaggedPlmns = new Set<string>();
  for (const tower of cellTowers.values()) {
    if (tower.lac !== '-' && !flaggedLacs.has(tower.lac)) {
      const lacNum = parseIntAuto(tower.lac.split(' ')[0]);
      if (lacNum !== null && SUSPICIOUS_LACS.has(lacNum)) {
        flaggedLacs.add(tower.lac);
        pushAlert({
          severity: 'HIGH',
          category: 'CELL_ANOMALY',
          frame: tower.firstSeenFrame,
          timestamp: '-',
          summary: `Reserved or default LAC value ${tower.lac}`,
          details: `Cell MCC=${tower.mcc} MNC=${tower.mnc} CI=${tower.cellId} ARFCN=${tower.arfcn} broadcasts a reserved/default LAC often seen in lab or rogue BTS deployments.`,
        });
      }
    }
    const plmnKey = `${tower.mcc}-${tower.mnc}`;
    if (
      (plmnKey === '001-01' || plmnKey === '001-001' || plmnKey === '1-1') &&
      !flaggedPlmns.has(plmnKey)
    ) {
      flaggedPlmns.add(plmnKey);
      pushAlert({
        severity: 'HIGH',
        category: 'CELL_ANOMALY',
        frame: tower.firstSeenFrame,
        timestamp: '-',
        summary: `3GPP Test PLMN (${plmnKey}) detected`,
        details: 'MCC 001 / MNC 01 is the 3GPP test network identifier commonly advertised by SDR / OpenBTS rogue base stations.',
      });
    }
  }

  let lacChanges = 0;
  let prevLac = '';
  const distinctLacs = new Set<string>();
  const changeFrames: string[] = [];
  for (const item of lacTimeline) {
    distinctLacs.add(item.lac);
    if (prevLac && item.lac !== prevLac) {
      lacChanges += 1;
      changeFrames.push(`#${item.frame}`);
    }
    prevLac = item.lac;
  }
  if (lacChanges >= 3 || distinctLacs.size >= 4) {
    pushAlert({
      severity: 'HIGH',
      category: 'CELL_ANOMALY',
      frame: lacTimeline[0]?.frame ?? '-',
      timestamp: lacTimeline[0]?.timestamp ?? '-',
      summary: `Rapidly shifting LAC values (${distinctLacs.size} unique LACs, ${lacChanges} transitions)`,
      details: `Frequent LAC churn observed at frames ${changeFrames.slice(0, 8).join(', ')}. Rogue base stations commonly spoof adjacent LACs to force immediate Location Updating.`,
    });
  }

  for (const [arfcn, pairSet] of arfcnCells.entries()) {
    if (pairSet.size >= 2) {
      const desc = Array.from(pairSet).slice(0, 5).join(', ');
      pushAlert({
        severity: 'HIGH',
        category: 'IMSI_CATCHER',
        frame: '-',
        timestamp: '-',
        summary: `ARFCN ${arfcn} advertised multiple LAC / Cell IDs (${pairSet.size})`,
        details: `Conflicting cell broadcasts observed on ARFCN ${arfcn}: ${desc}.`,
      });
    }
  }

  // ---- Build Communication Pair Matrix (Calling <-> Called & SMS Sender <-> Recipient) ----
  const pairMap = new Map<string, CommPairSummary>();
  const upsertPair = (
    a: string,
    b: string,
    kind: 'call' | 'sms',
    unencrypted: boolean,
    frame: string,
    ch: string
  ) => {
    const partyA = a || 'Local Subscriber';
    const partyB = b || 'Remote Party';
    const key = [partyA, partyB].sort().join('||');
    let entry = pairMap.get(key);
    if (!entry) {
      entry = {
        partyA,
        partyB,
        callCount: 0,
        smsCount: 0,
        unencryptedCount: 0,
        lastSeenFrame: frame,
        channels: [],
      };
      pairMap.set(key, entry);
    }
    if (kind === 'call') entry.callCount += 1;
    else entry.smsCount += 1;
    if (unencrypted) entry.unencryptedCount += 1;
    entry.lastSeenFrame = frame;
    if (ch && !entry.channels.includes(ch)) entry.channels.push(ch);
  };

  for (const c of calls) {
    upsertPair(
      c.callingNumber || c.subscriber || 'Unknown Caller',
      c.calledNumber || c.connectedNumber || 'Unknown Callee',
      'call',
      c.cipherRisk !== 'OK',
      c.frame,
      c.channel
    );
  }
  for (const s of smsMessages) {
    upsertPair(
      s.sender || s.subscriber || 'Local Handset',
      s.recipient || s.subscriber || 'Local Handset',
      'sms',
      s.cipherRisk !== 'OK',
      s.frame,
      s.direction
    );
  }

  const commPairs = Array.from(pairMap.values()).sort(
    (x, y) => y.callCount + y.smsCount - (x.callCount + x.smsCount)
  );

  const voiceStreams: VoiceStreamSummary[] = Array.from(voiceStreamMap.values())
    .map(({ signalSum: _omit, ...rest }) => rest)
    .sort((a, b) => b.frameCount - a.frameCount);

  for (const vs of voiceStreams) {
    if (vs.cipherRisk === 'CRITICAL') {
      pushAlert({
        severity: 'CRITICAL',
        category: 'CIPHERING',
        frame: vs.firstFrame,
        timestamp: voiceFrames.find((f) => f.frame === vs.firstFrame)?.timestamp ?? '-',
        summary: `Cleartext GSM voice traffic stream detected (${vs.frameCount} frames · ${vs.codec})`,
        details: `Detected ${vs.frameCount} unencrypted speech frames (~${vs.estimatedDurationSec.toFixed(2)}s) on ARFCN ${vs.arfcn} TS ${vs.timeslot} (${vs.direction}, ${vs.channelType}). Cleartext TCH voice frames allow direct audio reconstruction.`,
      });
    }
  }

  // Back-fill resolved permanent IMSI on Paging Requests via correlated TMSI mappings
  for (const pe of pagingEvents) {
    if (pe.identityType === 'TMSI' && !pe.resolvedImsi) {
      const mapping = tmsiMap.get(pe.identity.toLowerCase());
      if (mapping) pe.resolvedImsi = mapping.imsi;
    }
  }

  // Flag abnormal cleartext IMSI paging (commercial networks overwhelmingly page by TMSI)
  if (imsiPageCount >= 2) {
    const firstImsiPage = pagingEvents.find((p) => p.identityType === 'IMSI');
    pushAlert({
      severity: 'HIGH',
      category: 'IMSI_CATCHER',
      frame: firstImsiPage?.frame ?? '-',
      timestamp: firstImsiPage?.timestamp ?? '-',
      summary: `Cleartext IMSI Paging observed (${imsiPageCount}x across ${uniquePagedImsis.size} IMSI)`,
      details: `Base station broadcast ${imsiPageCount} Paging Request(s) containing permanent IMSI(s) instead of temporary TMSIs. Repeated IMSI paging is a known indicator of passive subscriber tracking or forced IMSI-catcher paging.`,
    });
  }

  // Build System Information 1-6 Profiles & Flag Rogue BTS RF Selection Parameters (CRO / T3212)
  const systemInfoProfiles: SystemInfoProfile[] = Array.from(sysInfoMap.values()).map((p) => ({
    arfcn: p.arfcn,
    siTypesSeen: Array.from(p.siTypesSeen).sort(),
    t3212Minutes: p.t3212Minutes,
    croDb: p.croDb,
    attAllowed: p.attAllowed,
    radioLinkTimeout: p.radioLinkTimeout,
    cellAllocationArfcns: Array.from(p.cellAllocationArfcns).sort((a, b) => a - b),
    neighborArfcns: Array.from(p.neighborArfcns).sort((a, b) => a - b),
    firstFrame: p.firstFrame,
  }));

  for (const prof of systemInfoProfiles) {
    if (prof.croDb !== null && prof.croDb >= 20) {
      pushAlert({
        severity: 'HIGH',
        category: 'IMSI_CATCHER',
        frame: prof.firstFrame,
        timestamp: '-',
        summary: `Aggressive Cell Reselect Offset (CRO +${prof.croDb} dB) on ARFCN ${prof.arfcn}`,
        details: `SI3/SI4 Rest Octets advertise a high Cell Reselect Offset (+${prof.croDb} dB). Rogue base stations inflate CRO to artificially outrank macro towers and force nearby phones to camp on the cell.`,
      });
    }
    if (prof.t3212Minutes !== null && prof.t3212Minutes > 0 && prof.t3212Minutes <= 6) {
      pushAlert({
        severity: 'MEDIUM',
        category: 'CELL_ANOMALY',
        frame: prof.firstFrame,
        timestamp: '-',
        summary: `Abnormally short T3212 timer (${prof.t3212Minutes} min) on ARFCN ${prof.arfcn}`,
        details: `SI3 sets periodic Location Update timer T3212 to ${prof.t3212Minutes} minutes (typical macro networks use 30–240 min). Very short T3212 timers are used to force frequent identity re-registrations.`,
      });
    }
  }

  const fillFrameAudit: FillFrameAuditSummary = {
    totalLapdmFrames,
    static2bFillFrames,
    staticFillOnWeakCipher,
    sampleFrames: staticFillSampleFrames,
  };

  if (staticFillOnWeakCipher > 0) {
    pushAlert({
      severity: 'MEDIUM',
      category: 'CIPHERING',
      frame: staticFillSampleFrames[0] ?? '-',
      timestamp: '-',
      summary: `Non-randomized L2 0x2B fill padding on weak ciphered channel (${staticFillOnWeakCipher} frames)`,
      details: `Observed ${staticFillOnWeakCipher} LAPDm signaling frame(s) with static 0x2B trailing padding under legacy A5/1 or A5/2 ciphering. Per 3GPP TS 44.006 §5.2, networks should enable L2 fill-frame randomization and migrate to A5/3 (KASUMI) or A5/4 to prevent known-plaintext exposure.`,
    });
  }

  const sevRank: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  alerts.sort((a, b) => {
    const d = sevRank[a.severity] - sevRank[b.severity];
    if (d !== 0) return d;
    return (Number(a.frame) || 0) - (Number(b.frame) || 0);
  });

  const alertCounts: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  for (const a of alerts) alertCounts[a.severity] += 1;

  return {
    metadata: {
      sourceFile: meta.sourceFile,
      sourceFormat: meta.sourceFormat,
      fileSizeBytes: meta.fileSizeBytes,
      analyzedFrames: rows.length,
      totalPacketsInFile: meta.totalPacketsInFile,
      alertCounts,
      parsedAt: new Date().toISOString(),
    },
    imsis: Array.from(imsis.values()),
    imeis: Array.from(imeis.values()),
    tmsis: Array.from(tmsis.values()),
    tmsiMappings: Array.from(tmsiMap.values()),
    calls,
    smsMessages,
    voiceStreams,
    voiceFrames,
    voiceFrameTotal,
    tchAssignments,
    pagingEvents,
    pagingStats: {
      totalRequests: totalPagingRequests,
      imsiPages: imsiPageCount,
      tmsiPages: tmsiPageCount,
      uniquePagedImsis: uniquePagedImsis.size,
      uniquePagedTmsis: uniquePagedTmsis.size,
    },
    immAssignments,
    immAssignmentTotal,
    ussdMessages,
    systemInfoProfiles,
    rfMeasurements,
    rfMeasurementTotal,
    gmmEvents,
    fillFrameAudit,
    cipherEvents,
    authVectors,
    cellTowers: Array.from(cellTowers.values()),
    lacTimeline,
    timeline,
    commPairs,
    protocolCounts,
    packetsByFrame,
    alerts,
  };
}

export function exportReportJson(report: ForensicsReport, alertsOnly: boolean): string {
  if (alertsOnly) {
    return JSON.stringify(
      {
        metadata: { ...report.metadata, alertsOnly: true },
        weakCipherEvents: report.cipherEvents.filter((c) => c.status !== 'OK'),
        criticalSmsFindings: report.smsMessages.filter(
          (s) => s.isSilentType0 || s.isFlashClass0 || s.hasSensitiveContent || s.cipherRisk !== 'OK'
        ),
        securityAlerts: report.alerts,
      },
      null,
      2
    );
  }
  return JSON.stringify(report, null, 2);
}

function csvEscape(v: string | number | boolean): string {
  const s = String(v ?? '');
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function exportReportCsv(report: ForensicsReport, alertsOnly: boolean): string {
  const lines: string[] = [
    ['section', 'frame', 'timestamp', 'severity', 'field_1', 'field_2', 'field_3', 'field_4', 'details'].join(','),
  ];
  const push = (cols: Array<string | number | boolean>) => {
    lines.push(cols.map(csvEscape).join(','));
  };

  if (!alertsOnly) {
    for (const v of report.imsis) {
      push(['IMSI', v.firstFrame, '', 'INFO', v.imsi, v.lastFrame, v.count, '', '']);
    }
    for (const v of report.imeis) {
      push(['IMEI', v.firstFrame, '', 'INFO', v.value, v.type, v.tac, v.vendor, `count=${v.count}`]);
    }
    const mapByTmsi = new Map(report.tmsiMappings.map((m) => [m.tmsi, m]));
    for (const t of report.tmsis) {
      const m = mapByTmsi.get(t.tmsi);
      push([
        'TMSI',
        t.firstFrame,
        m?.timestamp ?? '',
        'INFO',
        t.tmsi,
        m?.imsi ?? '',
        m?.sourceMessage ?? '',
        m?.confidence ?? '',
        `last_frame=${t.lastFrame};count=${t.count}`,
      ]);
    }
    for (const c of report.calls) {
      push([
        'CALL',
        c.frame,
        c.timestamp,
        c.cipherRisk,
        `${c.direction}: ${c.callingNumber}`,
        c.calledNumber,
        c.callState,
        c.cipherState,
        `duration=${c.durationSec ?? 'n/a'}s;cause=${c.causeLabel};sub=${c.subscriber}`,
      ]);
    }
    for (const s of report.smsMessages) {
      push([
        'SMS',
        s.frame,
        s.timestamp,
        s.isSilentType0 || (s.hasSensitiveContent && s.cipherRisk !== 'OK') ? 'CRITICAL' : s.cipherRisk,
        `${s.direction}: ${s.sender}`,
        s.recipient,
        `SMSC=${s.smsc};PID=${s.tpPid};DCS=${s.tpDcs}`,
        s.cipherState,
        s.text,
      ]);
    }
    for (const c of report.cipherEvents) {
      push(['CIPHER', c.frame, c.timestamp, c.status, c.algorithm, `SC=${c.sc}`, c.channel, c.subscriber, '']);
    }
    for (const v of report.authVectors) {
      push([
        'AUTH_VECTOR',
        v.reqFrame || v.respFrame,
        v.timestamp,
        v.replayed ? 'CRITICAL' : 'INFO',
        v.rand,
        v.sres,
        `resp=${v.respFrame}`,
        v.subscriber,
        `replayed=${v.replayed}`,
      ]);
    }
    for (const t of report.cellTowers) {
      push(['CELL_TOWER', t.firstSeenFrame, '', 'INFO', t.mcc, t.mnc, t.lac, t.cellId, `ARFCN=${t.arfcn};pkts=${t.packetCount}`]);
    }
    for (const vs of report.voiceStreams) {
      push([
        'VOICE_STREAM',
        vs.firstFrame,
        '',
        vs.cipherRisk,
        `${vs.channelType} (${vs.direction})`,
        vs.codec,
        `ARFCN=${vs.arfcn}/TS=${vs.timeslot}`,
        `${vs.frameCount} frames (~${vs.estimatedDurationSec.toFixed(2)}s)`,
        `last_frame=${vs.lastFrame};bytes=${vs.totalPayloadBytes};cipher=${vs.cipherState}`,
      ]);
    }
    for (const ta of report.tchAssignments) {
      push([
        'TCH_ASSIGNMENT',
        ta.frame,
        ta.timestamp,
        'INFO',
        `${ta.targetChannelType} TS ${ta.targetTimeslot}`,
        ta.hopping ? `Hopping MAIO=${ta.maio}/HSN=${ta.hsn}` : `ARFCN=${ta.targetArfcn}`,
        ta.speechMode,
        ta.cipherState,
        `source=${ta.sourceChannel}`,
      ]);
    }
    for (const pe of report.pagingEvents) {
      push([
        'PAGING',
        pe.frame,
        pe.timestamp,
        pe.identityType === 'IMSI' ? 'HIGH' : 'INFO',
        pe.pagingType,
        pe.identityType,
        pe.identity,
        pe.resolvedImsi || '-',
        `ARFCN=${pe.arfcn};channel_needed=${pe.channelNeeded}`,
      ]);
    }
    for (const ia of report.immAssignments) {
      push([
        'IMM_ASSIGNMENT',
        ia.frame,
        ia.timestamp,
        'INFO',
        `${ia.channelType} TS ${ia.timeslot}`,
        `TA=${ia.timingAdvance} (~${ia.estimatedDistanceMeters}m)`,
        ia.hopping ? `Hopping MAIO=${ia.maio}/HSN=${ia.hsn}` : `ARFCN=${ia.targetArfcn ?? ia.sourceArfcn}`,
        `RA=0x${ia.requestReference.toString(16).padStart(2, '0')}`,
        `source_arfcn=${ia.sourceArfcn}`,
      ]);
    }
    for (const u of report.ussdMessages) {
      push([
        'USSD',
        u.frame,
        u.timestamp,
        u.cipherRisk,
        u.direction,
        u.operation,
        u.dcs,
        u.cipherState,
        u.text,
      ]);
    }
    for (const si of report.systemInfoProfiles) {
      push([
        'SYS_INFO',
        si.firstFrame,
        '',
        si.croDb !== null && si.croDb >= 20 ? 'HIGH' : 'INFO',
        `ARFCN ${si.arfcn}`,
        si.siTypesSeen.join('/'),
        si.t3212Minutes !== null ? `T3212=${si.t3212Minutes}m` : '-',
        si.croDb !== null ? `CRO=+${si.croDb}dB` : '-',
        `CA=[${si.cellAllocationArfcns.join(' ')}];Neighbors=[${si.neighborArfcns.join(' ')}]`,
      ]);
    }
    for (const rf of report.rfMeasurements) {
      push([
        'RF_MEAS',
        rf.frame,
        rf.timestamp,
        'INFO',
        `ARFCN ${rf.arfcn} TS ${rf.timeslot}`,
        `RxLevFull=${rf.rxlevFullDbm}dBm`,
        `RxLevSub=${rf.rxlevSubDbm}dBm`,
        `RxQual=${rf.rxqualFull}/${rf.rxqualSub}`,
        `DTX=${rf.dtxUsed};neighbors=${rf.neighborCount}`,
      ]);
    }
    for (const g of report.gmmEvents) {
      push([
        'GPRS_GMM',
        g.frame,
        g.timestamp,
        'INFO',
        g.protocol,
        g.messageType,
        g.identity,
        g.rai,
        `dir=${g.direction};ch=${g.channel}`,
      ]);
    }
  } else {
    for (const c of report.cipherEvents) {
      if (c.status !== 'OK') {
        push(['WEAK_CIPHER', c.frame, c.timestamp, c.status, c.algorithm, `SC=${c.sc}`, c.channel, c.subscriber, '']);
      }
    }
  }

  for (const a of report.alerts) {
    push(['ALERT', a.frame, a.timestamp, a.severity, a.category, a.summary, '', '', a.details]);
  }

  return lines.join('\n') + '\n';
}
