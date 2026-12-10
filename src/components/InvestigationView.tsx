import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowLeftRight,
  GitCompare,
  Network,
  Upload,
  Radio,
  ShieldAlert,
  Phone,
  MessageSquare,
} from 'lucide-react';
import type { ForensicsReport } from '../engine/types';
import { lookupImsiPlmn, lookupPlmn } from '../engine/mccMncDb';
import { SAMPLE_SCENARIOS } from '../engine/sampleCaptures';
import { analyzePcapBuffer, analyzeUploadedFile } from '../engine/pcapParser';

interface InvestigationViewProps {
  report: ForensicsReport;
  onInspectFrame: (frameNumber: string) => void;
}

type SubMode = 'ladder' | 'graph' | 'diff';

interface LadderEvent {
  id: string;
  frame: string;
  frameNum: number;
  timestamp: string;
  direction: 'MS_TO_BTS' | 'BTS_TO_MS';
  layer: string;
  title: string;
  detail: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'OK';
  matchKeys: string[];
}

interface GraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: 'subscriber' | 'party' | 'cell';
  x: number;
  y: number;
  riskCount: number;
  frames: string[];
}

interface GraphEdge {
  id: string;
  from: string;
  to: string;
  kind: 'call' | 'sms' | 'camp';
  count: number;
  unencrypted: boolean;
  label: string;
  frames: string[];
}

function cipherBuckets(r: ForensicsReport) {
  let a50 = 0;
  let a51 = 0;
  let a52 = 0;
  let a53 = 0;
  for (const c of r.cipherEvents) {
    if (c.sc === 0 || c.algorithm.includes('A5/0')) a50 += 1;
    else if (c.algorithm.includes('A5/2')) a52 += 1;
    else if (c.algorithm.includes('A5/1')) a51 += 1;
    else if (c.algorithm.includes('A5/3') || c.algorithm.includes('A5/4')) a53 += 1;
  }
  return { a50, a51, a52, a53 };
}

export const InvestigationView: React.FC<InvestigationViewProps> = ({
  report,
  onInspectFrame,
}) => {
  const [subMode, setSubMode] = useState<SubMode>('ladder');
  const [selectedEntity, setSelectedEntity] = useState<string>('ALL');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  // Multi-PCAP Diff state
  const [targetReport, setTargetReport] = useState<ForensicsReport | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const diffFileRef = useRef<HTMLInputElement | null>(null);

  // ---- 1. Sequence Ladder Data ----
  const entityOptions = useMemo(() => {
    const opts: Array<{ value: string; label: string; group: string }> = [];
    const seen = new Set<string>();

    for (const im of report.imsis) {
      if (seen.has(im.imsi)) continue;
      seen.add(im.imsi);
      const op = lookupImsiPlmn(im.imsi);
      opts.push({
        value: im.imsi,
        label: `IMSI ${im.imsi}${op ? ` (${op.operator})` : ''}`,
        group: 'Subscribers (IMSI)',
      });
    }
    for (const tm of report.tmsis.slice(0, 40)) {
      if (seen.has(tm.tmsi)) continue;
      seen.add(tm.tmsi);
      const mapped = report.tmsiMappings.find((m) => m.tmsi === tm.tmsi);
      opts.push({
        value: tm.tmsi,
        label: `TMSI ${tm.tmsi}${mapped ? ` -> ${mapped.imsi}` : ''}`,
        group: 'Temporary IDs (TMSI)',
      });
    }
    const phoneSet = new Set<string>();
    for (const c of report.calls) {
      if (c.callingNumber) phoneSet.add(c.callingNumber);
      if (c.calledNumber) phoneSet.add(c.calledNumber);
    }
    for (const s of report.smsMessages) {
      if (s.sender) phoneSet.add(s.sender);
      if (s.recipient) phoneSet.add(s.recipient);
    }
    for (const num of Array.from(phoneSet).slice(0, 50)) {
      if (seen.has(num)) continue;
      seen.add(num);
      opts.push({
        value: num,
        label: `Party ${num}`,
        group: 'Numbers & Senders',
      });
    }
    return opts;
  }, [report]);

  const ladderEvents = useMemo(() => {
    const events: LadderEvent[] = [];
    let seq = 0;

    const pushEv = (ev: Omit<LadderEvent, 'id' | 'frameNum'>) => {
      events.push({
        ...ev,
        id: `L-${seq++}`,
        frameNum: Number(ev.frame) || 0,
      });
    };

    // Paging requests (DL)
    for (const p of report.pagingEvents.slice(0, 120)) {
      const keys = [p.identity];
      if (p.resolvedImsi) keys.push(p.resolvedImsi);
      pushEv({
        frame: p.frame,
        timestamp: p.timestamp,
        direction: 'BTS_TO_MS',
        layer: 'RR',
        title: `Paging Request ${p.pagingType} (${p.identityType})`,
        detail: `${p.identity}${p.resolvedImsi && p.identityType === 'TMSI' ? ` [IMSI ${p.resolvedImsi}]` : ''} · ${p.channelNeeded}`,
        severity: p.identityType === 'IMSI' ? 'HIGH' : 'OK',
        matchKeys: keys,
      });
    }

    // TMSI allocations (DL)
    for (const m of report.tmsiMappings) {
      pushEv({
        frame: m.frame,
        timestamp: m.timestamp,
        direction: 'BTS_TO_MS',
        layer: 'MM',
        title: m.sourceMessage,
        detail: `Assigned ${m.tmsi} <-> IMSI ${m.imsi} (${m.confidence})`,
        severity: 'OK',
        matchKeys: [m.imsi, m.tmsi],
      });
    }

    // Auth Vectors (RAND DL + SRES UL)
    for (const a of report.authVectors.slice(0, 100)) {
      const keys = a.subscriber ? [a.subscriber] : [];
      const imsiMatch = a.subscriber.match(/IMSI:(\d+)/);
      const tmsiMatch = a.subscriber.match(/TMSI:(0x[0-9a-f]+)/i);
      if (imsiMatch) keys.push(imsiMatch[1]);
      if (tmsiMatch) keys.push(tmsiMatch[1].toLowerCase());
      if (a.reqFrame) {
        pushEv({
          frame: a.reqFrame,
          timestamp: a.timestamp,
          direction: 'BTS_TO_MS',
          layer: 'MM',
          title: a.replayed ? 'Auth Request (REPLAYED RAND)' : 'Authentication Request',
          detail: `RAND ${a.rand.slice(0, 16)}...`,
          severity: a.replayed ? 'CRITICAL' : 'OK',
          matchKeys: keys,
        });
      }
      if (a.respFrame) {
        pushEv({
          frame: a.respFrame,
          timestamp: a.timestamp,
          direction: 'MS_TO_BTS',
          layer: 'MM',
          title: 'Authentication Response',
          detail: `SRES ${a.sres}`,
          severity: a.replayed ? 'HIGH' : 'OK',
          matchKeys: keys,
        });
      }
    }

    // Cipher Mode Commands (DL)
    for (const c of report.cipherEvents.slice(0, 120)) {
      const keys = c.subscriber ? [c.subscriber] : [];
      const imsiMatch = c.subscriber.match(/IMSI:(\d+)/);
      const tmsiMatch = c.subscriber.match(/TMSI:(0x[0-9a-f]+)/i);
      if (imsiMatch) keys.push(imsiMatch[1]);
      if (tmsiMatch) keys.push(tmsiMatch[1].toLowerCase());
      pushEv({
        frame: c.frame,
        timestamp: c.timestamp,
        direction: 'BTS_TO_MS',
        layer: 'RR',
        title: `Cipher Mode Command (${c.algorithm})`,
        detail: `${c.channel} · SC=${c.sc}`,
        severity: c.status === 'CRITICAL' ? 'CRITICAL' : c.status === 'WARNING' ? 'HIGH' : 'OK',
        matchKeys: keys,
      });
    }

    // Calls (lifecycle steps)
    for (const call of report.calls) {
      const keys = [call.callingNumber, call.calledNumber, call.connectedNumber, call.subscriber].filter(Boolean);
      const imsiMatch = call.subscriber.match(/IMSI:(\d+)/);
      const tmsiMatch = call.subscriber.match(/TMSI:(0x[0-9a-f]+)/i);
      if (imsiMatch) keys.push(imsiMatch[1]);
      if (tmsiMatch) keys.push(tmsiMatch[1].toLowerCase());

      for (const step of call.lifecycleSteps) {
        pushEv({
          frame: step.frame,
          timestamp: step.timestamp,
          direction: step.direction.startsWith('Uplink') ? 'MS_TO_BTS' : 'BTS_TO_MS',
          layer: 'CC',
          title: `${step.message} (${call.id})`,
          detail: `${step.detail} · ${call.cipherState}`,
          severity: call.cipherRisk === 'CRITICAL' ? 'HIGH' : 'OK',
          matchKeys: keys,
        });
      }
    }

    // SMS Messages
    for (const sms of report.smsMessages) {
      const keys = [sms.sender, sms.recipient, sms.subscriber].filter(Boolean);
      const imsiMatch = sms.subscriber.match(/IMSI:(\d+)/);
      const tmsiMatch = sms.subscriber.match(/TMSI:(0x[0-9a-f]+)/i);
      if (imsiMatch) keys.push(imsiMatch[1]);
      if (tmsiMatch) keys.push(tmsiMatch[1].toLowerCase());
      pushEv({
        frame: sms.frame,
        timestamp: sms.timestamp,
        direction: sms.direction.startsWith('MO') ? 'MS_TO_BTS' : 'BTS_TO_MS',
        layer: 'SMS',
        title: sms.isSilentType0
          ? `Silent Type 0 SMS (${sms.direction})`
          : sms.isFlashClass0
            ? `Class 0 Flash SMS (${sms.direction})`
            : `SMS ${sms.direction} (${sms.sender || sms.recipient || 'Party'})`,
        detail: sms.text ? `"${sms.text.slice(0, 72)}"` : `TP-PID ${sms.tpPid} · ${sms.cipherState}`,
        severity:
          sms.isSilentType0 || (sms.hasSensitiveContent && sms.cipherRisk !== 'OK')
            ? 'CRITICAL'
            : sms.cipherRisk === 'CRITICAL'
              ? 'HIGH'
              : 'OK',
        matchKeys: keys,
      });
    }

    // USSD
    for (const u of report.ussdMessages) {
      const keys = u.subscriber ? [u.subscriber] : [];
      pushEv({
        frame: u.frame,
        timestamp: u.timestamp,
        direction: u.direction === 'MS -> Network' ? 'MS_TO_BTS' : 'BTS_TO_MS',
        layer: 'USSD',
        title: `USSD ${u.messageType} (${u.operation})`,
        detail: u.text || u.rawHex,
        severity: u.cipherRisk === 'CRITICAL' ? 'HIGH' : 'OK',
        matchKeys: keys,
      });
    }

    // GPRS GMM
    for (const g of report.gmmEvents.slice(0, 80)) {
      const keys = g.identity && g.identity !== '-' ? [g.identity] : [];
      pushEv({
        frame: g.frame,
        timestamp: g.timestamp,
        direction: g.direction.startsWith('Uplink') ? 'MS_TO_BTS' : 'BTS_TO_MS',
        layer: g.protocol,
        title: `${g.protocol} ${g.messageType}`,
        detail: `${g.identity !== '-' ? `ID ${g.identity} · ` : ''}${g.rai !== '-' ? `RAI ${g.rai}` : g.channel}`,
        severity: 'OK',
        matchKeys: keys,
      });
    }

    events.sort((a, b) => a.frameNum - b.frameNum);

    if (selectedEntity === 'ALL') {
      return events.slice(0, 150);
    }

    // Also include mapped TMSI/IMSI aliases for the selected entity
    const aliases = new Set<string>([selectedEntity.toLowerCase()]);
    for (const m of report.tmsiMappings) {
      if (m.imsi === selectedEntity) aliases.add(m.tmsi.toLowerCase());
      if (m.tmsi.toLowerCase() === selectedEntity.toLowerCase()) aliases.add(m.imsi.toLowerCase());
    }

    return events
      .filter((e) =>
        e.matchKeys.some((k) => {
          const lk = k.toLowerCase();
          for (const al of aliases) {
            if (lk === al || lk.includes(al)) return true;
          }
          return false;
        })
      )
      .slice(0, 150);
  }, [report, selectedEntity]);

  // ---- 2. Communication Graph Data ----
  const graphData = useMemo(() => {
    const nodeMap = new Map<string, Omit<GraphNode, 'x' | 'y'>>();
    const edgeMap = new Map<string, GraphEdge>();

    const upsertNode = (
      id: string,
      label: string,
      sublabel: string,
      kind: GraphNode['kind'],
      frame: string,
      risky: boolean
    ) => {
      let n = nodeMap.get(id);
      if (!n) {
        n = { id, label, sublabel, kind, riskCount: 0, frames: [] };
        nodeMap.set(id, n);
      }
      if (risky) n.riskCount += 1;
      if (frame && !n.frames.includes(frame) && n.frames.length < 30) {
        n.frames.push(frame);
      }
    };

    const upsertEdge = (
      from: string,
      to: string,
      kind: GraphEdge['kind'],
      unencrypted: boolean,
      frame: string
    ) => {
      if (from === to) return;
      const key = `${[from, to].sort().join('--')}|${kind}`;
      let e = edgeMap.get(key);
      if (!e) {
        e = {
          id: key,
          from,
          to,
          kind,
          count: 0,
          unencrypted,
          label: kind.toUpperCase(),
          frames: [],
        };
        edgeMap.set(key, e);
      }
      e.count += 1;
      if (unencrypted) e.unencrypted = true;
      e.label = `${kind.toUpperCase()} (${e.count})`;
      if (frame && !e.frames.includes(frame) && e.frames.length < 20) {
        e.frames.push(frame);
      }
    };

    // Add top cell towers
    const topTowers = report.cellTowers.slice(0, 4);
    for (const t of topTowers) {
      const id = `CELL:${t.mcc}-${t.mnc}:${t.cellId.split(' ')[0]}`;
      const op = lookupPlmn(t.mcc, t.mnc);
      upsertNode(
        id,
        `CI ${t.cellId.split(' ')[0]} · ARFCN ${t.arfcn}`,
        `${t.mcc}-${t.mnc} ${op ? op.operator : ''}`.trim(),
        'cell',
        t.firstSeenFrame,
        t.mcc === '001'
      );
    }

    const primaryCellId = topTowers[0]
      ? `CELL:${topTowers[0].mcc}-${topTowers[0].mnc}:${topTowers[0].cellId.split(' ')[0]}`
      : null;

    // Add top subscribers & link to primary cell
    for (const im of report.imsis.slice(0, 8)) {
      const id = `SUB:${im.imsi}`;
      const op = lookupImsiPlmn(im.imsi);
      upsertNode(id, im.imsi, op ? op.operator : 'IMSI', 'subscriber', im.firstFrame, false);
      if (primaryCellId) {
        upsertEdge(id, primaryCellId, 'camp', false, im.firstFrame);
      }
    }

    // Add Calls
    for (const c of report.calls.slice(0, 25)) {
      const subImsi = c.subscriber.match(/IMSI:(\d+)/)?.[1];
      const aLabel = c.callingNumber || (subImsi ? subImsi : 'Local Handset');
      const bLabel = c.calledNumber || c.connectedNumber || 'Remote Callee';
      const aId = subImsi && !c.callingNumber ? `SUB:${subImsi}` : `PARTY:${aLabel}`;
      const bId = `PARTY:${bLabel}`;
      const risky = c.cipherRisk !== 'OK';
      upsertNode(aId, aLabel, aId.startsWith('SUB:') ? 'IMSI' : 'Caller', aId.startsWith('SUB:') ? 'subscriber' : 'party', c.frame, risky);
      upsertNode(bId, bLabel, 'Callee', 'party', c.frame, risky);
      upsertEdge(aId, bId, 'call', risky, c.frame);
      if (subImsi && c.callingNumber && nodeMap.has(`SUB:${subImsi}`)) {
        upsertEdge(`SUB:${subImsi}`, aId, 'camp', risky, c.frame);
      }
    }

    // Add SMS
    for (const s of report.smsMessages.slice(0, 25)) {
      const subImsi = s.subscriber.match(/IMSI:(\d+)/)?.[1];
      const aLabel = s.sender || (subImsi ?? 'Local Handset');
      const bLabel = s.recipient || (subImsi ?? 'Local Handset');
      const aId = s.sender ? `PARTY:${aLabel}` : subImsi ? `SUB:${subImsi}` : `PARTY:${aLabel}`;
      const bId = s.recipient ? `PARTY:${bLabel}` : subImsi ? `SUB:${subImsi}` : `PARTY:${bLabel}`;
      const risky = s.cipherRisk !== 'OK' || s.isSilentType0;
      upsertNode(aId, aLabel, aId.startsWith('SUB:') ? 'IMSI' : 'SMS Sender', aId.startsWith('SUB:') ? 'subscriber' : 'party', s.frame, risky);
      upsertNode(bId, bLabel, bId.startsWith('SUB:') ? 'IMSI' : 'SMS Target', bId.startsWith('SUB:') ? 'subscriber' : 'party', s.frame, risky);
      upsertEdge(aId, bId, 'sms', risky, s.frame);
    }

    // Deterministic clean 3-column topology layout (Cells left, Subscribers center, Parties right)
    const cells = Array.from(nodeMap.values()).filter((n) => n.kind === 'cell');
    const subs = Array.from(nodeMap.values()).filter((n) => n.kind === 'subscriber');
    const parties = Array.from(nodeMap.values()).filter((n) => n.kind === 'party').slice(0, 14);

    const allowedIds = new Set([...cells, ...subs, ...parties].map((n) => n.id));
    const maxRows = Math.max(cells.length, subs.length, parties.length, 3);
    const height = Math.max(360, maxRows * 68 + 60);
    const width = 920;

    const placeColumn = (items: Array<Omit<GraphNode, 'x' | 'y'>>, x: number): GraphNode[] => {
      const gap = height / (items.length + 1);
      return items.map((item, idx) => ({
        ...item,
        x,
        y: Math.round(gap * (idx + 1)),
      }));
    };

    const placedNodes: GraphNode[] = [
      ...placeColumn(cells, 130),
      ...placeColumn(subs, 450),
      ...placeColumn(parties, 770),
    ];
    const placedById = new Map(placedNodes.map((n) => [n.id, n]));
    const edges = Array.from(edgeMap.values()).filter(
      (e) => allowedIds.has(e.from) && allowedIds.has(e.to)
    );

    return { nodes: placedNodes, placedById, edges, width, height };
  }, [report]);

  const selectedNode = selectedNodeId ? graphData.placedById.get(selectedNodeId) ?? null : null;
  const selectedNodeEdges = useMemo(() => {
    if (!selectedNodeId) return [];
    return graphData.edges.filter((e) => e.from === selectedNodeId || e.to === selectedNodeId);
  }, [graphData.edges, selectedNodeId]);

  // ---- 3. Multi-PCAP Diff Logic ----
  const handleLoadDiffScenario = (scenarioId: string) => {
    const scenario = SAMPLE_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scenario) return;
    setDiffError(null);
    setDiffLoading(true);
    try {
      const bytes = scenario.buildPcap();
      const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      const parsed = analyzePcapBuffer(buf, scenario.filename);
      setTargetReport(parsed);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : 'Failed to load target capture.');
    } finally {
      setDiffLoading(false);
    }
  };

  const handleDiffFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setDiffError(null);
    setDiffLoading(true);
    try {
      const parsed = await analyzeUploadedFile(file);
      setTargetReport(parsed);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : 'Failed to parse comparison capture.');
    } finally {
      setDiffLoading(false);
      e.target.value = '';
    }
  };

  const diffSummary = useMemo(() => {
    if (!targetReport) return null;

    const baseImsis = new Set(report.imsis.map((i) => i.imsi));
    const targetImsis = new Set(targetReport.imsis.map((i) => i.imsi));
    const sharedImsis = [...targetImsis].filter((x) => baseImsis.has(x));
    const addedImsis = [...targetImsis].filter((x) => !baseImsis.has(x));
    const removedImsis = [...baseImsis].filter((x) => !targetImsis.has(x));

    const baseImeis = new Set(report.imeis.map((i) => i.value));
    const targetImeis = new Set(targetReport.imeis.map((i) => i.value));
    const sharedImeis = [...targetImeis].filter((x) => baseImeis.has(x));
    const addedImeis = [...targetImeis].filter((x) => !baseImeis.has(x));

    const towerKey = (t: ForensicsReport['cellTowers'][0]) =>
      `${t.mcc}-${t.mnc} · LAC ${t.lac.split(' ')[0]} · CI ${t.cellId.split(' ')[0]} · ARFCN ${t.arfcn}`;
    const baseTowers = new Set(report.cellTowers.map(towerKey));
    const targetTowers = new Set(targetReport.cellTowers.map(towerKey));
    const sharedTowers = [...targetTowers].filter((x) => baseTowers.has(x));
    const addedTowers = [...targetTowers].filter((x) => !baseTowers.has(x));
    const removedTowers = [...baseTowers].filter((x) => !targetTowers.has(x));

    const baseCipher = cipherBuckets(report);
    const targetCipher = cipherBuckets(targetReport);

    return {
      sharedImsis,
      addedImsis,
      removedImsis,
      sharedImeis,
      addedImeis,
      sharedTowers,
      addedTowers,
      removedTowers,
      baseCipher,
      targetCipher,
    };
  }, [report, targetReport]);

  return (
    <div className="space-y-6">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-1 bg-slate-100 dark:bg-slate-900 p-1 rounded border border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => setSubMode('ladder')}
            className={`px-3 py-1.5 text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
              subMode === 'ladder'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs border border-slate-200 dark:border-slate-700'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <ArrowLeftRight className="w-3.5 h-3.5" />
            MS ↔ BTS Sequence Ladder
          </button>
          <button
            type="button"
            onClick={() => setSubMode('graph')}
            className={`px-3 py-1.5 text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
              subMode === 'graph'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs border border-slate-200 dark:border-slate-700'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            Communication Graph
          </button>
          <button
            type="button"
            onClick={() => setSubMode('diff')}
            className={`px-3 py-1.5 text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
              subMode === 'diff'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs border border-slate-200 dark:border-slate-700'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <GitCompare className="w-3.5 h-3.5" />
            Multi-PCAP Diff
          </button>
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
          {subMode === 'ladder' && `${ladderEvents.length} signaling exchanges rendered`}
          {subMode === 'graph' && `${graphData.nodes.length} entities · ${graphData.edges.length} links`}
          {subMode === 'diff' && (targetReport ? `Comparing vs ${targetReport.metadata.sourceFile}` : 'Select a second PCAP to compare')}
        </div>
      </div>

      {/* ===================================================================== */}
      {/* SUB-MODE 1: MS <-> BTS SEQUENCE LADDER DIAGRAM                        */}
      {/* ===================================================================== */}
      {subMode === 'ladder' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-3.5">
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Focus Target
              </label>
              <select
                value={selectedEntity}
                onChange={(e) => setSelectedEntity(e.target.value)}
                className="text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded px-2.5 py-1.5 text-slate-900 dark:text-slate-100 min-w-[260px]"
              >
                <option value="ALL">All Signaling Exchanges (Chronological)</option>
                {entityOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Click any signaling row to open full Wireshark-style L3/Hex dissection
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
            {/* Ladder Column Headers */}
            <div className="grid grid-cols-[90px_1fr_90px] items-center px-4 py-3 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
              <span className="font-mono text-slate-500">Frame</span>
              <div className="flex items-center justify-between px-4">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-xs bg-blue-600 inline-block" />
                  <span>Mobile Station (MS)</span>
                </div>
                <span className="text-[11px] font-normal text-slate-400 uppercase tracking-wider">
                  Um Air Interface
                </span>
                <div className="flex items-center gap-2">
                  <span>BTS / Network</span>
                  <span className="w-2 h-2 rounded-xs bg-slate-700 dark:bg-slate-300 inline-block" />
                </div>
              </div>
              <span className="text-right font-mono text-slate-500">Layer</span>
            </div>

            {ladderEvents.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                No correlated MS ↔ BTS signaling events found for this filter.
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-[620px] overflow-y-auto">
                {ladderEvents.map((ev) => {
                  const isUl = ev.direction === 'MS_TO_BTS';
                  const strokeColor =
                    ev.severity === 'CRITICAL'
                      ? '#dc2626'
                      : ev.severity === 'HIGH'
                        ? '#d97706'
                        : isUl
                          ? '#2563eb'
                          : '#0f766e';
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => onInspectFrame(ev.frame)}
                      className="w-full text-left grid grid-cols-[90px_1fr_90px] items-center px-4 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <div className="font-mono text-xs tabular-nums">
                        <div className="text-blue-600 dark:text-blue-400 font-semibold">#{ev.frame}</div>
                        <div className="text-[10px] text-slate-400">{ev.timestamp.split(' ')[1] || ev.timestamp}</div>
                      </div>

                      <div className="px-4">
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span
                            className={`text-xs font-medium truncate ${
                              ev.severity === 'CRITICAL'
                                ? 'text-red-700 dark:text-red-400'
                                : ev.severity === 'HIGH'
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-slate-900 dark:text-slate-100'
                            }`}
                          >
                            {ev.title}
                          </span>
                          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[340px]">
                            {ev.detail}
                          </span>
                        </div>
                        {/* Directional Arrow */}
                        <svg viewBox="0 0 600 16" className="w-full h-4 overflow-visible">
                          <line
                            x1="8"
                            y1="8"
                            x2="592"
                            y2="8"
                            stroke={strokeColor}
                            strokeWidth="1.75"
                            strokeDasharray={ev.layer === 'RR' && !isUl ? '5 3' : undefined}
                          />
                          {isUl ? (
                            <polygon points="592,8 582,3 582,13" fill={strokeColor} />
                          ) : (
                            <polygon points="8,8 18,3 18,13" fill={strokeColor} />
                          )}
                          <circle cx={isUl ? 8 : 592} cy="8" r="3" fill={strokeColor} />
                        </svg>
                      </div>

                      <div className="text-right">
                        <span className="inline-block font-mono text-[11px] px-1.5 py-0.5 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800">
                          {ev.layer}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-MODE 2: INTERACTIVE COMMUNICATION GRAPH                           */}
      {/* ===================================================================== */}
      {subMode === 'graph' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Entity Relationship Topology
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Cell Towers → Subscribers (IMSI) → Voice & SMS Parties. Click any node to trace links.
                </p>
              </div>
              <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                <span className="flex items-center gap-1">
                  <span className="w-3 h-0.5 bg-red-600 inline-block" /> Unencrypted / Weak
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-3 h-0.5 bg-teal-600 inline-block" /> Encrypted / Assoc.
                </span>
              </div>
            </div>

            {graphData.nodes.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
                No cell towers, IMSIs, calls, or SMS entities available to graph in this capture.
              </div>
            ) : (
              <div className="overflow-x-auto bg-slate-50/50 dark:bg-slate-950/60 p-3">
                <svg
                  viewBox={`0 0 ${graphData.width} ${graphData.height}`}
                  className="w-full min-w-[680px] h-auto select-none"
                >
                  {/* Column Guides */}
                  <text x="130" y="22" textAnchor="middle" className="fill-slate-400 text-[11px] font-semibold uppercase">
                    Cell Towers (BTS)
                  </text>
                  <text x="450" y="22" textAnchor="middle" className="fill-slate-400 text-[11px] font-semibold uppercase">
                    Subscribers (IMSI)
                  </text>
                  <text x="770" y="22" textAnchor="middle" className="fill-slate-400 text-[11px] font-semibold uppercase">
                    Call / SMS Parties
                  </text>

                  {/* Edges */}
                  {graphData.edges.map((e) => {
                    const a = graphData.placedById.get(e.from);
                    const b = graphData.placedById.get(e.to);
                    if (!a || !b) return null;
                    const isHighlighted =
                      !selectedNodeId || e.from === selectedNodeId || e.to === selectedNodeId;
                    const stroke = e.unencrypted
                      ? '#dc2626'
                      : e.kind === 'call'
                        ? '#2563eb'
                        : e.kind === 'sms'
                          ? '#0f766e'
                          : '#94a3b8';
                    const midX = (a.x + b.x) / 2;
                    const midY = (a.y + b.y) / 2;
                    return (
                      <g key={e.id} opacity={isHighlighted ? 1 : 0.15}>
                        <path
                          d={`M ${a.x} ${a.y} Q ${midX} ${midY - 12} ${b.x} ${b.y}`}
                          fill="none"
                          stroke={stroke}
                          strokeWidth={e.unencrypted ? 2 : 1.5}
                          strokeDasharray={e.kind === 'camp' ? '4 3' : undefined}
                        />
                        {e.kind !== 'camp' && (
                          <text
                            x={midX}
                            y={midY - 10}
                            textAnchor="middle"
                            className="fill-slate-600 dark:fill-slate-300 text-[10px] font-mono"
                          >
                            {e.label}
                          </text>
                        )}
                      </g>
                    );
                  })}

                  {/* Nodes */}
                  {graphData.nodes.map((n) => {
                    const isSelected = selectedNodeId === n.id;
                    const isConnected =
                      !selectedNodeId ||
                      isSelected ||
                      graphData.edges.some(
                        (e) =>
                          (e.from === selectedNodeId && e.to === n.id) ||
                          (e.to === selectedNodeId && e.from === n.id)
                      );
                    const borderColor =
                      n.riskCount > 0
                        ? '#dc2626'
                        : n.kind === 'cell'
                          ? '#0f766e'
                          : n.kind === 'subscriber'
                            ? '#2563eb'
                            : '#475569';
                    return (
                      <g
                        key={n.id}
                        transform={`translate(${n.x - 102}, ${n.y - 22})`}
                        onClick={() => setSelectedNodeId(isSelected ? null : n.id)}
                        className="cursor-pointer"
                        opacity={isConnected ? 1 : 0.25}
                      >
                        <rect
                          width="204"
                          height="44"
                          rx="4"
                          className="fill-white dark:fill-slate-900"
                          stroke={borderColor}
                          strokeWidth={isSelected ? 2.5 : 1.25}
                        />
                        <text
                          x="10"
                          y="18"
                          className="fill-slate-900 dark:fill-slate-100 text-[11px] font-mono font-semibold"
                        >
                          {n.label.length > 24 ? `${n.label.slice(0, 22)}...` : n.label}
                        </text>
                        <text
                          x="10"
                          y="34"
                          className="fill-slate-500 dark:fill-slate-400 text-[10px]"
                        >
                          {n.sublabel.length > 28 ? `${n.sublabel.slice(0, 26)}...` : n.sublabel}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            )}
          </div>

          {/* Node Inspector Side Panel */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-4 flex flex-col">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 border-b border-slate-200 dark:border-slate-800 pb-2.5 mb-3">
              {selectedNode ? selectedNode.label : 'Select a Graph Node'}
            </h3>
            {!selectedNode ? (
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                Click any Cell Tower, Subscriber IMSI, or Calling/SMS Party in the topology diagram to inspect its connected communications and jump directly to raw frames.
              </p>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-2 font-mono">
                  <div className="p-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                    <div className="text-[10px] text-slate-500 uppercase">Entity Type</div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100 uppercase mt-0.5">
                      {selectedNode.kind}
                    </div>
                  </div>
                  <div className="p-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                    <div className="text-[10px] text-slate-500 uppercase">Risk Events</div>
                    <div className={`font-semibold mt-0.5 ${selectedNode.riskCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                      {selectedNode.riskCount}
                    </div>
                  </div>
                </div>

                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                    Connected Links ({selectedNodeEdges.length})
                  </div>
                  <div className="space-y-1.5 max-h-56 overflow-y-auto">
                    {selectedNodeEdges.map((e) => {
                      const peerId = e.from === selectedNode.id ? e.to : e.from;
                      const peer = graphData.placedById.get(peerId);
                      return (
                        <div
                          key={e.id}
                          className="p-2 border border-slate-200 dark:border-slate-800 rounded flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                              {peer?.label ?? peerId}
                            </div>
                            <div className="text-[11px] text-slate-500">
                              {e.label} · {e.unencrypted ? 'Unencrypted / Weak' : 'Standard'}
                            </div>
                          </div>
                          {e.frames[0] && (
                            <button
                              type="button"
                              onClick={() => onInspectFrame(e.frames[0])}
                              className="font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                            >
                              #{e.frames[0]}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
                    Associated Frames
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedNode.frames.slice(0, 12).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => onInspectFrame(f)}
                        className="px-1.5 py-0.5 font-mono text-[11px] border border-slate-200 dark:border-slate-700 rounded hover:border-blue-500 text-blue-600 dark:text-blue-400"
                      >
                        #{f}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-MODE 3: MULTI-PCAP DIFF / COMPARISON MODE                         */}
      {/* ===================================================================== */}
      {subMode === 'diff' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Baseline vs. Target Capture Diff
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Baseline: <span className="font-mono font-medium text-slate-800 dark:text-slate-200">{report.metadata.sourceFile}</span> ({report.metadata.analyzedFrames.toLocaleString()} GSM frames)
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  defaultValue=""
                  onChange={(e) => {
                    if (e.target.value) handleLoadDiffScenario(e.target.value);
                  }}
                  className="text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
                >
                  <option value="">Compare with Lab Scenario...</option>
                  {SAMPLE_SCENARIOS.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.filename})
                    </option>
                  ))}
                </select>

                <input
                  ref={diffFileRef}
                  type="file"
                  accept=".pcap,.pcapng,.cap,.tsv,.txt"
                  onChange={handleDiffFileUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => diffFileRef.current?.click()}
                  disabled={diffLoading}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded hover:opacity-90 flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Upload className="w-3.5 h-3.5" />
                  {diffLoading ? 'Parsing...' : 'Load Target PCAP'}
                </button>
              </div>
            </div>
            {diffError && (
              <div className="mt-3 p-2.5 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded">
                {diffError}
              </div>
            )}
          </div>

          {!targetReport || !diffSummary ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-10 text-center">
              <GitCompare className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
                Select a Lab Scenario or upload a second .pcap/.pcapng capture
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">
                Compare Cell Towers, LAC shifts, ciphering policies (A5/0 vs A5/1 vs A5/3), alert deltas, and recurring IMSIs/IMEIs across two locations or time windows.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {/* Metric Comparison Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {[
                  {
                    label: 'Security Alerts',
                    base: report.alerts.length,
                    target: targetReport.alerts.length,
                    icon: ShieldAlert,
                  },
                  {
                    label: 'Cell Towers',
                    base: report.cellTowers.length,
                    target: targetReport.cellTowers.length,
                    icon: Radio,
                  },
                  {
                    label: 'Voice Calls',
                    base: report.calls.length,
                    target: targetReport.calls.length,
                    icon: Phone,
                  },
                  {
                    label: 'SMS Messages',
                    base: report.smsMessages.length,
                    target: targetReport.smsMessages.length,
                    icon: MessageSquare,
                  },
                ].map((m) => {
                  const delta = m.target - m.base;
                  const Icon = m.icon;
                  return (
                    <div
                      key={m.label}
                      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-3.5"
                    >
                      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                        <span>{m.label}</span>
                        <Icon className="w-3.5 h-3.5" />
                      </div>
                      <div className="mt-2 flex items-baseline justify-between font-mono tabular-nums">
                        <span className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                          {m.base} <span className="text-slate-400 font-normal">→</span> {m.target}
                        </span>
                        <span
                          className={`text-xs font-semibold ${
                            delta > 0
                              ? 'text-amber-600 dark:text-amber-400'
                              : delta < 0
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {delta > 0 ? `+${delta}` : delta}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Ciphering Policy Side-by-Side */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                  Ciphering Policy Comparison
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                      <tr>
                        <th className="px-4 py-2 font-medium">Algorithm</th>
                        <th className="px-4 py-2 font-medium font-mono">Baseline ({report.metadata.sourceFile})</th>
                        <th className="px-4 py-2 font-medium font-mono">Target ({targetReport.metadata.sourceFile})</th>
                        <th className="px-4 py-2 font-medium font-mono">Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums">
                      {[
                        { label: 'A5/0 (Cleartext / Critical)', b: diffSummary.baseCipher.a50, t: diffSummary.targetCipher.a50 },
                        { label: 'A5/2 (Broken / Critical)', b: diffSummary.baseCipher.a52, t: diffSummary.targetCipher.a52 },
                        { label: 'A5/1 (Legacy Weak)', b: diffSummary.baseCipher.a51, t: diffSummary.targetCipher.a51 },
                        { label: 'A5/3+ (Strong KASUMI)', b: diffSummary.baseCipher.a53, t: diffSummary.targetCipher.a53 },
                      ].map((row) => {
                        const d = row.t - row.b;
                        return (
                          <tr key={row.label}>
                            <td className="px-4 py-2 font-sans font-medium text-slate-800 dark:text-slate-200">{row.label}</td>
                            <td className="px-4 py-2 text-slate-700 dark:text-slate-300">{row.b}</td>
                            <td className="px-4 py-2 text-slate-700 dark:text-slate-300">{row.t}</td>
                            <td className={`px-4 py-2 font-semibold ${d > 0 ? 'text-amber-600 dark:text-amber-400' : d < 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}>
                              {d > 0 ? `+${d}` : d}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Cell Towers & Subscriber Overlap */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-4 space-y-3">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Cell Tower Inventory Diff
                  </h4>
                  <div className="space-y-2 text-xs font-mono">
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-emerald-700 dark:text-emerald-400 mb-1">
                        New Towers in Target ({diffSummary.addedTowers.length})
                      </div>
                      {diffSummary.addedTowers.length === 0 ? (
                        <div className="text-slate-400 font-sans">None</div>
                      ) : (
                        diffSummary.addedTowers.slice(0, 8).map((t) => (
                          <div key={t} className="py-1 px-2 bg-emerald-50/60 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/60 rounded mb-1 text-slate-800 dark:text-slate-200">
                            + {t}
                          </div>
                        ))
                      )}
                    </div>
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-slate-600 dark:text-slate-400 mb-1">
                        Shared Towers ({diffSummary.sharedTowers.length})
                      </div>
                      {diffSummary.sharedTowers.length === 0 ? (
                        <div className="text-slate-400 font-sans">No overlapping Cell IDs</div>
                      ) : (
                        diffSummary.sharedTowers.slice(0, 8).map((t) => (
                          <div key={t} className="py-1 px-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded mb-1 text-slate-700 dark:text-slate-300">
                            = {t}
                          </div>
                        ))
                      )}
                    </div>
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-red-700 dark:text-red-400 mb-1">
                        Absent from Target ({diffSummary.removedTowers.length})
                      </div>
                      {diffSummary.removedTowers.length === 0 ? (
                        <div className="text-slate-400 font-sans">None</div>
                      ) : (
                        diffSummary.removedTowers.slice(0, 8).map((t) => (
                          <div key={t} className="py-1 px-2 bg-red-50/60 dark:bg-red-950/30 border border-red-200 dark:border-red-900/60 rounded mb-1 text-slate-800 dark:text-slate-200">
                            - {t}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-4 space-y-3">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Subscriber (IMSI) & Device (IMEI) Overlap
                  </h4>
                  <div className="space-y-2 text-xs font-mono">
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-amber-700 dark:text-amber-400 mb-1">
                        Recurring IMSIs in Both Captures ({diffSummary.sharedImsis.length})
                      </div>
                      {diffSummary.sharedImsis.length === 0 ? (
                        <div className="text-slate-400 font-sans">No recurring IMSIs across both files</div>
                      ) : (
                        diffSummary.sharedImsis.slice(0, 10).map((im) => (
                          <div key={im} className="py-1 px-2 bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 rounded mb-1 text-slate-900 dark:text-slate-100">
                            {im}
                          </div>
                        ))
                      )}
                    </div>
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-blue-700 dark:text-blue-400 mb-1">
                        New IMSIs in Target ({diffSummary.addedImsis.length})
                      </div>
                      {diffSummary.addedImsis.length === 0 ? (
                        <div className="text-slate-400 font-sans">None</div>
                      ) : (
                        diffSummary.addedImsis.slice(0, 10).map((im) => (
                          <div key={im} className="py-1 px-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded mb-1 text-slate-800 dark:text-slate-200">
                            + {im}
                          </div>
                        ))
                      )}
                    </div>
                    <div>
                      <div className="text-[11px] font-sans font-semibold text-slate-600 dark:text-slate-400 mb-1">
                        Recurring IMEIs ({diffSummary.sharedImeis.length}) · New Target IMEIs ({diffSummary.addedImeis.length})
                      </div>
                      {diffSummary.sharedImeis.length > 0 && (
                        <div className="text-slate-700 dark:text-slate-300">
                          Shared: {diffSummary.sharedImeis.slice(0, 6).join(', ')}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
