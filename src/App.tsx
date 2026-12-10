import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  Download,
  FileCode2,
  FileJson,
  FileSpreadsheet,
  FileText,
  Globe,
  Menu,
  Moon,
  Radio,
  ShieldAlert,
  Sun,
  Upload,
  X,
} from 'lucide-react';
import { AnalyticsView } from './components/AnalyticsView';
import { CellTowersView } from './components/CellTowersView';
import { CallsSmsView } from './components/CallsSmsView';
import { CipherAuthView } from './components/CipherAuthView';
import { ContributeView } from './components/ContributeView';
import { InvestigationView } from './components/InvestigationView';
import { OverviewView } from './components/OverviewView';
import { PacketExplorerView } from './components/PacketExplorerView';
import { PacketInspectorDrawer } from './components/PacketInspectorDrawer';
import { PagingUssdView } from './components/PagingUssdView';
import { ProtocolDecodersView } from './components/ProtocolDecodersView';
import { SubscribersView } from './components/SubscribersView';
import { VoiceAnalysisView } from './components/VoiceAnalysisView';
import { VoiceWaveformModal, type VoiceModalTarget } from './components/VoiceWaveformModal';
import { exportReportCsv, exportReportJson } from './engine/forensicsEngine';
import { analyzePcapBuffer, analyzeUploadedFile } from './engine/pcapParser';
import { SAMPLE_SCENARIOS } from './engine/sampleCaptures';
import {
  buildWiresharkDisplayFilter,
  formatForensicHtmlReport,
  formatFullForensicDossierText,
} from './engine/textFormatters';
import type { ForensicsReport, PacketInspectRequest } from './engine/types';

type TabId =
  | 'overview'
  | 'investigate'
  | 'packets'
  | 'analytics'
  | 'calls-sms'
  | 'voice-analysis'
  | 'paging-ussd'
  | 'subscribers'
  | 'cipher-auth'
  | 'cell-towers'
  | 'decoders'
  | 'contribute';

const NAV_ITEMS: Array<{ id: TabId; label: string }> = [
  { id: 'overview', label: 'Overview & Alerts' },
  { id: 'investigate', label: 'Investigate' },
  { id: 'packets', label: 'Packet Explorer' },
  { id: 'analytics', label: 'Analytics' },
  { id: 'calls-sms', label: 'Calls & SMS' },
  { id: 'voice-analysis', label: 'Voice Analysis' },
  { id: 'paging-ussd', label: 'Paging & USSD' },
  { id: 'subscribers', label: 'Subscribers' },
  { id: 'cipher-auth', label: 'Ciphering & Auth' },
  { id: 'cell-towers', label: 'Cell Towers & RF' },
  { id: 'decoders', label: 'Protocol Decoders' },
  { id: 'contribute', label: 'Contribute' },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function downloadBlob(content: BlobPart, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(SAMPLE_SCENARIOS[0].id);
  const [rawCaptureBytes, setRawCaptureBytes] = useState<Uint8Array | null>(() =>
    SAMPLE_SCENARIOS[0].buildPcap()
  );
  const [report, setReport] = useState<ForensicsReport>(() => {
    const initialBytes = SAMPLE_SCENARIOS[0].buildPcap();
    return analyzePcapBuffer(initialBytes.buffer as ArrayBuffer, SAMPLE_SCENARIOS[0].filename);
  });

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isParsing, setIsParsing] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(false);
  const [inspectRequest, setInspectRequest] = useState<PacketInspectRequest | null>(null);
  const [voiceModalTarget, setVoiceModalTarget] = useState<VoiceModalTarget | null>(null);
  const [copiedWsFilter, setCopiedWsFilter] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const exportMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const loadSampleScenario = useCallback((scenarioId: string) => {
    const scenario = SAMPLE_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scenario) return;
    setErrorMsg(null);
    setInspectRequest(null);
    setVoiceModalTarget(null);
    const bytes = scenario.buildPcap();
    const parsed = analyzePcapBuffer(bytes.buffer as ArrayBuffer, scenario.filename);
    setActiveScenarioId(scenario.id);
    setRawCaptureBytes(bytes);
    setReport(parsed);
    setMobileNavOpen(false);
  }, []);

  const handleFile = useCallback(async (file: File) => {
    setErrorMsg(null);
    setInspectRequest(null);
    setVoiceModalTarget(null);
    setIsParsing(true);
    try {
      const parsed = await analyzeUploadedFile(file);
      const buf = await file.arrayBuffer();
      setActiveScenarioId(null);
      setRawCaptureBytes(new Uint8Array(buf));
      setReport(parsed);
      setActiveTab('overview');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to parse uploaded capture file.');
    } finally {
      setIsParsing(false);
    }
  }, []);

  const onFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) void handleFile(f);
    e.target.value = '';
  };

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) void handleFile(f);
  };

  const navCounts = useMemo<Record<TabId, number | null>>(
    () => ({
      overview: report.alerts.length,
      investigate: report.imsis.length + report.calls.length + report.smsMessages.length,
      packets: Object.keys(report.packetsByFrame).length,
      analytics: report.commPairs.length,
      'calls-sms': report.calls.length + report.smsMessages.length,
      'voice-analysis':
        (report.voiceFrameTotal ?? 0) > 0
          ? report.voiceFrameTotal
          : (report.tchAssignments?.length ?? 0) + report.calls.length,
      'paging-ussd':
        (report.pagingStats?.totalRequests ?? 0) +
        (report.immAssignmentTotal ?? 0) +
        (report.ussdMessages?.length ?? 0),
      subscribers: report.imsis.length + report.imeis.length + report.tmsis.length,
      'cipher-auth': report.cipherEvents.length + report.authVectors.length,
      'cell-towers': report.cellTowers.length + report.rfMeasurementTotal + report.gmmEvents.length,
      decoders: null,
      contribute: null,
    }),
    [report]
  );

  const inspectFrameByNumber = useCallback(
    (frameNumber: string) => {
      const detail = report.packetsByFrame[frameNumber];
      setInspectRequest({
        frame: frameNumber,
        title: detail?.messageLabel ?? `Frame #${frameNumber}`,
        subtitle: detail ? `${detail.direction} · ${detail.channel}` : 'GSM Um Dissected Frame',
        findingSummary: detail
          ? [
              { label: 'Frame Number', value: `#${detail.frameNumber}` },
              { label: 'Protocol Layer', value: detail.protocolLayer },
              { label: 'Channel', value: detail.channel },
              { label: 'Timestamp (UTC)', value: detail.timestamp },
            ]
          : [{ label: 'Frame Number', value: `#${frameNumber}` }],
      });
    },
    [report.packetsByFrame]
  );

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Overview';

  const handleExportJson = () => {
    const suffix = alertsOnly ? '_alerts' : '';
    const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
    downloadBlob(exportReportJson(report, alertsOnly), `${base}${suffix}_forensics.json`, 'application/json');
    setExportMenuOpen(false);
  };

  const handleExportCsv = () => {
    const suffix = alertsOnly ? '_alerts' : '';
    const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
    downloadBlob(exportReportCsv(report, alertsOnly), `${base}${suffix}_forensics.csv`, 'text/csv');
    setExportMenuOpen(false);
  };

  const handleExportHtml = () => {
    const suffix = alertsOnly ? '_alerts' : '';
    const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
    downloadBlob(
      formatForensicHtmlReport(report, alertsOnly),
      `${base}${suffix}_forensic_report.html`,
      'text/html;charset=utf-8'
    );
    setExportMenuOpen(false);
  };

  const handleExportTxt = () => {
    const suffix = alertsOnly ? '_alerts' : '';
    const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
    downloadBlob(
      formatFullForensicDossierText(report, alertsOnly),
      `${base}${suffix}_forensic_dossier.txt`,
      'text/plain;charset=utf-8'
    );
    setExportMenuOpen(false);
  };

  const handleCopyWiresharkFilter = async () => {
    try {
      await navigator.clipboard.writeText(buildWiresharkDisplayFilter(report));
      setCopiedWsFilter(true);
      setTimeout(() => setCopiedWsFilter(false), 1800);
    } catch {
      // Ignore clipboard denials in sandboxed contexts
    }
  };

  const handleDownloadPcap = () => {
    if (!rawCaptureBytes) return;
    downloadBlob(rawCaptureBytes as BlobPart, report.metadata.sourceFile, 'application/vnd.tcpdump.pcap');
    setExportMenuOpen(false);
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      {/* Brand Wordmark */}
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <div className="flex items-center gap-2.5">
          <Radio className="w-4 h-4 text-slate-900 dark:text-slate-100 shrink-0" />
          <span className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            UmScope
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Primary Workspace Navigation */}
      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <nav aria-label="Forensics modules" className="space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const active = activeTab === item.id;
            const count = navCounts[item.id];
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full px-3 py-2 rounded-md text-sm flex items-center justify-between transition-colors ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="whitespace-nowrap truncate">{item.label}</span>
                {count !== null && (
                  <span
                    className={`font-mono tabular-nums text-xs ${
                      active ? 'text-slate-300 dark:text-slate-600' : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Alerts-Only Mode Toggle */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 px-2">
          <button
            type="button"
            onClick={() => setAlertsOnly((v) => !v)}
            className={`w-full px-3 py-2 rounded-md border text-xs font-medium flex items-center justify-between transition-colors ${
              alertsOnly
                ? 'border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300'
                : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <span className="inline-flex items-center gap-2 whitespace-nowrap">
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              Alerts-Only Mode
            </span>
            <span className="font-mono">{alertsOnly ? 'ON' : 'OFF'}</span>
          </button>
          <p className="mt-1.5 px-1 text-xs text-slate-500 dark:text-slate-400 leading-snug">
            Filters views and exports to security anomalies and weak ciphering findings.
          </p>
        </div>

        {/* Built-in Binary PCAP Lab Scenarios */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 px-2 space-y-2">
          <div className="px-1 text-xs font-medium text-slate-500 dark:text-slate-400">
            Lab Sample Captures (.pcap)
          </div>
          <div className="space-y-1">
            {SAMPLE_SCENARIOS.map((s) => {
              const selected = activeScenarioId === s.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => loadSampleScenario(s.id)}
                  className={`w-full text-left px-2.5 py-2 rounded-md border transition-colors ${
                    selected
                      ? 'border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/80 text-slate-900 dark:text-slate-100'
                      : 'border-transparent hover:bg-slate-50 dark:hover:bg-slate-800/40 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <div className="text-xs font-medium truncate">{s.name}</div>
                  <div className="text-[11px] font-mono text-slate-400 dark:text-slate-500 truncate mt-0.5">
                    {s.filename}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Active Capture Metadata Footer */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 space-y-1.5 shrink-0">
        <div className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
          A forensic scope for the GSM Um air interface.
        </div>
        <div className="pt-1.5 border-t border-slate-100 dark:border-slate-800/80 space-y-0.5">
          <div className="font-mono truncate text-slate-700 dark:text-slate-300" title={report.metadata.sourceFile}>
            {report.metadata.sourceFile}
          </div>
          <div className="font-mono tabular-nums">
            {formatBytes(report.metadata.fileSizeBytes)} · {report.metadata.analyzedFrames} GSM frames
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div
      className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
      onDragOver={(e) => {
        e.preventDefault();
        setIsDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setIsDragging(false);
      }}
      onDrop={onDrop}
    >
      {/* Hidden File Input */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".pcap,.pcapng,.cap,.tsv,.txt"
        onChange={onFileInputChange}
        className="hidden"
      />

      {/* Desktop Fixed Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 max-w-[82vw] h-full shadow-xl">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Dismiss navigation overlay"
            className="flex-1 bg-slate-950/50"
            onClick={() => setMobileNavOpen(false)}
          />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumbs on left, primary actions on right */}
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline whitespace-nowrap">
                Forensics
              </span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <span className="font-mono text-xs text-slate-600 dark:text-slate-300 truncate max-w-[160px] sm:max-w-[240px]">
                {report.metadata.sourceFile}
              </span>
              <span className="text-slate-300 dark:text-slate-700">/</span>
              <span className="font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap truncate">
                {activeNavLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={isParsing}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 rounded-md hover:bg-slate-800 dark:hover:bg-slate-200 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Upload className="w-3.5 h-3.5 shrink-0" />
              {isParsing ? 'Parsing...' : 'Upload PCAP'}
            </button>

            <div ref={exportMenuRef} className="relative">
              <button
                type="button"
                onClick={() => setExportMenuOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5 shrink-0" />
                Export
                <ChevronDown className="w-3.5 h-3.5 shrink-0 text-slate-400" />
              </button>

              {exportMenuOpen && (
                <div className="absolute right-0 mt-1.5 w-60 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md shadow-lg py-1 z-30">
                  <button
                    type="button"
                    onClick={handleExportHtml}
                    className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5"
                  >
                    <Globe className="w-4 h-4 text-slate-400" />
                    Export HTML Forensic Report
                  </button>
                  <button
                    type="button"
                    onClick={handleExportTxt}
                    className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5"
                  >
                    <FileText className="w-4 h-4 text-slate-400" />
                    Export Full TXT Dossier
                  </button>
                  <button
                    type="button"
                    onClick={handleExportJson}
                    className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5 border-t border-slate-100 dark:border-slate-800 mt-1 pt-2"
                  >
                    <FileJson className="w-4 h-4 text-slate-400" />
                    Export JSON Report
                  </button>
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5"
                  >
                    <FileSpreadsheet className="w-4 h-4 text-slate-400" />
                    Export CSV Findings
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopyWiresharkFilter()}
                    className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5 border-t border-slate-100 dark:border-slate-800 mt-1 pt-2"
                  >
                    {copiedWsFilter ? (
                      <>
                        <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                        Copied Wireshark Filter
                      </>
                    ) : (
                      <>
                        <Copy className="w-4 h-4 text-slate-400" />
                        Copy Wireshark Filter
                      </>
                    )}
                  </button>
                  {rawCaptureBytes && (
                    <button
                      type="button"
                      onClick={handleDownloadPcap}
                      className="w-full px-3.5 py-2 text-left text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 flex items-center gap-2.5 border-t border-slate-100 dark:border-slate-800 mt-1 pt-2"
                    >
                      <FileCode2 className="w-4 h-4 text-slate-400" />
                      Download Active .pcap
                    </button>
                  )}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto space-y-6">
          {/* Error Banner */}
          {errorMsg && (
            <div className="p-4 border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 rounded-lg flex items-start justify-between gap-4">
              <div>
                <div className="text-sm font-medium text-red-800 dark:text-red-300">
                  Capture Parsing Error
                </div>
                <div className="mt-0.5 text-xs text-red-700 dark:text-red-400">{errorMsg}</div>
              </div>
              <button
                type="button"
                onClick={() => setErrorMsg(null)}
                aria-label="Dismiss error"
                className="text-red-600 dark:text-red-400 hover:text-red-900 dark:hover:text-red-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* Active Scenario Description & Drop Hint Bar */}
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
            <div>
              {activeScenarioId ? (
                <span>
                  <strong className="font-medium text-slate-800 dark:text-slate-200">
                    {SAMPLE_SCENARIOS.find((s) => s.id === activeScenarioId)?.name}:
                  </strong>{' '}
                  {SAMPLE_SCENARIOS.find((s) => s.id === activeScenarioId)?.description}
                </span>
              ) : (
                <span>
                  Local browser dissection complete · Zero packet data leaves your device.
                </span>
              )}
            </div>
            <span className="font-mono whitespace-nowrap shrink-0">
              Drop .pcap / .pcapng / tshark .tsv anywhere
            </span>
          </div>

          {/* Active Module View */}
          {activeTab === 'overview' && (
            <OverviewView
              report={report}
              alertsOnly={alertsOnly}
              onNavigate={(tab) => setActiveTab(tab as TabId)}
              onInspectPacket={setInspectRequest}
            />
          )}
          {activeTab === 'investigate' && (
            <InvestigationView
              report={report}
              onInspectFrame={inspectFrameByNumber}
            />
          )}
          {activeTab === 'packets' && (
            <PacketExplorerView
              report={report}
              onInspectFrame={inspectFrameByNumber}
            />
          )}
          {activeTab === 'analytics' && (
            <AnalyticsView
              report={report}
              onNavigate={(tab) => setActiveTab(tab as TabId)}
              onInspectPacket={setInspectRequest}
            />
          )}
          {activeTab === 'calls-sms' && (
            <CallsSmsView
              report={report}
              alertsOnly={alertsOnly}
              onInspectPacket={setInspectRequest}
              onInspectVoiceModal={setVoiceModalTarget}
            />
          )}
          {activeTab === 'voice-analysis' && (
            <VoiceAnalysisView
              report={report}
              alertsOnly={alertsOnly}
              onInspectPacket={setInspectRequest}
              onInspectVoiceModal={setVoiceModalTarget}
            />
          )}
          {activeTab === 'paging-ussd' && (
            <PagingUssdView
              report={report}
              alertsOnly={alertsOnly}
              onInspectPacket={setInspectRequest}
            />
          )}
          {activeTab === 'subscribers' && (
            <SubscribersView report={report} onInspectPacket={setInspectRequest} />
          )}
          {activeTab === 'cipher-auth' && (
            <CipherAuthView
              report={report}
              alertsOnly={alertsOnly}
              onInspectPacket={setInspectRequest}
            />
          )}
          {activeTab === 'cell-towers' && (
            <CellTowersView report={report} onInspectPacket={setInspectRequest} />
          )}
          {activeTab === 'decoders' && <ProtocolDecodersView />}
          {activeTab === 'contribute' && <ContributeView />}
        </main>
      </div>

      {/* Global Full Packet Details Drawer */}
      <PacketInspectorDrawer
        request={inspectRequest}
        report={report}
        onClose={() => setInspectRequest(null)}
      />

      {/* Voice Waveform & Speech Codec Inspection Modal */}
      <VoiceWaveformModal
        target={voiceModalTarget}
        sourceFile={report.metadata.sourceFile}
        onClose={() => setVoiceModalTarget(null)}
        onInspectPacket={(req) => {
          setVoiceModalTarget(null);
          setInspectRequest(req);
        }}
      />

      {/* Drag & Drop Full-Viewport Overlay */}
      {isDragging && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 backdrop-blur-xs flex items-center justify-center p-6 pointer-events-none">
          <div className="bg-white dark:bg-slate-900 border-2 border-dashed border-slate-400 dark:border-slate-600 rounded-lg px-10 py-12 text-center max-w-md">
            <Upload className="w-8 h-8 mx-auto text-slate-700 dark:text-slate-300" />
            <p className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
              Drop GSM Capture to Analyze
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Supports binary GSMTAP .pcap / .pcapng files and tshark -T fields .tsv exports
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
