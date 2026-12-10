export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type CipherStatus = 'CRITICAL' | 'WARNING' | 'OK';
export type AlertCategory =
  | 'CIPHERING'
  | 'IMSI_CATCHER'
  | 'AUTH_REPLAY'
  | 'CELL_ANOMALY'
  | 'SMS_SECURITY';

export interface DissectedRow {
  frameNumber: string;
  timeEpoch: number;
  arfcn?: string;
  uplink?: boolean;
  timeslot?: string;
  subSlot?: string;
  chanType?: string;
  protocolLayer?: 'RR' | 'MM' | 'CC' | 'SMS' | 'BCCH' | 'OTHER';
  messageLabel?: string;
  mmTypes: number[];
  rrTypes: number[];
  ccTypes: number[];
  ccTi?: number;
  ccCause?: number;
  idTypes: number[];
  imsis: string[];
  imeis: string[];
  imeisvs: string[];
  tmsis: string[];
  clgPartyBcd: string[];
  cldPartyBcd: string[];
  connectedPartyBcd: string[];
  msisdns: string[];
  smsDirection?: 'MO' | 'MT' | 'UNKNOWN';
  smsSmsc?: string;
  smsOa?: string;
  smsDa?: string;
  smsScts?: string;
  smsText?: string;
  smsTpUd?: string;
  smsPid?: string;
  smsDcs?: string;
  smsUdl?: string;
  smsUdhi?: string;
  smsUdhConcat?: { ref: number; total: number; part: number };
  smsRpMr?: number;
  smsTpFirstOctet?: number;
  lapdmSegments?: string[];
  voiceFrame?: {
    subType: number;
    channelType: string;
    codec: string;
    isEncrypted: boolean;
    isExportableGsmFr: boolean;
    payloadBytes: number;
    payloadHex: string;
    gsmFn: number;
    signalDbm: number;
    snrDb: number;
  };
  tchAssignment?: {
    targetTimeslot: number;
    targetChannelType: string;
    hopping: boolean;
    targetArfcn?: number;
    maio?: number;
    hsn?: number;
    speechMode: string;
  };
  pagingEntries?: Array<{
    pagingType: 'Type 1' | 'Type 2' | 'Type 3';
    identityType: 'IMSI' | 'TMSI';
    identity: string;
    channelNeeded: string;
  }>;
  immAssignment?: {
    isGprsTbf: boolean;
    channelType: string;
    timeslot: number;
    hopping: boolean;
    targetArfcn?: number;
    maio?: number;
    hsn?: number;
    timingAdvance: number;
    requestReference: number;
  };
  ussd?: {
    messageType: string;
    operation: string;
    dcs: string;
    text: string;
    rawHex: string;
    direction: 'MS -> Network' | 'Network -> MS' | 'Unknown';
  };
  sysInfo?: {
    siType: 'SI1' | 'SI2' | 'SI3' | 'SI4' | 'SI5' | 'SI6';
    t3212Minutes?: number;
    croDb?: number;
    attAllowed?: boolean;
    dtxMode?: string;
    radioLinkTimeout?: number;
    arfcns?: number[];
  };
  rfMeasurement?: {
    rxlevFull: number;
    rxlevSub: number;
    rxqualFull: number;
    rxqualSub: number;
    dtxUsed: boolean;
    baUsed: boolean;
    neighborCount: number;
  };
  gmmEvent?: {
    messageType: string;
    protocol: 'GMM' | 'SM';
    identity?: string;
    rai?: string;
  };
  staticFillFrame?: boolean;
  rrSc: number[];
  rrAlgId: number[];
  rands: string[];
  sress: string[];
  mccs: string[];
  mncs: string[];
  lacs: string[];
  cellIds: string[];
  packetDetail?: PacketDetailRecord;
}

export interface VoiceFrameRecord {
  frame: string;
  timestamp: string;
  epochSec: number;
  direction: 'Uplink (MS -> BTS)' | 'Downlink (BTS -> MS)' | 'Unknown';
  arfcn: string;
  timeslot: string;
  subSlot: string;
  gsmFn: number;
  channelType: string;
  codec: string;
  isEncrypted: boolean;
  isExportableGsmFr: boolean;
  payloadBytes: number;
  payloadHex: string;
  signalDbm: number;
  snrDb: number;
  cipherState: string;
  cipherRisk: CipherStatus;
}

export interface VoiceStreamSummary {
  id: string;
  arfcn: string;
  timeslot: string;
  subSlot: string;
  direction: 'Uplink (MS -> BTS)' | 'Downlink (BTS -> MS)' | 'Unknown';
  channelType: string;
  codec: string;
  frameCount: number;
  estimatedDurationSec: number;
  totalPayloadBytes: number;
  firstFrame: string;
  lastFrame: string;
  sampleFrames: string[];
  avgSignalDbm: number;
  cipherState: string;
  cipherRisk: CipherStatus;
  isExportableGsmFr: boolean;
  gsmFrHexFrames: string[];
}

export interface TchAssignmentRecord {
  frame: string;
  timestamp: string;
  sourceChannel: string;
  targetTimeslot: number;
  targetChannelType: string;
  hopping: boolean;
  targetArfcn?: number;
  maio?: number;
  hsn?: number;
  speechMode: string;
  cipherState: string;
}

export interface PagingRecord {
  frame: string;
  timestamp: string;
  arfcn: string;
  pagingType: 'Type 1' | 'Type 2' | 'Type 3';
  identityType: 'IMSI' | 'TMSI';
  identity: string;
  channelNeeded: string;
  resolvedImsi: string;
}

export interface ImmediateAssignmentRecord {
  frame: string;
  timestamp: string;
  sourceArfcn: string;
  isGprsTbf: boolean;
  channelType: string;
  timeslot: number;
  hopping: boolean;
  targetArfcn?: number;
  maio?: number;
  hsn?: number;
  timingAdvance: number;
  estimatedDistanceMeters: number;
  requestReference: number;
}

export interface UssdRecord {
  id: string;
  frame: string;
  timestamp: string;
  direction: 'MS -> Network' | 'Network -> MS' | 'Unknown';
  messageType: string;
  operation: string;
  dcs: string;
  text: string;
  rawHex: string;
  channel: string;
  subscriber: string;
  cipherState: string;
  cipherRisk: CipherStatus;
}

export interface SystemInfoProfile {
  arfcn: string;
  siTypesSeen: string[];
  t3212Minutes: number | null;
  croDb: number | null;
  attAllowed: boolean | null;
  radioLinkTimeout: number | null;
  cellAllocationArfcns: number[];
  neighborArfcns: number[];
  firstFrame: string;
}

export interface RfMeasurementRecord {
  frame: string;
  timestamp: string;
  epochSec: number;
  arfcn: string;
  timeslot: string;
  rxlevFullDbm: number;
  rxlevSubDbm: number;
  rxqualFull: number;
  rxqualSub: number;
  dtxUsed: boolean;
  neighborCount: number;
}

export interface GmmEventRecord {
  frame: string;
  timestamp: string;
  direction: 'Uplink (MS -> BTS)' | 'Downlink (BTS -> MS)' | 'Unknown';
  protocol: 'GMM' | 'SM';
  messageType: string;
  channel: string;
  identity: string;
  rai: string;
}

export interface FillFrameAuditSummary {
  totalLapdmFrames: number;
  static2bFillFrames: number;
  staticFillOnWeakCipher: number;
  sampleFrames: string[];
}

export interface PacketLayerField {
  name: string;
  value: string;
  hex?: string;
}

export interface PacketProtocolLayer {
  name: string;
  summary: string;
  fields: PacketLayerField[];
}

export interface PacketDetailRecord {
  frameNumber: string;
  timestamp: string;
  epochSec: number;
  capturedBytes: number;
  linkTypeLabel: string;
  direction: 'Uplink (MS -> BTS)' | 'Downlink (BTS -> MS)' | 'Unknown';
  protocolLayer: 'RR' | 'MM' | 'CC' | 'SMS' | 'BCCH' | 'OTHER';
  messageLabel: string;
  channel: string;
  rawFrameHex: string;
  gsmtapHex: string;
  l3Hex: string;
  layers: PacketProtocolLayer[];
}

export interface CallLifecycleStep {
  frame: string;
  timestamp: string;
  message: string;
  direction: 'Uplink (MS -> BTS)' | 'Downlink (BTS -> MS)' | 'Unknown';
  detail?: string;
}

export interface PacketInspectRequest {
  frame: string;
  title: string;
  subtitle?: string;
  severity?: string;
  relatedFrames?: string[];
  findingSummary?: Array<{ label: string; value: string }>;
  textDossier?: string;
}

export interface ImsiRecord {
  imsi: string;
  firstFrame: string;
  lastFrame: string;
  count: number;
}

export interface ImeiRecord {
  value: string;
  type: 'IMEI' | 'IMEISV';
  tac: string;
  vendor: string;
  luhnValid: boolean | null;
  firstFrame: string;
  count: number;
}

export interface TmsiRecord {
  tmsi: string;
  firstFrame: string;
  lastFrame: string;
  count: number;
}

export interface TmsiMapping {
  tmsi: string;
  imsi: string;
  frame: string;
  timestamp: string;
  sourceMessage: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface CallRecord {
  id: string;
  frame: string;
  timestamp: string;
  direction: 'MO (Outgoing)' | 'MT (Incoming)' | 'Unknown';
  callingNumber: string;
  callingTon: string;
  callingNpi: string;
  callingPresentation: string;
  rawCallingHex: string;
  calledNumber: string;
  calledTon: string;
  calledNpi: string;
  rawCalledHex: string;
  connectedNumber: string;
  msisdn: string;
  decoder: string;
  subscriber: string;
  channel: string;
  callState: string;
  causeLabel: string;
  durationSec: number | null;
  cipherState: string;
  cipherRisk: CipherStatus;
  relatedFrames: string[];
  lifecycleSteps: CallLifecycleStep[];
}

export interface SmsRecord {
  id: string;
  frame: string;
  timestamp: string;
  direction: 'MO (Submit)' | 'MT (Deliver)' | 'Unknown';
  sender: string;
  recipient: string;
  smsc: string;
  scts: string;
  text: string;
  rawHex: string;
  decoder: string;
  encoding: string;
  tpPid: string;
  tpDcs: string;
  messageClass: string;
  isSilentType0: boolean;
  isFlashClass0: boolean;
  hasSensitiveContent: boolean;
  sensitiveFlags: string[];
  multipartInfo: string;
  cipherState: string;
  cipherRisk: CipherStatus;
  subscriber: string;
  relatedFrames: string[];
}

export interface CipherEvent {
  frame: string;
  timestamp: string;
  sc: number;
  algorithm: string;
  status: CipherStatus;
  channel: string;
  subscriber: string;
}

export interface AuthVector {
  reqFrame: string;
  respFrame: string;
  timestamp: string;
  rand: string;
  sres: string;
  subscriber: string;
  replayed: boolean;
}

export interface CellTower {
  mcc: string;
  mnc: string;
  lac: string;
  cellId: string;
  arfcn: string;
  firstSeenFrame: string;
  lastSeenFrame: string;
  packetCount: number;
}

export interface LacTransition {
  frame: string;
  timestamp: string;
  lac: string;
  cellId: string;
  arfcn: string;
}

export interface SecurityAlert {
  id: string;
  severity: SeverityLevel;
  category: AlertCategory;
  frame: string;
  timestamp: string;
  summary: string;
  details: string;
}

export interface TimelineEvent {
  frame: string;
  epochSec: number;
  timestamp: string;
  layer: 'RR' | 'MM' | 'CC' | 'SMS' | 'BCCH' | 'OTHER';
  label: string;
  channel: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'OK';
}

export interface CommPairSummary {
  partyA: string;
  partyB: string;
  callCount: number;
  smsCount: number;
  unencryptedCount: number;
  lastSeenFrame: string;
  channels: string[];
}

export interface ForensicsReport {
  metadata: {
    sourceFile: string;
    sourceFormat: 'PCAP' | 'PCAPNG' | 'TSHARK_TSV' | 'JSON';
    fileSizeBytes: number;
    analyzedFrames: number;
    totalPacketsInFile: number;
    alertCounts: Record<SeverityLevel, number>;
    parsedAt: string;
  };
  imsis: ImsiRecord[];
  imeis: ImeiRecord[];
  tmsis: TmsiRecord[];
  tmsiMappings: TmsiMapping[];
  calls: CallRecord[];
  smsMessages: SmsRecord[];
  voiceStreams: VoiceStreamSummary[];
  voiceFrames: VoiceFrameRecord[];
  voiceFrameTotal: number;
  tchAssignments: TchAssignmentRecord[];
  pagingEvents: PagingRecord[];
  pagingStats: {
    totalRequests: number;
    imsiPages: number;
    tmsiPages: number;
    uniquePagedImsis: number;
    uniquePagedTmsis: number;
  };
  immAssignments: ImmediateAssignmentRecord[];
  immAssignmentTotal: number;
  ussdMessages: UssdRecord[];
  systemInfoProfiles: SystemInfoProfile[];
  rfMeasurements: RfMeasurementRecord[];
  rfMeasurementTotal: number;
  gmmEvents: GmmEventRecord[];
  fillFrameAudit: FillFrameAuditSummary;
  cipherEvents: CipherEvent[];
  authVectors: AuthVector[];
  cellTowers: CellTower[];
  lacTimeline: LacTransition[];
  timeline: TimelineEvent[];
  commPairs: CommPairSummary[];
  protocolCounts: Record<'RR' | 'MM' | 'CC' | 'SMS' | 'BCCH' | 'OTHER', number>;
  packetsByFrame: Record<string, PacketDetailRecord>;
  alerts: SecurityAlert[];
}

export interface BcdDecodeBreakdown {
  decoded: string;
  tonLabel: string;
  npiLabel: string;
  presentationLabel: string;
  hasTonNpi: boolean;
  skippedOctet3a: boolean;
  steps: Array<{
    octetHex: string;
    lowNibble: string;
    highNibble: string;
    digits: string;
  }>;
}
