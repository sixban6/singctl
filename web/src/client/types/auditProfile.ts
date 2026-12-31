export type AuditAppCategory =
  | 'video'
  | 'social'
  | 'ai_dev'
  | 'shopping'
  | 'gaming'
  | 'music'
  | 'gaming_music'
  | 'system'
  | 'other';

export type AuditDeviceProfileRange = 'today' | 'yesterday' | '24h' | '7d' | '14d' | '30d' | '90d';

export interface AuditDeviceTargetStat {
  target: string;
  bytes: number;
  uploadBytes?: number;
  downloadBytes?: number;
  isUnknown?: boolean;
  outbound?: string;
  riskScore?: number;
}

export interface AuditDeviceLiveApp {
  appName: string;
  category: string;
  categoryLabel: string;
  outbound: string;
  chains?: string[];
  uploadBps: number;
  downloadBps: number;
  activeConns: number;
  sampleTarget?: string;
}

export interface AuditDeviceSessionBlock {
  appName: string;
  category: AuditAppCategory | string;
  categoryLabel: string;
  startMin: number;
  endMin: number;
  startLabel: string;
  endLabel: string;
  durationMin: number;
  hour: number;
}

export interface AuditDeviceContinuousStretch {
  minutes: number;
  startTime: string;
  endTime: string;
  topApp?: string;
  date?: string;
}

export interface AuditDeviceMiddayRest {
  detected: boolean;
  startTime?: string;
  endTime?: string;
  minutes?: number;
}

export interface AuditDeviceCircadianProfile {
  wakeTime?: string;
  sleepTime?: string;
  estSleepHours?: number;
  sleepStatus?: 'completed' | 'pending' | 'away_before_wake' | 'insufficient' | 'not_applicable' | string;
  sleepDate?: string;
  bedtimeNextDay?: boolean;
  avgSleepHours?: number;
  sleepSampleNights?: number;
  leaveHomeTime?: string;
  returnHomeTime?: string;
  awayStatus?: 'returned' | 'away' | 'at_home' | 'insufficient' | 'not_applicable' | string;
  awayHours?: number;
  awaySampleDays?: number;
  longestStretch?: AuditDeviceContinuousStretch;
  postMidnightMinutes?: number;
  lateNightStreakDays?: number;
  middayRest?: AuditDeviceMiddayRest;
  lastInteractionTime?: string;
  lastInteractionApp?: string;
  lastInteractionDate?: string;
  lastInteractionUnix?: number;
  wakeApp?: string;
  bedtimeApp?: string;
  regularityScore: number;
  routineLabel: string;
  nightMinutes: number;
  weekdayAvgMin: number;
  weekendAvgMin: number;
  weekendShiftPct: number;
}

export interface AuditDeviceHabitTransition {
  fromApp: string;
  toApp: string;
  count: number;
  probabilityPct: number;
}

export interface AuditDeviceAttentionProfile {
  focusScore: number;
  switchingPerHour: number;
  shortSessionPct: number;
  multiTaskPct: number;
  styleLabel: string;
  styleDetail: string;
}

export interface AuditDeviceRadarScores {
  focus: number;
  techAi: number;
  media: number;
  social: number;
  global: number;
  discipline: number;
}

export interface AuditDeviceBehaviorAnomaly {
  id: string;
  severity: 'high' | 'warn' | 'info' | string;
  title: string;
  detail: string;
  metric?: string;
}

export interface AuditDeviceBaselineDrift {
  baselineAvgMinutes: number;
  deltaPct: number;
  trend: 'surge' | 'drop' | 'steady' | 'insufficient' | string;
  anomalies: AuditDeviceBehaviorAnomaly[];
  newApps?: string[];
  newDomains?: string[];
}

export interface AuditDeviceShadowProfile {
  offScreenUploadBytes: number;
  offScreenDownloadBytes: number;
  backgroundMinutes: number;
  suspiciousFlows: number;
  highRiskFlows: number;
  maxSecurityScore: number;
  maxPrivacyScore: number;
  pcdnFlows: number;
  topShadowTargets: AuditDeviceTargetStat[];
}

export interface AuditDeviceFingerprint {
  vendor: string;
  osFamily: string;
  formFactor: string;
  confidence: 'high' | 'medium' | 'low' | string;
  evidence?: string[];
}

export interface AuditDeviceAppStat {
  appName: string;
  category: AuditAppCategory | string;
  categoryLabel: string;
  isInfra: boolean;
  foregroundMinutes: number;
  backgroundMinutes: number;
  sessions: number;
  avgSessionMin: number;
  longestSessionMin: number;
  uploadBytes: number;
  downloadBytes: number;
  bytesPerMinMb?: number;
  proxySharePct?: number;
  primaryOutbound?: string;
  peakPeriod: string;
  lastSeen?: string;
  sampleTargets?: string[];
  catalogSuffixes?: string[];
  targets?: AuditDeviceTargetStat[];
  sessionsList?: string[];
  liveUploadBps?: number;
  liveDownloadBps?: number;
  activeConns?: number;
  isFirstSeen?: boolean;
}

export interface AuditDeviceCategoryStat {
  category: AuditAppCategory | string;
  label: string;
  minutes: number;
  sharePct: number;
  bytes: number;
}

export interface AuditDeviceHourStat {
  hour: number;
  foregroundMinutes: number;
  bytes: number;
}

export interface AuditDeviceDayStat {
  date: string;
  foregroundMinutes: number;
  uploadBytes: number;
  downloadBytes: number;
  topApp?: string;
  topAppMinutes?: number;
}

export interface AuditDevicePersonaTag {
  id: string;
  label: string;
  tone: 'accent' | 'ok' | 'warn' | 'neutral' | string;
  detail: string;
}

export interface AuditProfileCandidate {
  label: string;
  probabilityPct: number;
}

export interface AuditProfileTraitInference {
  label: string;
  subLabel?: string;
  estimatedAge?: number;
  ageMin?: number;
  ageMax?: number;
  confidence: number;
  evidence?: string[];
  candidates?: AuditProfileCandidate[];
}

export interface AuditPersonalityProfile {
  mbtiTendency: string;
  archetype?: string;
  summary: string;
  confidence: number;
  evidence?: string[];
}

export interface AuditJungFunctionScore {
  code: string;
  label: string;
  score: number;
}

export interface AuditJungianProfile {
  attitude: string;
  dominantFunction: string;
  auxiliaryFunction: string;
  inferiorFunction: string;
  functionStack: string[];
  functionScores: AuditJungFunctionScore[];
  primaryArchetype: string;
  secondaryArchetype: string;
  personaMask: string;
  shadowAspect: string;
  individuationScore: number;
  insight: string;
  confidence: number;
  evidence?: string[];
}

export interface AuditPsychodynamicTriadProfile {
  coreTemperament: string;
  synthesisSummary: string;
  jungian: AuditJungianProfile;
}

export interface AuditInterestAffinity {
  topic: string;
  score: number;
  evidence?: string;
}

export interface AuditSocioeconomicProfile {
  tier: string;
  techSavviness: number;
  globalIndex: number;
  nightOwlIndex: number;
  workLifeBalance: string;
  confidence: number;
  evidence?: string[];
}

export interface AuditDeepPersonaProfile {
  dataQuality: 'high' | 'medium' | 'low' | 'insufficient' | 'non_human' | 'multi_user' | string;
  sampleNote: string;
  confidenceOverall?: number;
  effectiveMinutes?: number;
  historicalDaysUsed?: number;
  gender: AuditProfileTraitInference;
  ageBracket: AuditProfileTraitInference;
  occupation: AuditProfileTraitInference;
  lifeStage?: string;
  personality: AuditPersonalityProfile;
  psychodynamics?: AuditPsychodynamicTriadProfile;
  socioeconomic: AuditSocioeconomicProfile;
  interests?: AuditInterestAffinity[];
  keyTakeaways?: string[];
  careSuggestions?: AuditDeviceProfileSuggestion[];
  behaviorDossier: string;
}

export interface AuditDeviceProfileStorage {
  retentionDays: number;
  historyDays: number;
  historyBytes: number;
  maxHistoryBytes: number;
  autoCleanup: boolean;
  hotDays?: number;
  archiveDays?: number;
  archiveBytes?: number;
  archiveMaxBytes?: number;
  tierMode?: 'hot_only' | 'standard' | 'spacious' | 'custom' | string;
}

export interface AuditDeviceMergedPeer {
  ip: string;
  originalName: string;
  source: 'auto' | 'manual' | string;
  confidence: number;
  reasons: string[];
  policyBadges?: string[];
  linkedAt?: string;
}

export interface AuditDeviceDriftSuggestion {
  oldIp: string;
  oldName: string;
  newIp: string;
  newName: string;
  confidence: number;
  reasons: string[];
  sharedApps: string[];
  sharedRareDomains: string[];
}

export interface AuditProfileMergeConfig {
  enabled: boolean;
  autoThreshold: number;
  policyFollow?: boolean;
  policyThreshold?: number;
}

export interface AuditDeviceWakeupItem {
  appName: string;
  target: string;
  connCount: number;
  bytes: number;
  category: string;
  isNight: boolean;
}

export interface AuditDeviceDirectIPNovelty {
  target: string;
  bytes: number;
  connCount: number;
  outbound: string;
  riskScore: number;
}

export interface AuditDeviceOutboundStat {
  outbound: string;
  bytes: number;
  sharePct: number;
  connCount: number;
  isDirect: boolean;
}

export interface AuditDeviceProxyLeakItem {
  target: string;
  appName: string;
  outbound: string;
  bytes: number;
  reason: string;
}

export interface AuditDeviceRetryStormItem {
  target: string;
  appName: string;
  outbound: string;
  connCount: number;
  downBytes: number;
  reason: string;
}

export interface AuditDeviceBandwidthApp {
  appName: string;
  category: string;
  bytes: number;
  foregroundMinutes: number;
  bytesPerMinMb: number;
  proxySharePct: number;
}

export interface AuditDeviceFactualMetrics {
  uploadDownloadRatio: number;
  uploadRatioStatus: 'normal' | 'elevated' | 'abnormal' | string;
  backgroundWakeups?: AuditDeviceWakeupItem[];
  firstSeenApps?: string[];
  firstSeenDirectIps?: AuditDeviceDirectIPNovelty[];
  outboundBreakdown?: AuditDeviceOutboundStat[];
  proxyLeakSuspects?: AuditDeviceProxyLeakItem[];
  retryStorms?: AuditDeviceRetryStormItem[];
  topBandwidthApps?: AuditDeviceBandwidthApp[];
  ecosystem?: string;
  ecosystemConfidence?: number;
  ecosystemEvidence?: string[];
  ipv4Bytes: number;
  ipv6Bytes: number;
  ipv6SharePct: number;
  ipv4Conns: number;
  ipv6Conns: number;
}

export interface AuditDevicePersonPeer {
  deviceIp: string;
  deviceName: string;
  deviceRole: string;
  onlineNow: boolean;
}

export interface AuditDevicePersonBinding {
  personId: string;
  personName: string;
  peers: AuditDevicePersonPeer[];
}

export interface AuditPersonGroup {
  id: string;
  name: string;
  deviceIps: string[];
}

export interface AuditHousePersonProfile {
  personId: string;
  personName: string;
  deviceIps: string[];
  devices: AuditDevicePersonPeer[];
  onlineNow: boolean;
  presenceStatus?: 'at_home' | 'away' | 'returned' | 'sleeping' | string;
  totalForegroundMinutes: number;
  uploadBytes: number;
  downloadBytes: number;
  hourlySparkline?: number[];
  wakeTime?: string;
  sleepTime?: string;
  topApps?: AuditDeviceAppStat[];
}

export interface AuditDeviceProfile {
  deviceIp: string;
  associatedIps?: string[];
  mergedPeers?: AuditDeviceMergedPeer[];
  person?: AuditDevicePersonBinding;
  deviceName: string;
  deviceMac?: string;
  deviceRole: string;
  allowOverseas: boolean;
  range: AuditDeviceProfileRange;
  generatedAt: string;
  codename?: string;
  fingerprint: AuditDeviceFingerprint;
  totalForegroundMinutes: number;
  totalBackgroundMinutes: number;
  activeAppCount: number;
  uploadBytes: number;
  downloadBytes: number;
  proxySharePct: number;
  isNatSubRouter: boolean;
  peakHourLabel: string;
  personaTags: AuditDevicePersonaTag[];
  categories: AuditDeviceCategoryStat[];
  topApps: AuditDeviceAppStat[];
  systemApps: AuditDeviceAppStat[];
  hourlyTimeline: AuditDeviceHourStat[];
  dailyTrend: AuditDeviceDayStat[];
  dailyAppBreakdown?: Record<string, AuditDeviceAppStat[]>;
  liveNow: AuditDeviceLiveApp[];
  sessionsTimeline: AuditDeviceSessionBlock[];
  circadian: AuditDeviceCircadianProfile;
  attention: AuditDeviceAttentionProfile;
  habitTransitions: AuditDeviceHabitTransition[];
  radar: AuditDeviceRadarScores;
  baselineDrift: AuditDeviceBaselineDrift;
  shadow: AuditDeviceShadowProfile;
  factualMetrics?: AuditDeviceFactualMetrics;
  deepPersona?: AuditDeepPersonaProfile;
  storage: AuditDeviceProfileStorage;
}

export interface AuditDeviceProfileSuggestion {
  id: string;
  action: 'route_app' | 'block_app' | 'classify_domain' | 'limit_device' | 'inspect_shadow' | 'inspect_timeline' | 'open_psyche' | string;
  title: string;
  detail: string;
  target?: string;
  appName?: string;
  tone?: 'accent' | 'warn' | 'ok' | 'neutral' | string;
}

export interface AuditDeviceProfileAISummary {
  ok: boolean;
  source: string;
  codename?: string;
  summary: string;
  highlights?: string[];
  risks?: string[];
  suggestions?: AuditDeviceProfileSuggestion[];
  cached?: boolean;
  generatedAt: string;
}

export interface AuditHouseDeviceProfileCard {
  deviceIp: string;
  associatedIps?: string[];
  mergedPeers?: AuditDeviceMergedPeer[];
  personId?: string;
  personName?: string;
  deviceName: string;
  deviceMac?: string;
  deviceRole: string;
  vendor?: string;
  osFamily?: string;
  codename?: string;
  allowOverseas: boolean;
  onlineNow: boolean;
  liveApps?: AuditDeviceLiveApp[];
  foregroundMinutes: number;
  baselineAvgMinutes: number;
  deltaPct: number;
  uploadBytes: number;
  downloadBytes: number;
  proxySharePct: number;
  nightMinutes: number;
  gamingMinutes: number;
  videoMinutes: number;
  maxRiskScore: number;
  highRiskCount: number;
  suspiciousCount: number;
  topApps: AuditDeviceAppStat[];
  hourlySparkline: number[];
  peakHourLabel: string;
  personaTags: AuditDevicePersonaTag[];
  ageBracket?: string;
  genderLabel?: string;
  occupation?: string;
  personalityType?: string;
  jungArchetype?: string;
  coreTemperament?: string;
  techSavviness?: number;
}

export interface AuditHouseDeviceHourRow {
  deviceIp: string;
  deviceName: string;
  deviceRole: string;
  totalMins: number;
  hours: number[];
}

export interface AuditHouseAppDeviceShare {
  deviceIp: string;
  deviceName: string;
  foregroundMinutes: number;
  bytes: number;
}

export interface AuditHouseAppDistribution {
  appName: string;
  category: AuditAppCategory | string;
  categoryLabel: string;
  totalMinutes: number;
  totalBytes: number;
  deviceCount: number;
  catalogSuffixes?: string[];
  devices: AuditHouseAppDeviceShare[];
}

export interface AuditDeviceCoOccurrence {
  deviceAIp: string;
  deviceAName: string;
  deviceBIp: string;
  deviceBName: string;
  similarityPct: number;
  sharedApps: string[];
  hypothesis: string;
  confirmedPersonId?: string;
  confirmedPersonName?: string;
}

export interface AuditHouseUnknownDomain {
  domain: string;
  totalBytes: number;
  deviceCount: number;
  primaryDeviceIp: string;
  primaryDeviceName: string;
  devices: string[];
}

export interface AuditHouseDevicePresence {
  deviceIp: string;
  deviceName: string;
  personName?: string;
  status: 'at_home' | 'away' | 'returned' | 'sleeping' | string;
  leaveHomeTime?: string;
  returnHomeTime?: string;
  awayHours?: number;
}

export interface AuditHousePresenceSummary {
  atHomeCount: number;
  awayCount: number;
  sleepingCount: number;
  emptyHouseWindow?: string;
  allHomeWindow?: string;
  portableDevices?: AuditHouseDevicePresence[];
}

export interface AuditHouseProfileOverview {
  range: AuditDeviceProfileRange;
  generatedAt: string;
  activeDeviceCount: number;
  onlineDeviceCount: number;
  totalForegroundMinutes: number;
  totalUploadBytes: number;
  totalDownloadBytes: number;
  proxySharePct: number;
  nightActiveDevices: string[];
  unknownDomainCount: number;
  presence?: AuditHousePresenceSummary;
  persons?: AuditHousePersonProfile[];
  devices: AuditHouseDeviceProfileCard[];
  hourlyMatrix: AuditHouseDeviceHourRow[];
  topApps: AuditHouseAppDistribution[];
  coOccurrences: AuditDeviceCoOccurrence[];
  unknownDomains: AuditHouseUnknownDomain[];
  driftSuggestions?: AuditDeviceDriftSuggestion[];
  mergeConfig?: AuditProfileMergeConfig;
}

export interface AuditAppCatalogItem {
  name: string;
  category?: string;
  infra?: boolean;
  aliases?: string[];
  suffixes?: string[];
}

export interface AuditAppCatalogView {
  appCount: number;
  suffixCount: number;
  aliasCount: number;
  hasOverride: boolean;
  overridePath: string;
  lastError?: string;
  customItems: AuditAppCatalogItem[];
  builtinApps: string[];
}

export interface AuditAppCatalogUpsertRequest {
  name: string;
  category: string;
  infra?: boolean;
  suffixes: string[];
}

export interface AuditAppCatalogMutationResult {
  ok: boolean;
  message: string;
  view: AuditAppCatalogView;
}
