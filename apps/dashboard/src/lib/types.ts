export interface Session {
  session_id: string;
  attacker_ip: string;
  country?: string;
  start_time: string;
  end_time?: string;
  duration_seconds?: number;
  username?: string;
  password?: string;
  auth_success?: boolean;
  protocol?: string;
  commands_executed: number;
  files_transferred?: number;
  credentials_tried?: number;
  intent?: string;
  skill_level?: number;
  asn?: string;
  disconnection_reason?: string;

  // Computed/derived fields for UI compatibility
  src_ip?: string;
  src_country?: string;
  command_count?: number;
  intent_history?: string[];
  threat_score?: number;
  tactics?: string[];
  // closed = a close was recorded; no_close_recorded = still open or close event missing
  // (telemetry cannot distinguish the two, so nothing is ever labelled "live").
  lifecycle_status?: 'closed' | 'no_close_recorded';
  // Evidence-based labels only:
  //  accepted            = at least one auth success event recorded
  //  rejected            = auth attempts recorded, none successful
  //  no_success_recorded = commands observed but no auth success event recorded
  //  unknown             = no auth evidence
  auth_outcome?: 'accepted' | 'rejected' | 'no_success_recorded' | 'unknown';
  // Whether command events exist for the session. This is NOT a claim about
  // shell access having been "granted"; it only reports observed command events.
  shell_status?: 'commands_observed' | 'no_commands';
  status?: 'closed' | 'failed' | 'no_close_recorded';
  assessment?: FinalAssessment;
}

// Fields are null when the stored record does not contain them; never filled with guesses.
export interface FinalAssessment {
  status: 'classified' | 'insufficient_evidence' | 'unknown' | 'not_analyzed';
  intent: string;
  threat_level: 'low' | 'medium' | 'high' | 'critical' | 'unclassified';
  threat_score?: number | null;
  skill_level?: number | null;
  mitre_techniques: string[];
  tactics: string[];
  confidence?: number | null;
  evidence_count: number;
  analysis_status: 'completed' | 'insufficient_evidence' | 'pending';
  analyzed_at?: string | null;
  source: string;
  provenance: string;
}

export interface AdaptiveDeceptionRecord {
  status: 'NOT_EVALUATED' | 'EVALUATED_NO_ACTION' | 'PASSIVE_TELEMETRY' | 'DECEPTION_APPLIED' | 'FAILED';
  action_taken: boolean;
  decision: string;
  reason: string;
  strategy?: string;
  details?: Record<string, any>;
}

export interface AnalysisRoutingRecord {
  analysis_tier: 'RULE_BASED' | 'LOCAL_LLM' | 'CLOUD_LLM' | string;
  provider: string;
  behavioral_complexity_score: number;
  bcs_version: string;
  routing_version: string;
  thresholds: {
    local_llm_min_bcs: number;
    cloud_llm_min_bcs: number;
    [key: string]: number;
  };
  reason: string[];
  dominant_factors: string[];
  routed_at: string;
}

export interface BehavioralComplexityRecord {
  behavioral_complexity_score: number;
  complexity_level: 'LOW' | 'MODERATE' | 'HIGH' | 'VERY HIGH' | string;
  factors: Record<string, {
    score: number;
    max_score: number;
    reason: string;
  }>;
  explanation: string[];
  scoring_version: string;
}

export interface ForensicCaseFile {
  case_id: string;
  exported_at: string;
  session: Session;
  attacker: {
    ip: string;
    country: string;
    asn?: string;
  };
  assessment: FinalAssessment;
  auth_attempts: AuthEvent[];
  commands: Command[];
  timeline: any[];
  threat_intel?: any;
  adaptive_deception?: AdaptiveDeceptionRecord | null;
  behavioral_complexity?: BehavioralComplexityRecord;
  behavioral_complexity_score?: number;
  complexity_level?: string;
  complexity_factors?: Record<string, any>;
  complexity_explanation?: string[];
  scoring_version?: string;
  analysis_routing?: AnalysisRoutingRecord;
}

export interface Command {
  event_id?: string;
  id?: string;
  session_id: string;
  timestamp: string;
  command: string;
  arguments?: string[];
  output?: string;
  exit_code?: number;
  duration_ms?: number;
  // NOTE: never derive "success" from exit_code; the honeypot emulates a shell and
  // exit code 0 does not prove a command executed on a real system.
  success?: boolean;
  intent?: string;
  intent_confidence?: number;
  mitre_techniques?: string[];
  attacker_ip?: string;
  country?: string;
  protocol?: string;
  source_class?: string;
}

export interface AuthEvent {
  event_id?: string;
  id?: string;
  session_id: string;
  timestamp: string;
  username: string;
  password: string;
  success: boolean;
  auth_method?: string;
  src_ip?: string;
  src_port?: number;
  attacker_ip?: string;
  country?: string;
}

export interface IOC {
  type: string;
  value: string;
  context?: string;
  confidence?: number;
  first_seen?: string;
}

export interface Technique {
  technique_id: string;
  name?: string;
  tactic?: string;
  severity?: string;
  trigger?: string;
  confidence?: number;
}

export interface SessionSummaryDetail {
  session_id: string;
  summary: string;
  intent: string;
  skill_level: number;
  mitre_techniques: string[];
  iocs: (IOC | Record<string, any>)[];
  created_at: string;
  // Compatibility fields
  primary_objective?: string;
  narrative?: string;
  techniques_summary?: string;
  iocs_of_interest?: string[];
  risk_level?: string;
  defensive_recommendations?: string[];
  generated_at?: string;
  model?: string;
}

// Backward-compatible alias
export type SessionSummary = SessionSummaryDetail;

export interface ThreatIntelligenceEvent {
  session_id?: string;
  timestamp?: string;
  iocs?: IOC[];
  techniques?: Technique[];
  tactic_summary?: Record<string, number>;
  summary?: SessionSummaryDetail;
}

export interface ThreatIntelItem {
  id: string;
  ioc_type: string;
  ioc_value: string;
  confidence: number;
  mitre_techniques: string[];
  mitre_tactics: string[];
  severity: string;
  context: string;
  enrichment: Record<string, any>;
  created_at: string;
}

export interface MitreTechniqueCount {
  technique: string;
  count: number;
}

export interface TopAttacker {
  attacker_ip: string;
  country: string;
  sessions?: number;
  total_sessions?: number;
  unique_sessions?: number;
  total_commands?: number;
  max_skill_level?: number;
  primary_intent?: string;
  last_seen?: string;
}

export interface AttackerDetail {
  attacker_ip: string;
  country: string;
  total_sessions: number;
  unique_sessions: number;
  first_seen?: string | null;
  last_seen?: string | null;
  total_commands: number;
  sessions_with_commands: number;
  total_auth_attempts: number;
  successful_auth_attempts: number;
  sessions_with_successful_auth: number;
  classified_sessions: number;
  unknown_sessions: number;
  unclassified_sessions: number;
  max_skill_level: number | null;
  primary_intent: string;
  recent_sessions: Session[];
  top_commands?: { command: string; executions: number; sessions: number }[];
  intent_breakdown?: { intent: string; sessions: number }[];
  source_category?: 'external' | 'internal' | 'synthetic' | 'orphan' | string;
  metric_errors?: string[];
  classification_note?: string;
}

// GET /explorer/sessions (server-side filtered, sorted and paged over distinct sessions)
export interface ExplorerItem {
  session_id: string;
  start_time: string;
  end_time: string | null;
  duration_seconds: number;
  attacker_ip: string;
  country: string | null;
  protocol: string;
  source_category: 'external' | 'internal' | 'synthetic' | 'orphan' | string;
  command_count: number;
  auth_attempts: number;
  auth_success_events: number;
  auth_outcome: 'accepted' | 'rejected' | 'no_auth_events';
  lifecycle_status: 'closed' | 'no_close_recorded';
  intent: string;
  skill_level: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | null;
  ai_status: 'recorded_run' | 'summary_only' | 'not_analyzed';
  latest_analysis_tier: string | null;
  latest_analysis_status: string | null;
  latest_analysis_at: string | null;
}

export interface ExplorerResponse {
  items: ExplorerItem[];
  total: number;
  returned: number;
  limit: number;
  offset: number;
  has_more: boolean;
  sort: string;
  order: 'asc' | 'desc';
  filters: Record<string, unknown>;
  degraded: string[];
  generated_at: string;
  notes: Record<string, string>;
}

export interface TopCommand {
  command: string;
  executions: number;
  unique_sessions: number;
  unique_sources?: number;
  external_attackers?: number;
  internal_sources?: number;
  external_executions?: number;
  internal_executions?: number;
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface CommandSourceBreakdown {
  attacker_ip: string;
  country: string;
  source_class: string;
  executions: number;
  unique_sessions: number;
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface CommandEventItem {
  event_id: string;
  session_id: string;
  timestamp: string;
  command: string;
  arguments?: string[];
  output?: string;
  exit_code?: number;
  duration_ms?: number;
  attacker_ip?: string;
  country?: string;
  protocol?: string;
  source_class?: string;
}

export interface CommandDataQuality {
  raw_physical_rows: number;
  attributable_events: number;
  excluded_synthetic_events: number;
  orphan_events: number;
}

export interface CommandSummary {
  command: string;
  total_executions: number;
  unique_sessions: number;
  unique_sources: number;
  external_attackers: number;
  internal_sources: number;
  external_executions: number;
  internal_executions: number;
  first_seen?: string | null;
  last_seen?: string | null;
  sources: CommandSourceBreakdown[];
  recent_events: CommandEventItem[];
  data_quality: CommandDataQuality;
}

export interface AdaptiveStrategy {
  name: string;
  description: string;
}

export interface AdaptationEvent {
  id?: string;
  session_id: string;
  timestamp: string;
  intent: string;
  strategy: string;
  action: string;
  success: boolean;
  details?: Record<string, unknown>;
}

export interface QuarantinedSessionsBreakdown {
  total: number;
  internal_infrastructure: number;
  synthetic_tests: number;
  orphan_sessions: number;
}

export interface DataIntegrityStore {
  total_commands_raw: number;
  orphan_commands: number;
  synthetic_commands: number;
  internal_commands: number;
  external_commands: number;
  total_sessions_raw: number;
  external_sessions: number;
  quarantined_sessions: number;
  total_auth_attempts_raw?: number;
  orphan_auth_attempts?: number;
  external_auth_attempts?: number;
  formula_balanced: boolean;
  auth_formula_balanced?: boolean;
}

export interface AuthOutcomes {
  total_attempts: number;
  accepted_attempts: number;
  rejected_attempts: number;
  accepted_sessions: number;
  interactive_sessions: number;
  command_bearing_sessions?: number;
}

export interface Stats {
  // All-time totals (authoritative)
  total_sessions: number;
  total_commands: number;
  unique_attackers: number;

  // Authoritative external attacker metrics (Phase 3.2 truthful semantics)
  external_sessions?: number;
  external_commands?: number;
  external_auth_sessions?: number;
  quarantined_sessions?: QuarantinedSessionsBreakdown;
  interactive_sessions?: number;
  command_bearing_sessions?: number;
  unique_external_attackers?: number;
  auth_outcomes?: AuthOutcomes;
  data_integrity?: DataIntegrityStore;
  assessed_sessions_count?: number;
  unassessed_sessions_count?: number;

  // Recent window (configurable, default 24h)
  recent_sessions: number;
  recent_commands: number;
  recent_unique_attackers: number;

  // Active sessions
  active_sessions: number;
  active_sessions_source?: string;
  generated_at?: string;
  cache_ttl_seconds?: number;
  cache_age_seconds?: number;
  threat_distribution_source?: string;
  metric_errors?: string[];

  // Aggregated data for charts
  top_intents: { intent: string; count: number }[];
  top_countries: { country: string; count: number; attackers?: number }[];
  threat_distribution: { level: string; count: number }[];
  sessions_per_hour: { hour: string; count: number; date?: string }[];
  commands_per_day: { date: string; count: number }[];
  sessions_per_day?: { date: string; count: number }[];
  successful_auth_sessions?: number;
}

export interface RealTimeEvent {
  type: 'session_start' | 'session_end' | 'command' | 'auth' | 'intent' | 'adaptation' | 'threat_intel';
  timestamp: string;
  data: unknown;
}

export interface DashboardState {
  sessions: Session[];
  selectedSession: Session | null;
  // Per-case load state: a failed fetch must be shown as an error, never as "no evidence"
  sessionError: string | null;
  commands: Command[];
  commandsLoaded: boolean;
  commandsError: string | null;
  commandsRequestedLimit: number;
  sessionAuth: AuthEvent[];
  authLoaded: boolean;
  authError: string | null;
  threatIntelError: string | null;
  threatIntel: ThreatIntelligenceEvent | null;
  threatIntelItems: ThreatIntelItem[];
  mitreTechniques: MitreTechniqueCount[];
  topCommands: TopCommand[];
  topAttackers: TopAttacker[];
  stats: Stats | null;
  statsLoading: boolean;
  // The time window (hours) the current `stats` were computed for.
  statsHours: number | null;
  statsError: string | null;
  sessionsLoading: boolean;
  sessionsError: string | null;
  realTimeEvents: RealTimeEvent[];
  globalCommands: Command[];
  globalCommandsLoading: boolean;
  globalAuth: AuthEvent[];
  globalAuthLoading: boolean;
  globalAuthError: string | null;
  authStats: AuthStats | null;
  authStatsLoading: boolean;
  authStatsError: string | null;
  isConnected: boolean;
  isLiveConnected: boolean;
  liveEventCount: number;
  filters: {
    status: string;
    intent: string;
    country: string;
    dateRange: [Date | undefined, Date | undefined];
  };
}

export interface AuthStats {
  total_probes: number;
  authenticated_sessions: number;
  unique_sources: number;
  unique_usernames: number;
  unique_passwords: number;
  top_usernames: { username: string; count: number }[];
  top_passwords: { password: string; count: number }[];
  auth_policy?: string;
  publickey_allowed?: boolean;
}

export interface MitreInterpretationItem {
  technique_id: string;
  interpretation: string;
}

export interface RiskAssessment {
  verified_severity: string;
  contextual_impact: string;
}

export interface AIForensicAnalysis {
  incident_summary: string;
  likely_intent: string;
  key_evidence: string[];
  attack_progression: string[];
  mitre_interpretation: MitreInterpretationItem[];
  risk_assessment: RiskAssessment | string;
  recommended_actions: string[];
  confidence: 'High' | 'Medium' | 'Low' | string;
  limitations: string[];
  analyzed_at?: string;
  model_used?: string;
}

export interface AIAnalysisResponse {
  session_id: string;
  analysis: AIForensicAnalysis;
  cached: boolean;
  evidence_hash?: string;
  model_used?: string;
  timestamp: string;
}
// Recorded analysis executions (clouddecept.analysis_runs), newest first.
export interface AnalysisRun {
  run_id: string;
  executed_at: string;
  endpoint: string | null;
  initial_tier: string | null;
  final_tier: string | null;
  final_status: string | null;
  orchestration_reason: string | null;
  provider: string | null;
  model: string | null;
  fallback_reason: string | null;
  forensic_evidence_hash: string | null;
  analysis_context_hash: string | null;
  validation_version: string | null;
  attempt_count: number;
  attempts: any[];
  final_analysis: any;
  raw_model_output_bytes: number;
  latency_ms: number | null;
}

export interface AnalysisRunsResponse {
  session_id: string;
  total_runs: number;
  returned: number;
  truncated: boolean;
  runs: AnalysisRun[];
  recorded_since: string;
  note: string;
}

export interface EvidenceIntegrity {
  session_id: string;
  evidence_schema_version: string;
  analysis_context_version: string;
  analysis_evidence_version?: string;
  hash_algorithm: string;
  forensic_evidence_hash: string | null;
  analysis_context_hash: string | null;
  command_count: number;
  bcs_version?: string;
  routing_version?: string;
  interpretation: string;
}

// GET /incidents/high-value
export interface HighValueItem extends ExplorerItem {
  matched_rule: 'command_evidence' | 'accepted_auth_high_skill' | string;
  reasons: string[];
}

export interface HighValueRule {
  id: string;
  label: string;
  total: number;
  view_params: Record<string, string>;
}

export interface HighValueResponse {
  window_hours: number;
  total_qualifying: number;
  returned: number;
  items: HighValueItem[];
  rules: HighValueRule[];
  note: string;
  degraded: string[];
  generated_at: string;
  cache_ttl_seconds: number;
  cache_age_seconds: number;
}
