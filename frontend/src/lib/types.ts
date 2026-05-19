export interface LoginResponse {
  access_token: string;
  token_type: string;
}

export interface FrameworkScore {
  id: number;
  name: string;
  version: string;
  score: number;
  total_controls: number;
  pass: number;
  fail: number;
  partial: number;
  not_assessed: number;
}

export interface DomainScore {
  domain: string;
  score: number;
  total: number;
  pass: number;
  fail: number;
}

export interface Alert {
  id: number;
  wazuh_id: string;
  timestamp: string;
  rule_id: number;
  rule_level: number;
  rule_description: string;
  agent_name: string;
  agent_id: string;
  full_log?: string;
  created_at: string;
}

export interface Violation {
  control_id: string;
  title: string;
  severity: string;
  framework: string;
  domain: string;
}

export interface DashboardData {
  overall_score: number;
  framework_scores: FrameworkScore[];
  domain_scores: DomainScore[];
  recent_alerts: Alert[];
  top_violations: Violation[];
}

export interface Framework {
  id: number;
  name: string;
  version: string;
  description: string;
  total_controls: number;
  controls?: Control[];
}

export interface Control {
  id: number;
  control_id: string;
  title: string;
  description: string;
  domain: string;
  severity: string;
  is_automated: boolean;
  framework_id: number;
  compliance_records?: ComplianceRecord[];
}

export interface ComplianceRecord {
  id: number;
  control_id: number;
  status: 'pass' | 'fail' | 'partial' | 'not_assessed';
  evidence_type: string;
  notes: string;
  assessed_at: string;
  assessed_by: string;
  control?: Control;
  framework_name?: string;
  control_code?: string;
  control_title?: string;
  domain?: string;
}

export interface AlertStats {
  by_level: Record<string, number>;
  by_agent: Record<string, number>;
  by_rule: Record<string, number>;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  action: string;
  entity_type: string;
  entity_id: string;
  user: string;
  details: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
}

export interface SyncStatus {
  last_sync: string;
  total_cached: number;
  status: string;
}

export interface SyncResult {
  message: string;
  alerts_synced: number;
}
