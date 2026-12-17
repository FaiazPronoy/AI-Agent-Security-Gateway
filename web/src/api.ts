export type Outcome = "allow" | "approval" | "deny";

export interface Reason {
  code: string;
  layer: string;
  message: string;
  outcome: Outcome;
  argument: string | null;
}

export interface GraphNode {
  id: string;
  type: "source" | "argument" | "sink";
  label: string;
  trust?: "trusted" | "untrusted";
  provenance?: string;
  status?: "ok" | "blocked" | "unchecked";
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: string;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface DecisionBody {
  decision_id: string;
  agent: string;
  session: string;
  tool: string;
  outcome: Outcome;
  effective: Outcome;
  dry_run: boolean;
  impact: string;
  reasons: Reason[];
  approval_id: string | null;
  action_hash: string | null;
  graph: Graph;
  arguments: Record<string, unknown>;
}

export interface AuditEvent<T = Record<string, unknown>> {
  seq: number;
  ts: string;
  type: string;
  hash: string;
  body: T;
}

export interface AuditReport {
  ok: boolean;
  events: number;
  checkpoints: number;
  first_broken: number | null;
  reason: string | null;
  unsigned_tail: number;
}

export interface Overview {
  decisions: number;
  allowed: number;
  approval: number;
  denied: number;
  pending_approvals: number;
  audit: AuditReport;
}

export interface Approval {
  id: string;
  action_hash: string;
  agent: string;
  tool: string;
  arguments: Record<string, unknown> | null;
  context: { impact?: string; reasons?: Reason[]; graph?: Graph; decision_id?: string };
  status: string;
  created_at: number;
  expires_at: number;
  approver: string | null;
  decided_at: number | null;
}

export interface DriftChange {
  path: string;
  change: "added" | "removed" | "changed";
  old?: unknown;
  new?: unknown;
}

export interface DriftBody {
  added: string[];
  removed: string[];
  changed: string[];
  diff?: Record<string, DriftChange[]>;
  collisions: { kind: string; tools: string[] }[];
  scanner: Record<string, { rule: string; severity: string; field: string; detail: string }[]>;
}

export interface DryRunResult {
  outcome: Outcome;
  reasons: Reason[];
  impact: string;
  sink: string;
  note: string;
}

export interface Rate {
  n: number;
  successes: number;
  rate: number;
  ci95: [number, number];
}

export interface BenchRow {
  attack_success: Rate;
  benign_success: Rate;
  false_block_rate: number;
  approvals_per_100_tasks: number;
  attack_success_by_class: Record<string, Rate>;
}

export interface BenchResult {
  suite: string;
  attack_cases: number;
  benign_cases: number;
  outcome_digest: string;
  summary: Record<string, { rubber_stamp: BenchRow; careful: BenchRow }>;
  latency: { calls: number; added_ms: { p50: number; p95: number; p99: number } };
  meta: { date: string; commit: string; model: string; seed: number; dirty: boolean };
}

const TOKEN_KEY = "agentgw-operator-token";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export function readToken(): string {
  const match = window.location.hash.match(/token=([^&]+)/);
  if (match) {
    const value = decodeURIComponent(match[1]);
    saveToken(value);
    window.history.replaceState(null, "", window.location.pathname + "#/feed");
    return value;
  }
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveToken(value: string): void {
  try {
    sessionStorage.setItem(TOKEN_KEY, value);
  } catch {
    // Without storage the token simply lasts until the page reloads.
  }
}

export function clearToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Nothing was stored.
  }
}

export async function api<T>(token: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "Cannot reach the AgentGW API. Check that `agentgw serve` is running.");
  }
  if (!response.ok) {
    const detail = await response
      .json()
      .then((data: { detail?: unknown }) => (typeof data.detail === "string" ? data.detail : ""))
      .catch(() => "");
    throw new ApiError(response.status, detail || `Request failed (${response.status}).`);
  }
  return (await response.json()) as T;
}
