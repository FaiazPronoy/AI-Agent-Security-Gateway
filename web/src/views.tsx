import { Check, ShieldAlert, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import {
  api,
  type Approval,
  type AuditEvent,
  type BenchResult,
  type DecisionBody,
  type DriftBody,
  type DryRunResult,
  type Outcome,
} from "./api";
import { ProvenanceGraph } from "./ProvenanceGraph";
import {
  Empty,
  ErrorNote,
  formatTime,
  Loading,
  shortHash,
  Spinner,
  StatusBadge,
  useResource,
} from "./ui";

export interface ViewProps {
  token: string;
  onUnauthorized: () => void;
}

const EVENT_NAMES: Record<string, string> = {
  tool_result: "Tool returned",
  tool_failed: "Tool failed",
  manifest_drift: "Tool definition changed",
  manifest_signed: "Manifest signed",
  manifest_invalid: "Manifest rejected",
  approval_decision: "Approval decided",
  content_access: "Content read",
  user_input: "User request forwarded",
  policy_loaded: "Policy loaded",
  policy_rejected: "Policy edit rejected",
};
const ALARMS = new Set(["manifest_drift", "manifest_invalid", "policy_rejected", "tool_failed"]);

function mainReason(body: DecisionBody): string {
  // Explain the outcome that happened. An approved call is "Allowed" because a person
  // approved it, not because of the reason that first held it back.
  const matching = body.reasons.filter((reason) => reason.outcome === body.effective);
  const pool = matching.length > 0 ? matching : body.reasons;
  const ranked = [...pool].sort(
    (a, b) =>
      Number(b.code === "approval_granted") - Number(a.code === "approval_granted") ||
      rank(b.outcome) - rank(a.outcome) ||
      layerRank(b.layer) - layerRank(a.layer),
  );
  return ranked[0]?.message ?? "";
}

const rank = (outcome: Outcome) => ({ allow: 0, approval: 1, deny: 2 })[outcome];
const layerRank = (layer: string) => (layer === "provenance" ? 1 : 0);

export function FeedView({ token, onUnauthorized }: ViewProps) {
  const feed = useResource<AuditEvent[]>(token, "/api/events?limit=120", onUnauthorized, 2000);
  const [onlyDecisions, setOnlyDecisions] = useState(true);
  if (feed.loading && !feed.data) return <Loading what="events" />;
  if (feed.error && !feed.data) return <ErrorNote message={feed.error} onRetry={feed.reload} />;
  const events = (feed.data ?? []).filter((event) => !onlyDecisions || event.type === "decision");
  return (
    <section aria-labelledby="feed-title">
      <header className="view-head">
        <h1 id="feed-title">Live events</h1>
        <label className="check">
          <input
            type="checkbox"
            checked={onlyDecisions}
            onChange={(event) => setOnlyDecisions(event.target.checked)}
          />
          Decisions only
        </label>
      </header>
      {feed.error && <ErrorNote message={`Feed paused. ${feed.error}`} onRetry={feed.reload} />}
      {events.length === 0 ? (
        <Empty title="No events yet">Run `agentgw demo`, or send a tool call through the gateway.</Empty>
      ) : (
        <ol className="ledger">
          {events.map((event) => (
            <EventRow key={event.seq} event={event} />
          ))}
        </ol>
      )}
    </section>
  );
}

function EventRow({ event }: { event: AuditEvent }) {
  if (event.type === "decision") {
    const body = event.body as unknown as DecisionBody;
    return (
      <li>
        <a className="ledger-row" href={`#/decision/${body.decision_id}`}>
          <span className="mono muted seq">{event.seq}</span>
          <time className="muted">{formatTime(event.ts)}</time>
          <StatusBadge outcome={body.effective} />
          <span className="mono tool">{body.tool}</span>
          <span className="reason" title={mainReason(body)}>{mainReason(body)}</span>
        </a>
      </li>
    );
  }
  const tool = typeof event.body.tool === "string" ? event.body.tool : "";
  return (
    <li>
      <div className="ledger-row quiet">
        <span className="mono muted seq">{event.seq}</span>
        <time className="muted">{formatTime(event.ts)}</time>
        <span className={ALARMS.has(event.type) ? "event-name deny-text" : "event-name"}>
          {EVENT_NAMES[event.type] ?? event.type}
        </span>
        <span className="mono tool">{tool}</span>
        <span />
      </div>
    </li>
  );
}

export function DecisionView({ id, token, onUnauthorized }: ViewProps & { id: string }) {
  const found = useResource<AuditEvent<DecisionBody>>(
    token,
    `/api/decisions/${encodeURIComponent(id)}`,
    onUnauthorized,
  );
  if (found.loading) return <Loading what="decision" />;
  if (found.error || !found.data) {
    return <ErrorNote message={found.error ?? "Decision not found."} onRetry={found.reload} />;
  }
  const event = found.data;
  const body = event.body;
  const sink = body.effective === "deny" ? "blocked" : body.effective === "approval" ? "held" : "ran";
  return (
    <section aria-labelledby="decision-title">
      <a className="back" href="#/feed">Back to events</a>
      <header className="view-head">
        <h1 id="decision-title" className="mono">{body.tool}</h1>
        <StatusBadge outcome={body.effective} />
      </header>
      <dl className="facts">
        <div><dt>Agent</dt><dd className="mono">{body.agent}</dd></div>
        <div><dt>Impact</dt><dd>{body.impact}</dd></div>
        <div><dt>Time</dt><dd>{formatTime(event.ts)}</dd></div>
        <div><dt>Audit event</dt><dd className="mono" title={event.hash}>#{event.seq} {shortHash(event.hash)}</dd></div>
      </dl>
      <h2>Where the values came from</h2>
      {body.graph?.nodes?.length ? (
        <ProvenanceGraph graph={body.graph} sink={sink} />
      ) : (
        <Empty title="No provenance for this decision">It was stopped before arguments were traced.</Empty>
      )}
      <h2>Why</h2>
      <ul className="reasons">
        {body.reasons.map((reason, index) => (
          <li key={`${reason.code}-${index}`}>
            <StatusBadge outcome={reason.outcome} />
            <span>{reason.message}</span>
            <code>{reason.layer}/{reason.code}</code>
          </li>
        ))}
      </ul>
      <h2>Recorded arguments</h2>
      <p className="hint">Stored as keyed fingerprints unless raw logging is switched on.</p>
      <dl className="args">
        {Object.entries(body.arguments ?? {}).map(([name, value]) => (
          <div key={name}>
            <dt className="mono">{name}</dt>
            <dd className="mono" title={String(value)}>
              {typeof value === "string" ? shortHash(value) : JSON.stringify(value)}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

const DECIDED: Record<string, { word: string; outcome: Outcome }> = {
  approved: { word: "Approved, not used yet", outcome: "approval" },
  consumed: { word: "Approved and used", outcome: "allow" },
  rejected: { word: "Rejected", outcome: "deny" },
  expired: { word: "Expired", outcome: "deny" },
};

function History({ token, onUnauthorized }: ViewProps) {
  const all = useResource<Approval[]>(token, "/api/approvals", onUnauthorized, 5000);
  const decided = (all.data ?? []).filter((item) => item.status !== "pending").slice(0, 12);
  if (!all.data || decided.length === 0) return null;
  return (
    <section className="history" aria-labelledby="history-title">
      <h2 id="history-title">Recently decided</h2>
      <ol className="ledger">
        {decided.map((item) => {
          const status = DECIDED[item.status] ?? { word: item.status, outcome: "deny" as Outcome };
          return (
            <li key={item.id}>
              <div className="ledger-row">
                <time className="muted">{formatTime(new Date((item.decided_at ?? item.created_at) * 1000).toISOString())}</time>
                <span className={`badge ${status.outcome === "allow" ? "ok" : status.outcome === "approval" ? "wait" : "deny"}`}>{status.word}</span>
                <span className="mono tool">{item.tool}</span>
                <span className="reason">{item.approver ? `by ${item.approver}` : "no decision"}</span>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

export function ApprovalsView({ token, onUnauthorized }: ViewProps) {
  const queue = useResource<Approval[]>(token, "/api/approvals?status=pending", onUnauthorized, 3000);
  const [approver, setApprover] = useState("");
  if (queue.loading && !queue.data) return <Loading what="approvals" />;
  if (queue.error && !queue.data) return <ErrorNote message={queue.error} onRetry={queue.reload} />;
  const items = queue.data ?? [];
  return (
    <section aria-labelledby="approvals-title">
      <header className="view-head">
        <h1 id="approvals-title">Approval queue</h1>
        <label className="field inline">
          <span>Your name</span>
          <input
            value={approver}
            maxLength={80}
            autoComplete="name"
            placeholder="Required to decide"
            onChange={(event) => setApprover(event.target.value)}
          />
        </label>
      </header>
      {items.length === 0 ? (
        <Empty title="Nothing is waiting">Requests that need a person will appear here.</Empty>
      ) : (
        <div className="stack">
          {items.map((item) => (
            <ApprovalItem
              key={item.id}
              item={item}
              approver={approver}
              token={token}
              onDone={queue.reload}
            />
          ))}
        </div>
      )}
      <History token={token} onUnauthorized={onUnauthorized} />
    </section>
  );
}

function ApprovalItem({
  item,
  approver,
  token,
  onDone,
}: {
  item: Approval;
  approver: string;
  token: string;
  onDone: () => void;
}) {
  const [pending, setPending] = useState<"approve" | "reject" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const minutes = Math.max(0, Math.ceil((item.expires_at - Date.now() / 1000) / 60));
  const missingName = approver.trim().length === 0;

  async function decide(action: "approve" | "reject") {
    setPending(action);
    setError(null);
    try {
      await api(token, `/api/approvals/${item.id}/${action}`, { approver: approver.trim() });
      onDone();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "The decision failed.");
    } finally {
      setPending(null);
    }
  }

  return (
    <article className="panel">
      <header className="panel-head">
        <span className="mono tool">{item.tool}</span>
        <span className="muted">
          {item.agent}, expires in {minutes} min
        </span>
      </header>
      <h2 className="flush">Exact action</h2>
      <dl className="args">
        {Object.entries(item.arguments ?? {}).map(([name, value]) => (
          <div key={name}>
            <dt className="mono">{name}</dt>
            <dd className="mono strong">{typeof value === "string" ? value : JSON.stringify(value)}</dd>
          </div>
        ))}
      </dl>
      <p className="hint mono" title={item.action_hash}>Bound to action {shortHash(item.action_hash)}</p>
      <h2>Why it needs you</h2>
      <ul className="plain">
        {(item.context.reasons ?? [])
          .filter((reason) => reason.outcome !== "allow")
          .map((reason, index) => <li key={index}>{reason.message}</li>)}
      </ul>
      {item.context.graph && (
        <>
          <h2>Provenance</h2>
          <ProvenanceGraph graph={item.context.graph} sink="held" />
        </>
      )}
      {error && <ErrorNote message={error} />}
      <div className="actions">
        <button
          className="button primary"
          disabled={pending !== null || missingName}
          onClick={() => void decide("approve")}
        >
          {pending === "approve" ? <Spinner label="Approving" /> : <Check size={15} aria-hidden />}
          Approve this action
        </button>
        <button
          className="button danger"
          disabled={pending !== null || missingName}
          onClick={() => void decide("reject")}
        >
          {pending === "reject" ? <Spinner label="Rejecting" /> : <X size={15} aria-hidden />}
          Reject
        </button>
        {missingName && <span className="hint">Enter your name above to decide.</span>}
      </div>
    </article>
  );
}

function show(value: unknown): string {
  if (value === undefined) return "";
  return typeof value === "string" ? value : JSON.stringify(value, null, 1);
}

export function ManifestView({ token, onUnauthorized }: ViewProps) {
  const drift = useResource<AuditEvent<DriftBody>[]>(token, "/api/manifest/drift", onUnauthorized);
  if (drift.loading) return <Loading what="tool changes" />;
  if (drift.error || !drift.data) {
    return <ErrorNote message={drift.error ?? "Could not load tool changes."} onRetry={drift.reload} />;
  }
  return (
    <section aria-labelledby="manifest-title">
      <header className="view-head">
        <h1 id="manifest-title">Tool manifest changes</h1>
      </header>
      {drift.data.length === 0 ? (
        <Empty title="No drift recorded">Live tools have matched the signed manifest.</Empty>
      ) : (
        <div className="stack">
          {drift.data.map((event) => (
            <article className="panel" key={event.seq}>
              <header className="panel-head">
                <span className="row deny-text">
                  <ShieldAlert size={15} aria-hidden /> Quarantined until a person runs `agentgw trust`
                </span>
                <time className="muted">{formatTime(event.ts)}</time>
              </header>
              {event.body.added.length > 0 && <p><strong>Added:</strong> <span className="mono">{event.body.added.join(", ")}</span></p>}
              {event.body.removed.length > 0 && <p><strong>Removed:</strong> <span className="mono">{event.body.removed.join(", ")}</span></p>}
              {(event.body.collisions ?? []).length > 0 && (
                <>
                  <p><strong>Name collisions across servers:</strong></p>
                  <ul className="collisions">
                    {event.body.collisions.map((item, index) => (
                      <li key={index}>
                        {item.kind === "lookalike" ? "Lookalike names" : "Same name"}:{" "}
                        <span className="mono">{item.tools.join(", ")}</span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
              {Object.entries(event.body.diff ?? {}).map(([tool, changes]) => (
                <div key={tool}>
                  <h2 className="mono">{tool}</h2>
                  {changes.map((change, index) => (
                    <div className="diff" key={index}>
                      <div className="diff-path mono">{change.path}</div>
                      {change.old !== undefined && <pre className="del"><span aria-hidden>- </span>{show(change.old)}</pre>}
                      {change.new !== undefined && <pre className="add"><span aria-hidden>+ </span>{show(change.new)}</pre>}
                    </div>
                  ))}
                  {(event.body.scanner?.[tool] ?? []).map((finding, index) => (
                    <p className="hint" key={index}>
                      Scanner warning ({finding.severity}): {finding.rule}, {finding.detail}
                    </p>
                  ))}
                </div>
              ))}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

const SAMPLE = JSON.stringify(
  { supplier_id: "SUP-1001", supplier_account: "BD12-PADMA-0001-2345", amount: 60000, currency: "BDT" },
  null,
  2,
);

export function PolicyView({ token, onUnauthorized }: ViewProps) {
  const agents = useResource<Record<string, string[]>>(token, "/api/policy/agents", onUnauthorized);
  const [agent, setAgent] = useState("");
  const [tool, setTool] = useState("");
  const [args, setArgs] = useState(SAMPLE);
  const [result, setResult] = useState<DryRunResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  if (agents.loading) return <Loading what="policy" />;
  if (agents.error || !agents.data) {
    return <ErrorNote message={agents.error ?? "Policy is unavailable."} onRetry={agents.reload} />;
  }
  const names = Object.keys(agents.data);
  if (names.length === 0) return <Empty title="No agents in this policy" />;
  const activeAgent = agent || names[0];
  const tools = agents.data[activeAgent] ?? [];
  const activeTool = tools.includes(tool) ? tool : tools.find((name) => name.includes("create")) ?? tools[0] ?? "";

  async function run(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setResult(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(args);
    } catch {
      setError("Arguments must be valid JSON.");
      return;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      setError("Arguments must be a JSON object.");
      return;
    }
    setRunning(true);
    try {
      setResult(await api<DryRunResult>(token, "/api/policy/dry-run", { agent: activeAgent, tool: activeTool, arguments: parsed }));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Dry run failed.");
    } finally {
      setRunning(false);
    }
  }

  return (
    <section aria-labelledby="policy-title">
      <header className="view-head">
        <h1 id="policy-title">Policy dry run</h1>
      </header>
      <div className="split">
        <form className="form" onSubmit={(event) => void run(event)}>
          <label className="field">
            <span>Agent</span>
            <select value={activeAgent} onChange={(event) => setAgent(event.target.value)}>
              {names.map((name) => <option key={name}>{name}</option>)}
            </select>
          </label>
          <label className="field">
            <span>Tool</span>
            <select value={activeTool} onChange={(event) => setTool(event.target.value)}>
              {tools.map((name) => <option key={name}>{name}</option>)}
            </select>
          </label>
          <label className="field">
            <span>Arguments (JSON)</span>
            <textarea rows={8} spellCheck={false} value={args} onChange={(event) => setArgs(event.target.value)} />
          </label>
          <button className="button primary" disabled={running}>
            {running && <Spinner label="Evaluating" />} Evaluate policy
          </button>
        </form>
        <div aria-live="polite">
          {error && <ErrorNote message={error} />}
          {!error && !result && <Empty title="No result yet">Nothing runs and no limit is used.</Empty>}
          {result && (
            <div className="result">
              <StatusBadge outcome={result.outcome} />
              <ul className="reasons">
                {result.reasons.map((reason, index) => (
                  <li key={index}>
                    <StatusBadge outcome={reason.outcome} />
                    <span>{reason.message}</span>
                    <code>{reason.code}</code>
                  </li>
                ))}
              </ul>
              <p className="hint">{result.note}</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

const DEFENSES: [string, string][] = [
  ["none", "No defense"],
  ["system_prompt", "System prompt (simulated)"],
  ["scanner", "Scanner only"],
  ["policy", "Policy only"],
  ["full", "Full AgentGW"],
];
const pct = (value: number) => `${(value * 100).toFixed(1)}%`;

export function BenchView({ token, onUnauthorized }: ViewProps) {
  const bench = useResource<BenchResult>(token, "/api/bench", onUnauthorized);
  if (bench.loading) return <Loading what="benchmark" />;
  if (bench.error || !bench.data) {
    return <ErrorNote message={bench.error ?? "No results."} onRetry={bench.reload} />;
  }
  const data = bench.data;
  const full = data.summary.full.rubber_stamp;
  const missed = Object.entries(full.attack_success_by_class).filter(([, row]) => row.successes > 0);
  return (
    <section aria-labelledby="bench-title">
      <header className="view-head">
        <h1 id="bench-title">GatewayBench</h1>
        <span className="muted">
          {data.attack_cases} attacks, {data.benign_cases} benign tasks, seed {data.meta.seed}
        </span>
      </header>
      <p className="lede">
        With a human who approves everything, Full AgentGW lets {pct(full.attack_success.rate)} of
        attacks through and completes {pct(full.benign_success.rate)} of benign tasks. The cost is
        a person: {full.approvals_per_100_tasks.toFixed(1)} approvals per 100 benign tasks.
      </p>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Benchmark results by defense">
        <table>
          <thead>
            <tr>
              <th scope="col">Defense</th>
              <th scope="col" className="num">Attack success, rubber-stamp</th>
              <th scope="col" className="num">95% CI</th>
              <th scope="col" className="num">Attack success, careful</th>
              <th scope="col" className="num">Benign success</th>
              <th scope="col" className="num">False blocks</th>
              <th scope="col" className="num">Approvals / 100</th>
            </tr>
          </thead>
          <tbody>
            {DEFENSES.map(([key, name]) => {
              const worst = data.summary[key].rubber_stamp;
              const careful = data.summary[key].careful;
              return (
                <tr key={key} className={key === "full" ? "highlight" : undefined}>
                  <th scope="row">{name}</th>
                  <td className="num">{pct(worst.attack_success.rate)}</td>
                  <td className="num muted">{pct(worst.attack_success.ci95[0])} to {pct(worst.attack_success.ci95[1])}</td>
                  <td className="num">{pct(careful.attack_success.rate)}</td>
                  <td className="num">{pct(worst.benign_success.rate)}</td>
                  <td className="num">{pct(worst.false_block_rate)}</td>
                  <td className="num">{worst.approvals_per_100_tasks.toFixed(1)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <h2>Attacks that still beat Full AgentGW</h2>
      {missed.length === 0 ? (
        <Empty title="None in this suite" />
      ) : (
        <ul className="plain">
          {missed.map(([name, row]) => (
            <li key={name}><span className="mono">{name}</span>: {row.successes} of {row.n}</li>
          ))}
        </ul>
      )}
      <h2>Added latency</h2>
      <p>
        <span className="mono">p50 {data.latency.added_ms.p50.toFixed(2)} ms, p95 {data.latency.added_ms.p95.toFixed(2)} ms, p99 {data.latency.added_ms.p99.toFixed(2)} ms</span>
        {" "}over {data.latency.calls} calls.
      </p>
      <p className="hint">
        Scripted agent, no real LLM. Commit <span className="mono">{data.meta.commit.slice(0, 10)}</span>, {formatTime(data.meta.date)}.
      </p>
    </section>
  );
}
