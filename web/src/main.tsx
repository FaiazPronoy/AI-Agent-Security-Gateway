// Atkinson Hyperlegible keeps 0 and O, 1 and l apart. An operator comparing account
// numbers for a lookalike needs exactly that.
import "@fontsource/atkinson-hyperlegible-mono/400.css";
import "@fontsource/atkinson-hyperlegible-mono/500.css";
import "@fontsource/atkinson-hyperlegible-next/400.css";
import "@fontsource/atkinson-hyperlegible-next/500.css";
import "@fontsource/atkinson-hyperlegible-next/600.css";
import { Activity, FileDiff, FlaskConical, Gauge, ShieldCheck, ShieldX, UserCheck } from "lucide-react";
import { StrictMode, useCallback, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { api, ApiError, clearToken, readToken, saveToken, type Overview } from "./api";
import "./styles.css";
import { Spinner, useResource } from "./ui";
import { ApprovalsView, BenchView, DecisionView, FeedView, ManifestView, PolicyView } from "./views";

const NAV = [
  { route: "feed", label: "Events", icon: Activity },
  { route: "approvals", label: "Approvals", icon: UserCheck },
  { route: "manifest", label: "Manifest", icon: FileDiff },
  { route: "policy", label: "Dry run", icon: FlaskConical },
  { route: "bench", label: "Benchmark", icon: Gauge },
];

function useRoute(): string[] {
  const parse = () => window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const update = () => setRoute(parse());
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return route;
}

function Mark() {
  return (
    <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden>
      <path fill="currentColor" d="M12 2 4 5v6.5c0 4.8 3.3 8.6 8 10.5 4.7-1.9 8-5.7 8-10.5V5z" />
      <path fill="var(--paper)" d="M12 6v12c-2.9-1.4-5-4-5-7.2V7.1z" />
    </svg>
  );
}

function Gate({ onToken, notice }: { onToken: (token: string) => void; notice: string | null }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(notice);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api<Overview>(value.trim(), "/api/overview");
      saveToken(value.trim());
      onToken(value.trim());
    } catch (caught) {
      setError(
        caught instanceof ApiError && caught.status === 401
          ? "That token is not valid. Copy the link printed by `agentgw serve`."
          : caught instanceof Error
            ? caught.message
            : "Sign-in failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="gate">
      <form className="form" onSubmit={(event) => void submit(event)}>
        <span className="brand"><Mark /> AgentGW</span>
        <h1>Operator access</h1>
        <p className="hint">Open the link printed by `agentgw serve`, or paste its token here.</p>
        <label className="field">
          <span>Operator token</span>
          <input type="password" autoComplete="off" value={value} onChange={(event) => setValue(event.target.value)} />
        </label>
        {error && <p className="deny-text" role="alert">{error}</p>}
        <button className="button primary" disabled={busy || !value.trim()}>
          {busy && <Spinner label="Checking token" />} Open console
        </button>
      </form>
    </main>
  );
}

function AuditStatus({ overview }: { overview: Overview | null }) {
  if (!overview) return <span className="audit muted">Checking audit</span>;
  const { audit } = overview;
  return audit.ok ? (
    <span className="audit ok-text" title={`${audit.checkpoints} signed checkpoints`}>
      <ShieldCheck size={15} aria-hidden /> Audit intact, {audit.events} events
    </span>
  ) : (
    <span className="audit deny-text" title={audit.reason ?? ""}>
      <ShieldX size={15} aria-hidden /> Audit broken at event {audit.first_broken}
    </span>
  );
}

function Console({ token, onUnauthorized }: { token: string; onUnauthorized: () => void }) {
  const route = useRoute();
  const overview = useResource<Overview>(token, "/api/overview", onUnauthorized, 3000);
  const active = route[0] === "decision" ? "feed" : route[0] ?? "feed";
  const props = { token, onUnauthorized };
  const pending = overview.data?.pending_approvals ?? 0;

  return (
    <div className="shell">
      <a className="skip" href="#main-content" onClick={(event) => {
        event.preventDefault();
        document.getElementById("main-content")?.focus();
      }}>Skip to content</a>
      <nav className="nav" aria-label="Console sections">
        <span className="brand"><Mark /> <span>AgentGW</span></span>
        <ul>
          {NAV.map(({ route: target, label, icon: Icon }) => (
            <li key={target}>
              <a href={`#/${target}`} aria-current={active === target ? "page" : undefined}>
                <Icon size={17} aria-hidden />
                <span>{label}</span>
                {target === "approvals" && pending > 0 && (
                  <span className="count" aria-label={`${pending} pending`}>{pending}</span>
                )}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className="content">
        <div className="topbar">
          <AuditStatus overview={overview.data} />
          {overview.data && (
            <span className="tally muted">
              {overview.data.denied} blocked, {overview.data.approval} held, {overview.data.allowed} allowed
            </span>
          )}
        </div>
        <main id="main-content" tabIndex={-1}>
          {active === "feed" && route[0] !== "decision" && <FeedView {...props} />}
          {route[0] === "decision" && route[1] && <DecisionView key={route[1]} id={route[1]} {...props} />}
          {active === "approvals" && <ApprovalsView {...props} />}
          {active === "manifest" && <ManifestView {...props} />}
          {active === "policy" && <PolicyView {...props} />}
          {active === "bench" && <BenchView {...props} />}
        </main>
      </div>
    </div>
  );
}

function App() {
  const [token, setToken] = useState(readToken);
  const [notice, setNotice] = useState<string | null>(null);
  const onUnauthorized = useCallback(() => {
    clearToken();
    setToken("");
    setNotice("Your operator token is no longer valid.");
  }, []);
  useEffect(() => {
    // Opening a new `agentgw serve` link in a tab that already shows the console only changes
    // the hash, so the token has to be picked up here as well as on first load.
    const update = () => {
      if (/token=/.test(window.location.hash)) {
        setNotice(null);
        setToken(readToken());
      }
    };
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return token ? <Console token={token} onUnauthorized={onUnauthorized} /> : <Gate onToken={setToken} notice={notice} />;
}

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
