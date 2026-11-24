import { AlertTriangle, Ban, CheckCircle2, Clock3, Loader2, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { api, ApiError, type Outcome } from "./api";

export function Spinner({ label = "Working" }: { label?: string }) {
  return <Loader2 className="spin" size={15} role="status" aria-label={label} />;
}

const STATUS: Record<Outcome, { word: string; className: string; icon: ReactNode }> = {
  allow: { word: "Allowed", className: "ok", icon: <CheckCircle2 size={14} aria-hidden /> },
  approval: { word: "Needs approval", className: "wait", icon: <Clock3 size={14} aria-hidden /> },
  deny: { word: "Blocked", className: "deny", icon: <Ban size={14} aria-hidden /> },
};

export function StatusBadge({ outcome }: { outcome: Outcome }) {
  const status = STATUS[outcome];
  return (
    <span className={`badge ${status.className}`}>
      {status.icon}
      {status.word}
    </span>
  );
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="state">
      <Spinner label={`Loading ${what}`} /> Loading {what}
    </p>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state block">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

export function ErrorNote({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="state block error" role="alert">
      <span className="row">
        <AlertTriangle size={15} aria-hidden /> <strong>{message}</strong>
      </span>
      {onRetry && (
        <button className="button" onClick={onRetry}>
          <RefreshCw size={14} aria-hidden /> Try again
        </button>
      )}
    </div>
  );
}

export interface Resource<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

export function useResource<T>(
  token: string,
  path: string,
  onUnauthorized: () => void,
  intervalMs?: number,
): Resource<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const latest = useRef(0);

  const load = useCallback(async () => {
    const request = ++latest.current;
    try {
      const value = await api<T>(token, path);
      if (request === latest.current) {
        setData(value);
        setError(null);
      }
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) onUnauthorized();
      if (request === latest.current) {
        setError(caught instanceof Error ? caught.message : "Request failed.");
      }
    } finally {
      if (request === latest.current) setLoading(false);
    }
  }, [token, path, onUnauthorized]);

  useEffect(() => {
    setLoading(true);
    setData(null);
    void load();
    if (!intervalMs) return undefined;
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [load, intervalMs]);

  return { data, error, loading, reload: () => void load() };
}

export function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
}

export function shortHash(value: string | null | undefined): string {
  return value ? `${value.slice(0, 12)}…` : "none";
}
