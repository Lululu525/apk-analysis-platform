export type SampleStatus = "received" | "queued" | "running" | "finished" | "failed";

export type SampleItem = {
  sample_id: string;
  sha256?: string;
  filename: string;
  uploaded_at: string;
  status: SampleStatus;
};

export type SamplesResponse = {
  items: SampleItem[];
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
  has_next: boolean;
  has_prev: boolean;
};

export type Finding = {
  id?: string;
  category?: string;
  severity?: string;
  title?: string;
  description?: unknown;
  remediation?: unknown;
  evidence?: unknown;
};

export type Report = {
  status?: string;
  started_at?: string | null;
  finished_at?: string | null;
  summary?: {
    risk_score?: number;
    risk_level?: string;
    counts?: Partial<Record<"critical" | "high" | "medium" | "low" | "info", number>>;
  };
  findings?: Finding[];
  errors?: unknown[];
};

export type ResultResponse = {
  sample_id: string;
  status: SampleStatus;
  result_ready: boolean;
  message?: string;
  result?: Report;
};

// Same-origin by default: the Vite server forwards /v1 to the backend.
export const API_BASE =
  (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_BASE || "";

export function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const data = await response.json();
      detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data);
    } catch {
      /* keep status text */
    }
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export function pdfUrl(sampleId: string) {
  return `${API_BASE}/v1/samples/${sampleId}/report.pdf`;
}

export function formatDate(value?: string | null) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString("zh-TW", { hour12: false });
}

export function text(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((v) => {
      if (typeof v === "string") return v;
      const r = asRecord(v);
      return r && typeof r.name === "string" ? r.name : "";
    })
    .filter(Boolean);
}

export const statusLabel: Record<SampleStatus, string> = {
  received: "已上傳",
  queued: "排隊中",
  running: "分析中",
  finished: "已完成",
  failed: "失敗",
};

export const severityLabel: Record<string, string> = {
  critical: "嚴重",
  high: "高",
  medium: "中",
  low: "低",
  info: "資訊",
};

export const riskLabel: Record<string, string> = {
  critical: "極高風險",
  high: "高風險",
  medium: "中風險",
  low: "低風險",
  info: "未發現明顯風險",
};

export function shortName(name: string) {
  const parts = name.split(".");
  return parts[parts.length - 1] || name;
}

// ── accounts ──────────────────────────────────────────────────────────────
export type User = { id: number; email: string; name: string };

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export async function fetchMe() {
  return (await apiFetch<{ user: User | null }>("/v1/auth/me")).user;
}
export async function login(email: string, password: string) {
  return (await apiFetch<{ user: User }>("/v1/auth/login", json({ email, password }))).user;
}
export async function signup(name: string, email: string, password: string) {
  return (await apiFetch<{ user: User }>("/v1/auth/signup", json({ name, email, password }))).user;
}
export async function logout() {
  await apiFetch("/v1/auth/logout", { method: "POST" });
}
export async function sendContact(body: { name: string; email: string; topic: string; message: string }) {
  await apiFetch("/v1/contact", json(body));
}
