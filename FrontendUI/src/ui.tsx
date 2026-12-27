import type { ReactNode } from "react";
import type { SampleStatus } from "./api";
import { statusLabel } from "./api";

export type Route =
  | { name: "home" }
  | { name: "analyze" }
  | { name: "result"; id: string };

export function parseRoute(hash: string): Route {
  const path = hash.replace(/^#/, "");
  const m = path.match(/^\/result\/([\w-]+)/);
  if (m) return { name: "result", id: m[1] };
  if (path.startsWith("/analyze")) return { name: "analyze" };
  return { name: "home" };
}

export function go(route: Route) {
  window.location.hash =
    route.name === "home" ? "/" : route.name === "analyze" ? "/analyze" : `/result/${route.id}`;
  window.scrollTo({ top: 0 });
}

export function Logo(_: { dark: boolean }) {
  return <img src="/apkris-phoenix.png" width={34} height={34} alt="" aria-hidden="true" style={{ display: "block" }} />;
}

export function Nav({
  dark,
  route,
  right,
}: {
  dark: boolean;
  route: Route;
  right?: ReactNode;
}) {
  return (
    <header className={`nav ${dark ? "dark" : "light"}`}>
      <button className="brand" onClick={() => go({ name: "home" })} aria-label="Apkris 首頁">
        <Logo dark={dark} />
        <span className="brand-copy">
          <strong>Apkris</strong>
          <small>Android 元件越權分析</small>
        </span>
      </button>
      <nav className="nav-links" aria-label="主選單">
        <button
          onClick={() => go({ name: "home" })}
          aria-current={route.name === "home" ? "page" : undefined}
        >
          首頁
        </button>
        <button
          onClick={() => go({ name: "analyze" })}
          aria-current={route.name !== "home" ? "page" : undefined}
        >
          APK 分析
        </button>
      </nav>
      <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
        {right ?? (
          <button className={`pill sm ${dark ? "white" : "blue"}`} onClick={() => go({ name: "analyze" })}>
            開始分析
          </button>
        )}
      </div>
    </header>
  );
}

export function StatusChip({ status, reportFailed }: { status: SampleStatus; reportFailed?: boolean }) {
  if (reportFailed || status === "failed") return <span className="chip bad">分析失敗</span>;
  if (status === "finished") return <span className="chip ok">已完成</span>;
  if (status === "running" || status === "queued")
    return (
      <span className="chip info">
        <span className="blink">{statusLabel[status]}…</span>
      </span>
    );
  return <span className="chip none">{statusLabel[status]}</span>;
}

export function Toast({ message, kind }: { message: string; kind: "info" | "success" | "error" }) {
  if (!message) return null;
  return (
    <div className={`toast ${kind}`} role={kind === "error" ? "alert" : "status"}>
      {message}
    </div>
  );
}
