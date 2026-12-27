import { useEffect, useRef, useState } from "react";
import type { SampleStatus, User } from "./api";
import { statusLabel } from "./api";

export type Route =
  | { name: "home" }
  | { name: "analyze" }
  | { name: "contact" }
  | { name: "method" }
  | { name: "result"; id: string };

export function parseRoute(hash: string): Route {
  const path = hash.replace(/^#/, "");
  const m = path.match(/^\/result\/([\w-]+)/);
  if (m) return { name: "result", id: m[1] };
  if (path.startsWith("/analyze")) return { name: "analyze" };
  if (path.startsWith("/contact")) return { name: "contact" };
  if (path.startsWith("/method")) return { name: "method" };
  return { name: "home" };
}

export function go(route: Route) {
  window.location.hash =
    route.name === "result" ? `/result/${route.id}` : route.name === "home" ? "/" : `/${route.name}`;
  window.scrollTo({ top: 0 });
}

export function Logo(_: { dark: boolean }) {
  return <img src="/apkris-phoenix.png" width={34} height={34} alt="" aria-hidden="true" style={{ display: "block" }} />;
}

export type AuthMode = "login" | "signup";

function UserMenu({ user, dark, onLogout }: { user: User; dark: boolean; onLogout: () => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  return (
    <div className="user-menu" ref={ref}>
      <button className={`pill sm ${dark ? "glass" : "gray"} user-btn`} onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <span className="avatar">{user.name.slice(0, 1).toUpperCase()}</span>
        {user.name}
      </button>
      {open && (
        <div className="menu" role="menu">
          <div className="menu-head">
            <b>{user.name}</b>
            <span>{user.email}</span>
          </div>
          <button role="menuitem" onClick={() => { setOpen(false); go({ name: "analyze" }); }}>我的分析紀錄</button>
          <button role="menuitem" className="danger" onClick={() => { setOpen(false); onLogout(); }}>登出</button>
        </div>
      )}
    </div>
  );
}

export function Nav({
  dark,
  route,
  user,
  onAuth,
  onLogout,
}: {
  dark: boolean;
  route: Route;
  user: User | null;
  onAuth: (mode: AuthMode) => void;
  onLogout: () => void;
}) {
  const links: { label: string; to: Route; active: boolean }[] = [
    { label: "首頁", to: { name: "home" }, active: route.name === "home" },
    { label: "APK 分析", to: { name: "analyze" }, active: route.name === "analyze" || route.name === "result" },
    { label: "研究方法", to: { name: "method" }, active: route.name === "method" },
    { label: "聯絡我們", to: { name: "contact" }, active: route.name === "contact" },
  ];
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
        {links.map((l) => (
          <button key={l.label} onClick={() => go(l.to)} aria-current={l.active ? "page" : undefined}>
            {l.label}
          </button>
        ))}
      </nav>
      <div className="nav-actions">
        {user ? (
          <UserMenu user={user} dark={dark} onLogout={onLogout} />
        ) : (
          <>
            <button className={`nav-text ${dark ? "on-dark" : ""}`} onClick={() => onAuth("login")}>登入</button>
            <button className={`pill sm ${dark ? "white" : "blue"}`} onClick={() => onAuth("signup")}>註冊</button>
          </>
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
