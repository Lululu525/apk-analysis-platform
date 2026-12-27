import { useEffect, useRef, useState } from "react";
import type { User } from "./api";
import { login, signup } from "./api";
import type { AuthMode } from "./ui";

export default function AuthModal({
  mode,
  onMode,
  onClose,
  onDone,
}: {
  mode: AuthMode;
  onMode: (mode: AuthMode) => void;
  onClose: () => void;
  onDone: (user: User, mode: AuthMode) => void;
}) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const first = useRef<HTMLInputElement>(null);

  useEffect(() => {
    first.current?.focus();
    setError("");
  }, [mode]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (mode === "signup" && password.length < 8) {
      setError("密碼至少需要 8 個字元");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const user = mode === "login" ? await login(email, password) : await signup(name, email, password);
      onDone(user, mode);
    } catch (err) {
      setError(err instanceof Error ? err.message : "發生錯誤，請稍後再試");
    } finally {
      setBusy(false);
    }
  }

  const isLogin = mode === "login";
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="auth-title">
        <button className="modal-x" onClick={onClose} aria-label="關閉">×</button>
        <img src="/apkris-phoenix.png" width={44} height={44} alt="" aria-hidden="true" />
        <h2 id="auth-title">{isLogin ? "登入 Apkris" : "建立 Apkris 帳號"}</h2>
        <p className="modal-sub">
          {isLogin
            ? "登入後就能看到你帳號裡保存的分析紀錄。"
            : "建立帳號後，分析紀錄會保存在帳號裡，換裝置也能隨時查看。"}
        </p>

        <div className="seg sm" role="tablist" aria-label="登入或註冊">
          <span className="seg-slider" style={{ transform: `translateX(${isLogin ? 0 : 100}%)` }} />
          <button role="tab" aria-selected={isLogin} className={isLogin ? "on" : ""} onClick={() => onMode("login")}>登入</button>
          <button role="tab" aria-selected={!isLogin} className={!isLogin ? "on" : ""} onClick={() => onMode("signup")}>註冊</button>
        </div>

        <form onSubmit={submit} className="form">
          {!isLogin && (
            <label>
              <span>名稱</span>
              <input ref={first} value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：Lulu" maxLength={40} required autoComplete="nickname" />
            </label>
          )}
          <label>
            <span>Email</span>
            <input
              ref={isLogin ? first : undefined}
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@example.com"
              required
              autoComplete="email"
            />
          </label>
          <label>
            <span>密碼</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={isLogin ? "輸入密碼" : "至少 8 個字元"}
              required
              autoComplete={isLogin ? "current-password" : "new-password"}
            />
          </label>
          {error && <p className="form-error" role="alert">{error}</p>}
          <button className="pill lg blue full" disabled={busy}>
            {busy ? "處理中…" : isLogin ? "登入" : "建立帳號"}
          </button>
        </form>
        <p className="modal-foot">
          在這個瀏覽器以訪客身分分析過的 APK，{isLogin ? "登入" : "註冊"}後會自動保存到帳號裡。
        </p>
      </div>
    </div>
  );
}
