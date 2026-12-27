import { useEffect, useState } from "react";
import type { User } from "./api";
import { sendContact } from "./api";
import { go } from "./ui";

const TOPICS = ["平台使用問題", "回報分析錯誤", "研究合作", "其他"];

export default function Contact({ user }: { user: User | null }) {
  const [name, setName] = useState(user?.name ?? "");
  const [email, setEmail] = useState(user?.email ?? "");
  const [topic, setTopic] = useState(TOPICS[0]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);

  useEffect(() => {
    if (user) {
      setName((v) => v || user.name);
      setEmail((v) => v || user.email);
    }
  }, [user]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await sendContact({ name, email, topic, message });
      setSent(true);
      setMessage("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "送出失敗，請稍後再試");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page">
      <div className="page-title rise">
        <p className="mini-kicker">CONTACT</p>
        <h1>聯絡我們</h1>
        <p>使用上遇到問題、發現分析結果不對，或想討論研究合作，都可以留言給我們。</p>
      </div>

      <div className="contact rise d1">
        <aside className="contact-info">
          <div className="info-card">
            <p className="mini-kicker">TEAM</p>
            <h3>Apkris 專題團隊</h3>
            <p>國立臺灣科技大學 資訊工程系</p>
            <dl>
              <div><dt>指導教授</dt><dd>鄭欣明 教授</dd></div>
              <div><dt>組員</dt><dd>陳庭瑜、林之鉉</dd></div>
            </dl>
          </div>
          <div className="info-card soft">
            <p className="mini-kicker">TIPS</p>
            <h3>回報分析錯誤時</h3>
            <p>請附上樣本 ID（在結果頁網址 <code>#/result/</code> 後面），我們才能找到那一次的分析。</p>
          </div>
        </aside>

        <section className="contact-form">
          {sent ? (
            <div className="sent">
              <div className="sent-check" aria-hidden="true">
                <svg width="30" height="30" viewBox="0 0 24 24"><path d="M5 12.5l4.2 4.2L19 7" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
              </div>
              <h2>已收到你的訊息</h2>
              <p>我們會盡快用 {email} 回覆你。</p>
              <div className="sent-actions">
                <button className="pill md gray" onClick={() => setSent(false)}>再留一則</button>
                <button className="pill md blue" onClick={() => go({ name: "analyze" })}>回到 APK 分析</button>
              </div>
            </div>
          ) : (
            <form onSubmit={submit} className="form">
              <h2 className="form-step"><span className="badge">1</span>你的聯絡方式</h2>
              <div className="form-row">
                <label>
                  <span>姓名 <em>*</em></span>
                  <input value={name} onChange={(e) => setName(e.target.value)} placeholder="怎麼稱呼你" maxLength={60} required autoComplete="name" />
                </label>
                <label>
                  <span>Email <em>*</em></span>
                  <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="我們會回覆到這裡" required autoComplete="email" />
                </label>
              </div>

              <h2 className="form-step"><span className="badge">2</span>想詢問的事</h2>
              <div className="topics" role="radiogroup" aria-label="問題類型">
                {TOPICS.map((t) => (
                  <button
                    type="button"
                    key={t}
                    role="radio"
                    aria-checked={topic === t}
                    className={topic === t ? "on" : ""}
                    onClick={() => setTopic(t)}
                  >
                    {t}
                  </button>
                ))}
              </div>
              <label>
                <span>訊息內容 <em>*</em></span>
                <textarea
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="請描述你遇到的情況，越具體越好"
                  rows={6}
                  minLength={5}
                  maxLength={3000}
                  required
                />
                <small className="count">{message.length} / 3000</small>
              </label>
              {error && <p className="form-error" role="alert">{error}</p>}
              <button className="pill lg blue" disabled={busy}>{busy ? "送出中…" : "送出訊息"}</button>
            </form>
          )}
        </section>
      </div>
    </main>
  );
}
