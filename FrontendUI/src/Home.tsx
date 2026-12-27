import { useState } from "react";
import { go } from "./ui";

const FONT = "Inter, 'Noto Sans TC', sans-serif";

const TABS = [
  {
    id: "upload",
    n: "01",
    label: "上傳分析",
    kicker: "ANALYZE",
    title: "拖進一個 APK，剩下交給平台",
    highlight: "不用安裝 App，也不用準備測試機。",
    steps: [
      ["上傳", "建立樣本識別碼與 SHA-256。"],
      ["解析", "讀取 Manifest、元件、Intent Filter 與 DEX。"],
      ["判定", "Manifest 規則判斷元件是否對外開放，並標出敏感 API 線索。"],
      ["報告", "整理成中文 PDF，可直接下載。"],
    ],
    button: "開始分析",
  },
  {
    id: "read",
    n: "02",
    label: "看懂結果",
    kicker: "RESULT",
    title: "每個對外入口，都附上證據",
    highlight: "看得到入口、相關權限與敏感 API 線索。",
    steps: [
      ["入口", "哪個元件對外開放，外部 App 叫得到。"],
      ["caller", "中間呼叫方法目前標示「待呼叫鏈分析」；呼叫鏈已在離線研究完成。"],
      ["敏感能力", "與入口相關的危險權限或敏感 API 線索。"],
      ["R / I / S / A", "R 由規則自動判定；其餘標示有線索或待確認，交給人工複核。"],
    ],
    button: "看判定方式",
  },
] as const;

function HowTabs() {
  const [active, setActive] = useState(0);
  const tab = TABS[active];
  return (
    <div className="how reveal">
      <div className="seg" role="tablist" aria-label="運作方式">
        <span className="seg-slider" style={{ transform: `translateX(${active * 100}%)` }} />
        {TABS.map((t, i) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={i === active}
            className={i === active ? "on" : ""}
            onClick={() => setActive(i)}
          >
            <span>{t.n}</span>
            {t.label}
          </button>
        ))}
      </div>
      <div className="how-panel" key={tab.id}>
        <div className="how-copy">
          <p className="mini-kicker">{tab.kicker}</p>
          <h3>{tab.title}</h3>
          <p className="how-hl">{tab.highlight}</p>
          <ol className="badges">
            {tab.steps.map(([h, d], i) => (
              <li key={h}>
                <span className="badge">{i + 1}</span>
                <div><b>{h}</b><p>{d}</p></div>
              </li>
            ))}
          </ol>
          <button
            className="pill lg blue"
            onClick={() => (active === 0 ? go({ name: "analyze" }) : document.getElementById("evidence")?.scrollIntoView({ behavior: "smooth" }))}
          >
            {tab.button} →
          </button>
        </div>
        <div className="how-visual" aria-hidden="true">
          {active === 0 ? (
            <div className="mock">
              <div className="mock-drop">
                <svg width="34" height="34" viewBox="0 0 24 24"><path d="M12 15V4m0 0L7.5 8.5M12 4l4.5 4.5M5 15v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3" fill="none" stroke="#2F6BFF" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></svg>
                <b>demo_app.apk</b>
                <span>4.2 MB · SHA-256 3f9a…c21e</span>
              </div>
              {["解析 Manifest", "解析 DEX", "規則判定", "產生報告"].map((t, i) => (
                <div className="mock-row" key={t} style={{ animationDelay: `${i * 0.35}s` }}>
                  <span className="dot" />
                  {t}
                  <i />
                </div>
              ))}
            </div>
          ) : (
            <div className="mock">
              <div className="mock-chain">
                <div><small>入口</small><b>ExportedActivity</b></div>
                <em>→</em>
                <div><small>caller</small><b>待呼叫鏈分析</b></div>
                <em>→</em>
                <div className="sink"><small>敏感能力</small><b>SEND_SMS</b></div>
              </div>
              <div className="mock-risa">
                <span className="ok">R 成立</span>
                <span className="warn">I 待確認</span>
                <span className="info">S 有線索</span>
                <span className="warn">A 待確認</span>
              </div>
              <div className="mock-note">未受保護的 Activity 可被外部 App 觸發，建議設定 exported=false 或加上權限。</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function HeroChain() {
  return (
    <svg
      className="hero-chain"
      viewBox="0 0 1100 160"
      role="img"
      aria-label="外部 App 經元件入口與 caller，走到敏感 API 的呼叫鏈"
    >
      <path d="M90 80H1010" stroke="#2F6BFF" strokeOpacity="0.35" strokeWidth="2" />
      <path className="draw" d="M90 80H1010" stroke="#5B8CFF" strokeWidth="2" />
      <circle className="p1" cx="90" cy="80" r="10" fill="#F5F5F7" />
      <circle className="p2" cx="363" cy="80" r="10" fill="#F5F5F7" />
      <circle className="p3" cx="636" cy="80" r="10" fill="#F5F5F7" />
      <circle cx="1010" cy="80" r="14" fill="#FF9F0A" />
      <circle cx="1010" cy="80" r="28" fill="none" stroke="#FF9F0A" strokeOpacity="0.35" strokeWidth="2" />
      <circle className="rp" cx="1010" cy="80" r="28" fill="none" stroke="#FF9F0A" strokeWidth="2" />
      <g className="pkt">
        <circle cx="90" cy="80" r="6" fill="#FFFFFF" />
        <circle cx="90" cy="80" r="14" fill="#5B8CFF" fillOpacity="0.35" />
      </g>
      <rect className="gd" x="796" y="64" width="32" height="32" rx="4" transform="rotate(45 812 80)" fill="#000" stroke="#FF453A" strokeWidth="2" />
      <text x="812" y="36" fill="#FF453A" fontSize="14" textAnchor="middle" fontFamily={FONT}>guard?</text>
      <text x="90" y="130" fill="#86868B" fontSize="15" textAnchor="middle" fontFamily={FONT}>外部 App</text>
      <text x="363" y="130" fill="#86868B" fontSize="15" textAnchor="middle" fontFamily={FONT}>元件入口</text>
      <text x="636" y="130" fill="#86868B" fontSize="15" textAnchor="middle" fontFamily={FONT}>caller</text>
      <text x="1010" y="138" fill="#FF9F0A" fontSize="15" textAnchor="middle" fontFamily={FONT}>敏感 API</text>
    </svg>
  );
}

export default function Home() {
  const scrollTo = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
  return (
    <div className="home">
      <section className="hero">
        <div className="hero-glow" aria-hidden="true" />
        <div className="hero-copy">
          <p className="eyebrow rise">ANDROID 元件越權分析</p>
          <h1 className="rise d1">
            權限清單之外，
            <br />
            看見對外開放的入口。
          </h1>
          <p className="lead rise d2">
            Apkris 找出 App 中外部可觸發的元件，標示相關的危險權限與敏感 API 線索，並說明哪些地方需要人工複核。
          </p>
          <div className="cta-row rise d3">
            <button className="pill lg white" onClick={() => go({ name: "analyze" })}>
              上傳 APK 分析
            </button>
            <button className="pill lg glass" onClick={() => scrollTo("evidence")}>
              了解判定方式
            </button>
          </div>
        </div>
        <HeroChain />
      </section>

      <section className="stats" aria-label="研究成果">
        <p className="stats-note">離線研究評估結果</p>
        <div className="stats-grid">
          <div className="stat reveal"><b>25,358</b><span>去重後的 APK 研究資料集</span></div>
          <div className="stat reveal"><b>385</b><span>筆人工審查的元件路徑</span></div>
          <div className="stat reveal"><b>74 / 83</b><span>呼叫鏈找回的越權正例</span></div>
          <div className="stat reveal"><b>0.785</b><span>靜態呼叫鏈 Macro F1</span></div>
        </div>
      </section>

      <section className="band light" id="how">
        <p className="kicker">HOW IT WORKS</p>
        <h2 className="reveal">
          上傳一個檔案，
          <br />
          拿回一份有證據的報告。
        </h2>
        <p className="sub">APK 只做靜態解析，不會被安裝或執行。分析在背景完成，進度隨時可查。</p>
        <HowTabs />
      </section>

      <section className="band dark" id="evidence">
        <p className="kicker">EVIDENCE FRAMEWORK</p>
        <h2 className="reveal">
          四個問題，
          <br />
          全部成立才算越權。
        </h2>
        <p className="sub">每條路徑都依序檢查。只要有一項被明確否定，就不會被誤判成漏洞。</p>
        <div className="tiles reveal">
          <div className="tile"><span className="letter" style={{ color: "#30D158" }}>R</span><h3>外部到得了嗎？</h3><p>Manifest 規則檢查 exported 與權限。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#BF5AF2" }}>I</span><h3>輸入有影響嗎？</h3><p>外部觸發能否改變通往敏感 API 的流程。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#5B8CFF" }}>S</span><h3>走得到敏感 API 嗎？</h3><p>離線研究以靜態呼叫鏈檢查；線上分析目前提供敏感 API 線索。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#FF453A" }}>A</span><h3>途中有把關嗎？</h3><p>確認敏感分支前是否有有效授權檢查。</p></div>
        </div>
      </section>

      <section className="duo" aria-label="報告">
        <div className="l reveal">
          <h3>中文 PDF 報告</h3>
          <p>風險摘要、證據與修正建議，下載後直接交給開發團隊。</p>
          <button className="link-btn" onClick={() => go({ name: "analyze" })}>開始分析 ›</button>
        </div>
        <div className="d reveal">
          <h3>結果不會說得比證據多</h3>
          <p>規則能確定的才標成立，其餘標成「有線索」或「待確認」，交給人工複核。</p>
          <button className="link-btn" onClick={() => go({ name: "method" })}>看離線研究結果 ›</button>
        </div>
      </section>

      <footer className="footer">
        <span>© 2026 Apkris · 國立臺灣科技大學 資訊工程系 專題研究</span>
        <span>靜態分析結果僅供複核參考，不代表 App 一定存在漏洞。 · <button className="foot-link" onClick={() => go({ name: "contact" })}>聯絡我們</button></span>
      </footer>
    </div>
  );
}
