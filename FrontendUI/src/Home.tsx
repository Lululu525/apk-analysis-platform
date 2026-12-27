import { useState } from "react";
import { go } from "./ui";

const FONT = "Inter, 'Noto Sans TC', sans-serif";

const TABS = [
  {
    id: "upload",
    n: "01",
    label: "上傳分析",
    kicker: "ANALYZE",
    title: "把 APK 拖進來，剩下的交給我們",
    highlight: "不用安裝，也不用準備測試手機。",
    steps: [
      ["上傳", "幫檔案建立一個專屬編號，之後隨時找得回來。"],
      ["拆開來看", "讀取 App 的設定檔和程式碼，列出它有哪些元件。"],
      ["找出風險", "看哪些元件別的 App 也叫得動，旁邊又用到哪些敏感功能。"],
      ["拿到報告", "整理成一份中文 PDF，下載就能轉給開發者。"],
    ],
    button: "開始分析",
  },
  {
    id: "read",
    n: "02",
    label: "看懂結果",
    kicker: "RESULT",
    title: "每個發現，都告訴你為什麼",
    highlight: "不只給一個分數，也讓你看到判斷的依據。",
    steps: [
      ["入口", "哪個元件是開著的，外面的 App 可以直接叫它。"],
      ["中間經過哪裡", "這一段我們已在研究中做出來，還沒放進線上分析，所以先標「待呼叫鏈分析」。"],
      ["可能碰到什麼", "這個 App 握有的敏感權限，例如傳簡訊、讀聯絡人。"],
      ["哪些已確定", "能確定的會標「成立」，還不能確定的會老實標「待確認」。"],
    ],
    button: "看我們怎麼判斷",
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
              {["讀取設定檔", "讀取程式碼", "找出開放的元件", "產生報告"].map((t, i) => (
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
              <div className="mock-note">這個畫面沒有上鎖，其他 App 可以直接打開它。建議設定 exported=false，或加上權限保護。</div>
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
          <p className="eyebrow rise">ANDROID APP 安全檢查</p>
          <h1 className="rise d1">
            你的 App，
            <br />
            有沒有忘記關的門？
          </h1>
          <p className="lead rise d2">
            上傳一個 APK，Apkris 會幫你找出其他 App 也能直接打開的地方，告訴你它們旁邊有哪些敏感功能，以及哪些地方值得再檢查一次。
          </p>
          <div className="cta-row rise d3">
            <button className="pill lg white" onClick={() => go({ name: "analyze" })}>
              上傳 APK 分析
            </button>
            <button className="pill lg glass" onClick={() => scrollTo("evidence")}>
              看看怎麼判斷
            </button>
          </div>
        </div>
        <HeroChain />
      </section>

      <section className="stats" aria-label="研究成果">
        <p className="stats-note">我們的研究成果（離線評估）</p>
        <div className="stats-grid">
          <div className="stat reveal"><b>25,358</b><span>顆 APK 組成的研究資料集</span></div>
          <div className="stat reveal"><b>385</b><span>條路徑由我們逐筆人工檢查</span></div>
          <div className="stat reveal"><b>74 / 83</b><span>83 個越權案例中，呼叫鏈找回了 74 個</span></div>
          <div className="stat reveal"><b>0.785</b><span>靜態呼叫鏈拿到的 Macro F1</span></div>
        </div>
      </section>

      <section className="band light" id="how">
        <p className="kicker">HOW IT WORKS</p>
        <h2 className="reveal">
          只要上傳一個檔案，
          <br />
          就能拿回一份看得懂的報告。
        </h2>
        <p className="sub">我們只讀檔案內容，不會安裝或執行你的 App。分析會在背景進行，你可以隨時回來看進度。</p>
        <HowTabs />
      </section>

      <section className="band dark" id="evidence">
        <p className="kicker">EVIDENCE FRAMEWORK</p>
        <h2 className="reveal">
          我們會確認四件事，
          <br />
          全部符合才算有風險。
        </h2>
        <p className="sub">只要有一件不符合，就不會把它當成漏洞，盡量避免誤報。</p>
        <div className="tiles reveal">
          <div className="tile"><span className="letter" style={{ color: "#30D158" }}>R</span><h3>外面的 App 叫得到它嗎？</h3><p>看設定檔裡這個元件有沒有開放、有沒有設權限。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#BF5AF2" }}>I</span><h3>外面傳進來的資料，會影響它做的事嗎？</h3><p>例如別的 App 能不能決定它要把簡訊傳給誰。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#5B8CFF" }}>S</span><h3>最後會碰到敏感功能嗎？</h3><p>研究中用靜態呼叫鏈確認；線上分析目前先列出相關的敏感功能。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#FF453A" }}>A</span><h3>中間有人把關嗎？</h3><p>做敏感的事之前，有沒有先確認對方有權限。</p></div>
        </div>
      </section>

      <section className="duo" aria-label="報告">
        <div className="l reveal">
          <h3>一份中文 PDF 報告</h3>
          <p>風險重點、判斷依據和修改建議都在裡面，下載後直接轉給開發者就好。</p>
          <button className="link-btn" onClick={() => go({ name: "analyze" })}>開始分析 ›</button>
        </div>
        <div className="d reveal">
          <h3>不確定的，我們不會說得很確定</h3>
          <p>能確定的才標「成立」，其他會標「有線索」或「待確認」，提醒你再看一眼。</p>
          <button className="link-btn" onClick={() => go({ name: "method" })}>看我們的研究結果 ›</button>
        </div>
      </section>

      <footer className="footer">
        <span>© 2026 Apkris · 國立臺灣科技大學 資訊工程系 專題研究</span>
        <span>分析結果是幫你找出值得檢查的地方，不代表 App 一定有漏洞。 · <button className="foot-link" onClick={() => go({ name: "contact" })}>聯絡我們</button></span>
      </footer>
    </div>
  );
}
