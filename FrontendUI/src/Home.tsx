import { useEffect, useState } from "react";
import { go } from "./ui";


const TABS = [
  {
    id: "upload",
    n: "01",
    label: "上傳分析",
    kicker: "上傳步驟",
    title: "把 APK 拖進來，剩下的交給我們",
    highlight: "不用安裝，也不用準備測試手機。",
    steps: [
      ["上傳", "替檔案建立專屬編號與指紋，方便之後追蹤。"],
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
    kicker: "報告內容",
    title: "每個發現，都告訴你為什麼",
    highlight: "不只給一個分數，也讓你看到判斷的依據。",
    steps: [
      ["入口", "檢查哪些元件對外開放，是否任何 App 都能直接啟動。"],
      ["傳遞路徑", "請求進來後經過哪些函式。這部分已在研究中完成，尚未放進線上分析，所以先標示「待呼叫鏈分析」。"],
      ["敏感功能", "最後可能觸發哪些關鍵功能或系統權限，例如傳簡訊、讀聯絡人。"],
      ["確認程度", "能確定的會標「成立」，無法確定的會誠實標示「待確認」。"],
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
                <div><small>傳遞路徑</small><b>待呼叫鏈分析</b></div>
                <em>→</em>
                <div className="sink"><small>敏感功能</small><b>SEND_SMS</b></div>
              </div>
              <div className="mock-risa">
                <span className="ok">R 成立</span>
                <span className="warn">I 待確認</span>
                <span className="info">S 有線索</span>
                <span className="warn">A 待確認</span>
              </div>
              <div className="mock-note">這個頁面元件目前對外開放且缺少保護，外部 App 可以直接呼叫。建議將 exported 設為 false，或補上權限限制。</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

const PERMS = [
  { id: "01-contacts", end: "allow" },
  { id: "06-sms", end: "deny" },
  { id: "04-location", end: "allow" },
  { id: "08-phone", end: "deny" },
  { id: "05-photos", end: "allow" },
  { id: "03-mic", end: "deny" },
  { id: "07-calendar", end: "allow" },
  { id: "02-camera", end: "deny" },
  { id: "09-notify", end: "allow" },
] as const;
const src = (id: string, state: string) => `/perm/${id}-${state}.webp`;

// Four permission prompts float around the one in front, which keeps cycling:
// it asks, then shows the answer, then moves on to the next permission.
function HeroPermissions() {
  const [step, setStep] = useState(0);
  useEffect(() => {
    PERMS.forEach((p) => ["ask", "allow", "deny"].forEach((s) => (new Image().src = src(p.id, s))));
    const t = window.setInterval(() => setStep((n) => n + 1), 1600);
    return () => window.clearInterval(t);
  }, []);
  const perm = PERMS[Math.floor(step / 2) % PERMS.length];
  const state = step % 2 === 0 ? "ask" : perm.end;
  const side = [
    { id: "02-camera", cls: "c1" },
    { id: "04-location", cls: "c2" },
    { id: "03-mic", cls: "c3" },
    { id: "05-photos", cls: "c4" },
  ];
  return (
    <div className="perm-stage" aria-hidden="true">
      <svg className="perm-rings" viewBox="0 0 800 800">
        {[390, 300, 210, 130].map((r) => (
          <circle key={r} cx="400" cy="400" r={r} fill="none" stroke="#3b7bd6" strokeOpacity={0.22} strokeWidth="1.2" />
        ))}
        <g className="orbit o1"><circle cx="400" cy="10" r="6" fill="#2dd4bf" /></g>
        <g className="orbit o2"><circle cx="400" cy="100" r="5" fill="#2dd4bf" /></g>
        <g className="orbit o3"><circle cx="400" cy="190" r="5" fill="#2dd4bf" /></g>
      </svg>
      {side.map((c) => (
        <img key={c.id} className={`perm-card side ${c.cls}`} src={src(c.id, "ask")} alt="" />
      ))}
      <div className="perm-card front">
        <img key={`${perm.id}-${state}`} className="perm-face" src={src(perm.id, state)} alt="" />
      </div>
    </div>
  );
}

export default function Home() {
  const scrollTo = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
  return (
    <div className="home">
      <section className="hero split">
        <div className="hero-glow" aria-hidden="true" />
        <div className="hero-copy">
          <p className="eyebrow rise">Android App 安全檢查</p>
          <h1 className="rise d1">
            權限越權行為分析
            <br />
            與惡意風險評估平台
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
        <HeroPermissions />
      </section>

      <section className="stats" aria-label="研究成果">
        <p className="stats-note">我們的研究成果（離線評估）</p>
        <div className="stats-grid">
          <div className="stat reveal"><b>25,358</b><span>不重複的 APK 研究樣本</span></div>
          <div className="stat reveal"><b>385</b><span>條路徑經過人工逐筆複核</span></div>
          <div className="stat reveal"><b>74 / 83</b><span>83 條真實越權路徑中，成功找回 74 條</span></div>
          <div className="stat reveal"><b>0.785</b><span>路徑追蹤的綜合準確度（Macro F1）</span></div>
        </div>
      </section>

      <section className="band light" id="how">
        <p className="kicker">運作方式</p>
        <h2 className="reveal">
          只要上傳一個檔案，
          <br />
          就能拿回一份看得懂的報告。
        </h2>
        <p className="sub">我們只讀檔案內容，不會安裝或執行你的 App。分析會在背景進行，你可以隨時回來看進度。</p>
        <HowTabs />
      </section>

      <section className="band dark" id="evidence">
        <p className="kicker">判斷標準</p>
        <h2 className="reveal">
          層層確認四件事，
          <br />
          不輕易誤報。
        </h2>
        <p className="sub">四件事都成立才會標示越權；只要有一件被確認不成立，就不會當成漏洞。</p>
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
          <h3>不靠單一分數武斷下定論</h3>
          <p>各項檢查結果分開列出，有證據才標示風險；無法從程式靜態推斷的地方，會誠實標為「待確認」。</p>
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
