import { go } from "./ui";

const FONT = "Inter, 'Noto Sans TC', sans-serif";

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
            看見真正的路徑。
          </h1>
          <p className="lead rise d2">
            Apkris 追蹤外部 App 能否從元件入口，沿著呼叫鏈走到敏感 API，並把每一步的證據攤開給你看。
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
        <div className="stats-grid">
          <div className="stat reveal"><b>25,358</b><span>去重後的 APK 研究資料集</span></div>
          <div className="stat reveal"><b>385</b><span>筆人工審查的元件路徑</span></div>
          <div className="stat reveal"><b>74 / 83</b><span>呼叫鏈找回的越權正例</span></div>
          <div className="stat reveal"><b>0.785</b><span>靜態呼叫鏈 Macro F1</span></div>
        </div>
      </section>

      <section className="band light" id="how">
        <p className="kicker">運作方式</p>
        <h2 className="reveal">
          上傳一個檔案，
          <br />
          拿回一份有證據的報告。
        </h2>
        <p className="sub">APK 只做靜態解析，不會被安裝或執行。分析在背景完成，進度隨時可查。</p>
        <div className="tiles reveal">
          <div className="tile"><span className="num">01</span><h3>上傳</h3><p>建立樣本識別碼與 SHA-256。</p></div>
          <div className="tile"><span className="num">02</span><h3>解析</h3><p>讀取 Manifest、元件、Intent Filter 與 DEX。</p></div>
          <div className="tile"><span className="num">03</span><h3>判定</h3><p>規則、模型與呼叫鏈各自給出結果。</p></div>
          <div className="tile"><span className="num">04</span><h3>報告</h3><p>檢視證據，下載中文 PDF。</p></div>
        </div>
      </section>

      <section className="band dark" id="evidence">
        <p className="kicker">判定框架</p>
        <h2 className="reveal">
          四個問題，
          <br />
          全部成立才算越權。
        </h2>
        <p className="sub">每條路徑都依序檢查。只要有一項被明確否定，就不會被誤判成漏洞。</p>
        <div className="tiles reveal">
          <div className="tile"><span className="letter" style={{ color: "#30D158" }}>R</span><h3>外部到得了嗎？</h3><p>Manifest 規則檢查 exported 與權限。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#BF5AF2" }}>I</span><h3>輸入有影響嗎？</h3><p>外部觸發能否改變通往敏感 API 的流程。</p></div>
          <div className="tile"><span className="letter" style={{ color: "#5B8CFF" }}>S</span><h3>走得到敏感 API 嗎？</h3><p>靜態呼叫鏈從 sink 反向找回入口。</p></div>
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
          <h3>分數不會蓋過證據</h3>
          <p>規則、模型與呼叫鏈分開呈現。看不清楚的地方，就標成「待確認」。</p>
          <button className="link-btn" onClick={() => scrollTo("evidence")}>了解判定方式 ›</button>
        </div>
      </section>

      <footer className="footer">
        <span>© 2026 Apkris · 國立臺灣科技大學 資訊工程系 專題研究</span>
        <span>靜態分析結果僅供複核參考，不代表 App 一定存在漏洞。</span>
      </footer>
    </div>
  );
}
