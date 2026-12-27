import { useState } from "react";
import { go } from "./ui";

// All figures below are copied from the 115-1 專題 poster (Apkris), not computed by the platform.
const FUNNEL = [
  { n: "25,358", unit: "顆", label: "排除重複後的 APK", note: "來源：CICMalDroid 2020、F-Droid" },
  { n: "300", unit: "顆", label: "分層抽樣測試集", note: "六個來源類別各抽 50 顆，297 顆解析成功" },
  { n: "50", unit: "顆", label: "精選標註樣本（Golden APK）", note: "分 17 群選樣，其中 37 顆產生可審查的路徑" },
  { n: "385", unit: "筆", label: "人工複核路徑", note: "逐筆依 R／I／S／A 四個條件建立標準答案" },
  { n: "348", unit: "筆", label: "有效比對樣本", note: "排除 36 筆無法判定及 1 筆特徵缺漏" },
  { n: "106", unit: "筆", label: "最終評估集", note: "先以 Manifest 規則排除 242 筆；含 83 筆越權、23 筆非越權" },
];

const RISA = [
  { k: "R", c: "#1a7f3c", bg: "#e6f8ec", q: "外部可達", how: "Manifest 規則：exported、權限與 protection level", who: "自動判定" },
  { k: "I", c: "#7c3aed", bg: "#f3ecff", q: "外部輸入會影響流程", how: "外部傳進來的資料，能否改變通往敏感 API 的流程", who: "人工審查" },
  { k: "S", c: "#2f6bff", bg: "#eef3ff", q: "可觸及敏感功能", how: "用 Androguard 從敏感 API 往回追，看 8 層呼叫內能否接回入口", who: "靜態呼叫鏈" },
  { k: "A", c: "#b42318", bg: "#fef3f2", q: "缺少有效把關", how: "判斷權限檢查是否確實攔截了敏感操作（目前需仰賴人工確認）", who: "人工審查" },
];

type Bar = { name: string; desc: string; lo: number; hi: number; p: string; r: string; main?: boolean; base?: boolean };
const BARS: Bar[] = [
  { name: "靜態呼叫鏈", desc: "從敏感 API 往回追入口", lo: 0.785, hi: 0.785, p: "0.914", r: "0.892", main: true },
  { name: "全部判為有風險", desc: "基準線", lo: 0.439, hi: 0.439, p: "0.783", r: "1.000", base: true },
  { name: "MLP 模型", desc: "弱監督訓練，3 個隨機種子", lo: 0.393, hi: 0.404, p: "0.806–0.857", r: "0.289–0.301" },
  { name: "MLP＋標籤修訂", desc: "加入 SLB，3 個隨機種子", lo: 0.189, hi: 0.241, p: "0.417–0.548", r: "0.060–0.205" },
];
const fmt = (b: Bar) => (b.lo === b.hi ? b.lo.toFixed(3) : `${b.lo.toFixed(3)}–${b.hi.toFixed(3)}`);

function F1Chart() {
  const [hover, setHover] = useState<number | null>(null);
  const baseline = 0.439;
  return (
    <figure className="f1">
      <div className="f1-plot" role="img" aria-label="106 筆評估集的 Macro F1：靜態呼叫鏈 0.785、全部判為有風險 0.439、MLP 0.393 到 0.404、MLP 加標籤修訂 0.189 到 0.241">
        <div className="f1-grid" aria-hidden="true">
          {[0, 0.2, 0.4, 0.6, 0.8, 1].map((t) => (
            <span key={t} style={{ left: `${t * 100}%` }}><i>{t.toFixed(1)}</i></span>
          ))}
          <b className="f1-base" style={{ left: `${baseline * 100}%` }}><em>基準線 0.439</em></b>
        </div>
        {BARS.map((b, i) => (
          <div
            key={b.name}
            className={`f1-row ${hover === i ? "on" : ""}`}
            onMouseEnter={() => setHover(i)}
            onMouseLeave={() => setHover(null)}
            onFocus={() => setHover(i)}
            onBlur={() => setHover(null)}
            tabIndex={0}
          >
            <div className="f1-label">
              <b>{b.name}</b>
              <span>{b.desc}</span>
            </div>
            <div className="f1-track">
              <span className={`f1-bar ${b.main ? "main" : b.base ? "base" : ""}`} style={{ width: `${b.lo * 100}%`, animationDelay: `${i * 0.12}s` }} />
              {b.hi > b.lo && (
                <span className="f1-range" style={{ left: `calc(${b.lo * 100}% + 2px)`, width: `calc(${(b.hi - b.lo) * 100}% - 2px)` }} />
              )}
              <span className="f1-val" style={{ left: `calc(${b.hi * 100}% + 10px)` }}>{fmt(b)}</span>
              {hover === i && (
                <span className="f1-tip" role="tooltip" style={{ left: `${Math.min(b.hi * 100, 70)}%` }}>
                  <b>{b.name}</b>
                  <span>Macro F1 {fmt(b)}</span>
                  <span>Precision {b.p}</span>
                  <span>Recall {b.r}</span>
                </span>
              )}
            </div>
          </div>
        ))}
      </div>
      <figcaption>
        106 筆評估集的 Macro F1：同時衡量「找得到越權」與「不誤報」，越接近 1 越好。淺色段是 3 個隨機種子的最小到最大值；虛線是「全部判為有風險」的基準線。
      </figcaption>
      <details className="f1-table">
        <summary>以表格檢視</summary>
        <table>
          <thead><tr><th>方法</th><th>Macro F1</th><th>Precision</th><th>Recall</th></tr></thead>
          <tbody>
            {BARS.map((b) => (
              <tr key={b.name}><td>{b.name}</td><td>{fmt(b)}</td><td>{b.p}</td><td>{b.r}</td></tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}

export default function Method() {
  return (
    <main className="page method">
      <div className="page-title rise">
        <h1>研究方法</h1>
        <p>說明 Apkris 如何界定元件越權風險，以及不同檢測方法與人工審查結果的對比表現。以下皆為離線研究評估結果。</p>
      </div>

      <section className="m-question rise d1">
        <p className="mini-kicker">研究問題</p>
        <h2>外部 App 能否從元件入口經呼叫鏈走到敏感 API，且途中缺少有效的授權檢查？</h2>
        <p>
          Android 元件若對外開放，外部 App 便可能觸發其功能。現有工具會輸出大量權限、元件與 API 清單，
          但使用者仍難判斷入口是否真的可達、敏感效果前是否有有效的把關。
        </p>
      </section>

      <section className="m-sec">
        <div className="m-head">
          <p className="mini-kicker">資料集</p>
          <h2>從兩萬五千顆 APK，篩到 106 筆評估集</h2>
        </div>
        <ol className="funnel">
          {FUNNEL.map((f, i) => (
            <li key={f.label} style={{ animationDelay: `${i * 0.08}s` }}>
              <span className="badge">{i + 1}</span>
              <b>{f.n}<small>{f.unit}</small></b>
              <h3>{f.label}</h3>
              <p>{f.note}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="m-sec">
        <div className="m-head">
          <p className="mini-kicker">判定框架</p>
          <h2>入口 → caller → sink，四個條件都成立才算越權</h2>
        </div>
        <div className="m-chain" aria-label="判定路徑">
          <div><small>外部 App</small><b>第三方 IPC</b></div>
          <em>→</em>
          <div><small>元件入口</small><b>onReceive() 等</b></div>
          <em>→</em>
          <div><small>caller</small><b>中間呼叫方法</b></div>
          <em>→</em>
          <div className="sink"><small>sink</small><b>敏感 API 呼叫</b></div>
        </div>
        <div className="m-risa">
          {RISA.map((x) => (
            <div key={x.k} className="m-risa-card">
              <span className="m-letter" style={{ color: x.c, background: x.bg }}>{x.k}</span>
              <h3>{x.q}</h3>
              <p>{x.how}</p>
              <span className="m-who">{x.who}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="m-sec">
        <div className="m-head">
          <p className="mini-kicker">實驗結果</p>
          <h2>靜態呼叫鏈最貼近人工判定</h2>
          <p className="m-sub">靜態呼叫鏈在 83 筆越權中找回 74 筆，但 23 筆非越權中誤報 7 筆。MLP 判定偏保守，表現低於基準線。</p>
        </div>
        <F1Chart />
      </section>

      <section className="m-sec">
        <div className="m-head">
          <p className="mini-kicker">結論</p>
          <h2>結論與限制</h2>
        </div>
        <div className="m-concl">
          <div>
            <h3>機器學習</h3>
            <p>以弱標籤訓練的 MLP 尚未超越簡單基準，SLB 標籤修訂在本設定下也沒有改善，目前不宜單獨作為越權判定依據。</p>
          </div>
          <div>
            <h3>靜態呼叫鏈</h3>
            <p>最貼近人工判定，可作為複核時的路徑證據；但靜態連通不等於執行期可達，也無法判定 I 與 A。</p>
          </div>
          <div className="warn">
            <h3>限制</h3>
            <p>呼叫鏈規則開發曾參考部分 Gold 正例；排除這 2 個開發期曾參考的 APK 後，剩餘 67 筆的召回率為 0.886；未來仍需以全新樣本獨立驗證。</p>
          </div>
        </div>
      </section>

      <section className="m-cta">
        <div>
          <h2>用自己的 APK 試試看</h2>
          <p>線上分析目前提供 Manifest 規則判定、敏感 API 線索與 PDF 報告；本頁的靜態呼叫鏈、MLP 與 SLB 為離線研究結果。</p>
        </div>
        <button className="pill lg blue" onClick={() => go({ name: "analyze" })}>開始分析 →</button>
      </section>

      <footer className="m-refs">
        <p className="mini-kicker">參考文獻</p>
        <ol>
          <li>Mahdavifar et al., IEEE DASC 2020（CICMalDroid 2020）</li>
          <li>F-Droid, f-droid.org</li>
          <li>Androguard, androguard.readthedocs.io</li>
          <li>F. Alotaibi, E. Goodbrand, S. Maffeis, “Deep learning from imperfectly labeled malware data,” ACM CCS 2025</li>
        </ol>
      </footer>
    </main>
  );
}
