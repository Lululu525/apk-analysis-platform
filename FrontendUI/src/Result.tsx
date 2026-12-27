import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import type { Finding, ResultResponse, SampleItem } from "./api";
import {
  apiFetch,
  asRecord,
  asStringList,
  formatDate,
  pdfUrl,
  riskLabel,
  severityLabel,
  shortName,
  text,
} from "./api";
import { go } from "./ui";

type Path = {
  key: string;
  entry: string;
  entryKind: string;
  sink: string;
  sinkNote: string;
  hasSinkClue: boolean;
  finding: Finding;
};

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

function kindOf(id: string, ev: Record<string, unknown>): string {
  if (id.includes("SERVICE") || ev.services) return "service";
  if (id.includes("BROADCAST") || ev.receiver) return "receiver";
  if (id.includes("PROVIDER") || ev.providers) return "provider";
  return "activity";
}

/** Turn manifest-level findings into entry → sink candidate paths. */
function buildPaths(findings: Finding[]): Path[] {
  const sensitiveCalls = findings
    .filter((f) => f.id === "SENSITIVE_API_CALLS")
    .flatMap((f) => asStringList(asRecord(f.evidence)?.calls));
  const out: Path[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    const id = f.id ?? "";
    const ev = asRecord(f.evidence) ?? {};
    const entries = [
      ...asStringList(ev.unprotected_activities),
      ...asStringList(ev.services),
      ...asStringList(ev.providers),
      ...asStringList(ev.components),
      ...(typeof ev.receiver === "string" ? [ev.receiver] : []),
    ];
    if (!entries.length) continue;
    const perms = asStringList(ev.dangerous_permissions_held);
    const actions = asStringList(ev.sensitive_actions);
    let sink = "敏感能力";
    let sinkNote = "此發現未附敏感 API 線索";
    let hasSinkClue = false;
    if (perms.length) {
      sink = perms.map(shortName).join("、");
      sinkNote = "App 持有的危險權限";
      hasSinkClue = true;
    } else if (actions.length) {
      sink = actions.map(shortName).join("、");
      sinkNote = "可攔截的系統敏感廣播";
      hasSinkClue = true;
    } else if (kindOf(id, ev) === "provider") {
      sink = "query() / insert()";
      sinkNote = "Provider 讀寫端缺乏保護";
      hasSinkClue = true;
    } else if (sensitiveCalls.length) {
      sink = sensitiveCalls[0].split("->").pop() || sensitiveCalls[0];
      sinkNote = `程式中的敏感 API 呼叫（共 ${sensitiveCalls.length} 個）`;
      hasSinkClue = true;
    }
    for (const e of entries) {
      const key = `${e}|${id}`;
      if (seen.has(e)) continue;
      seen.add(e);
      out.push({ key, entry: e, entryKind: kindOf(id, ev), sink, sinkNote, hasSinkClue, finding: f });
    }
  }
  // IPC findings (with a concrete sink clue) first.
  return out.sort((a, b) => Number(b.hasSinkClue) - Number(a.hasSinkClue));
}

function evidenceChips(ev: unknown): string[] {
  const r = asRecord(ev);
  if (!r) return [];
  const chips: string[] = [];
  for (const [k, v] of Object.entries(r)) {
    if (k === "reference" || k === "attack_type" || k === "note") continue;
    const list = asStringList(v);
    if (list.length) list.slice(0, 6).forEach((x) => chips.push(x));
    else if (typeof v === "string" || typeof v === "number") chips.push(`${k}: ${v}`);
  }
  return chips.slice(0, 8);
}

function sevChip(sev?: string) {
  const s = (sev ?? "info").toLowerCase();
  const cls = s === "critical" || s === "high" ? "bad" : s === "medium" ? "warn" : "none";
  return <span className={`chip ${cls}`}>{severityLabel[s] ?? s}</span>;
}

export default function Result({ id }: { id: string }) {
  const [data, setData] = useState<ResultResponse | null>(null);
  const [sample, setSample] = useState<SampleItem | null>(null);
  const [error, setError] = useState("");
  const [active, setActive] = useState(0);

  useEffect(() => {
    let alive = true;
    Promise.all([
      apiFetch<ResultResponse>(`/v1/samples/${id}/result`),
      apiFetch<SampleItem>(`/v1/samples/${id}`).catch(() => null),
    ])
      .then(([r, s]) => {
        if (!alive) return;
        setData(r);
        setSample(s);
      })
      .catch((e) => alive && setError((e as Error).message));
    return () => {
      alive = false;
    };
  }, [id]);

  const report = data?.result;
  const findings = useMemo(
    () =>
      [...(report?.findings ?? [])].sort(
        (a, b) =>
          SEV_ORDER.indexOf((a.severity ?? "info").toLowerCase()) -
          SEV_ORDER.indexOf((b.severity ?? "info").toLowerCase())
      ),
    [report]
  );
  const paths = useMemo(() => buildPaths(findings), [findings]);
  const path = paths[Math.min(active, Math.max(0, paths.length - 1))];
  const failed = report?.status === "failed" || data?.status === "failed";
  const level = (report?.summary?.risk_level ?? "info").toLowerCase();
  const levelCls = level === "critical" || level === "high" ? "bad" : level === "medium" ? "warn" : level === "low" ? "ok" : "none";
  const sensitiveCount = findings
    .filter((f) => f.id === "SENSITIVE_API_CALLS")
    .reduce((n, f) => n + asStringList(asRecord(f.evidence)?.calls).length, 0);
  const errors = (report?.errors ?? []).map(text).filter(Boolean);

  let headline: ReactNode = "讀取報告中…";
  if (error) headline = "找不到這份報告";
  else if (data && !data.result_ready) headline = "分析尚未完成";
  else if (failed) headline = "這次分析沒有完成";
  else if (report && paths.length)
    headline = (
      <>
        發現 {paths.length} 個
        <br />
        外部可觸發的入口
      </>
    );
  else if (report) headline = "沒有發現外部可觸發的入口";

  return (
    <>
      <section className="r-hero">
        <div className="r-hero-inner">
          <button className="back" onClick={() => go({ name: "analyze" })}>‹ 最近的分析</button>
          <div className="r-top">
            <div className="r-title">
              <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                {report && !failed && <span className={`chip ${levelCls}`}>{riskLabel[level] ?? level}</span>}
                {failed && <span className="chip bad">分析失敗</span>}
                {report?.summary?.risk_score !== undefined && !failed && (
                  <span style={{ fontSize: 13, color: "#86868B" }}>風險分數 {report.summary.risk_score} / 100</span>
                )}
              </div>
              <h1 className="rise">{headline}</h1>
              <p className="meta">
                {sample?.filename ?? id} · 樣本編號 {id.slice(0, 8)}
                {sample?.sha256 ? ` · SHA-256 ${sample.sha256.slice(0, 12)}` : ""}
                {report?.finished_at ? ` · ${formatDate(report.finished_at)}` : ""}
              </p>
            </div>
            {report && !failed && (
              <div className="r-stats">
                <div><b>{paths.length}</b><span>外部可達元件</span></div>
                <div><b>{sensitiveCount}</b><span>敏感 API 呼叫</span></div>
                <div><b>{findings.length}</b><span>發現項目</span></div>
              </div>
            )}
          </div>
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
            {data?.result_ready && (
              <a className="pill md blue" href={pdfUrl(id)} target="_blank" rel="noreferrer" style={{ color: "#fff" }}>
                下載 PDF 報告
              </a>
            )}
          </div>
        </div>
      </section>

      <main className="page" style={{ gap: 24, paddingTop: 48 }}>
        {error && <div className="err">無法讀取報告：{error}</div>}
        {errors.length > 0 && (
          <div className="err">
            <b>分析錯誤：</b>
            {errors.join("；")}
          </div>
        )}

        {path && (
          <section className="card" aria-labelledby="chain-h">
            <div className="card-head">
              <h2 id="chain-h">入口到敏感能力的路徑</h2>
              <span>依 Manifest 與靜態特徵整理</span>
            </div>
            {paths.length > 1 && (
              <div className="tabs" role="group" aria-label="選擇入口">
                {paths.map((p, i) => (
                  <button key={p.key} aria-pressed={i === active} onClick={() => setActive(i)} title={p.entry}>
                    {shortName(p.entry)}
                  </button>
                ))}
              </div>
            )}
            <div className="chain" key={path.key}>
              <div className="node ext n1"><small>外部</small><b>任一第三方 App</b><span>透過 Intent／IPC 觸發</span></div>
              <div className="node mid n2"><small>入口 · {path.entryKind}</small><b>{shortName(path.entry)}</b><span className="mono" style={{ fontSize: 11, overflowWrap: "anywhere" }}>{path.entry}</span><span>exported，未要求權限</span></div>
              <div className="node unknown n3"><small>caller</small><b>待呼叫鏈分析</b><span>呼叫鏈已於離線研究完成，尚未串接線上分析</span></div>
              <div className="node sink n4"><small>敏感能力</small><b>{path.sink}</b><span>{path.sinkNote}</span></div>
            </div>
            <div className="risa">
              <div><header><b>R 外部可達</b><span className="chip ok">成立</span></header><p>Manifest 規則自動判定</p></div>
              <div><header><b>I 輸入影響</b><span className="chip warn">待確認</span></header><p>需人工複核</p></div>
              <div>
                <header><b>S 敏感可達</b>{path.hasSinkClue ? <span className="chip info">有線索</span> : <span className="chip warn">待確認</span>}</header>
                <p>{path.hasSinkClue ? path.sinkNote : "尚無敏感 API 線索"}</p>
              </div>
              <div><header><b>A 授權失效</b><span className="chip warn">待確認</span></header><p>需人工複核</p></div>
            </div>
          </section>
        )}

        {report && findings.length > 0 && (
          <section className="card" aria-labelledby="f-h">
            <div className="card-head">
              <h2 id="f-h">所有發現與修正建議</h2>
              <span>依嚴重程度排序</span>
            </div>
            <div className="findings">
              {findings.map((f, i) => (
                <article className="finding" key={`${f.id}-${i}`}>
                  <div>{sevChip(f.severity)}</div>
                  <div>
                    <h3>{f.title ?? f.id}</h3>
                    {text(f.description) && <p>{text(f.description)}</p>}
                    {evidenceChips(f.evidence).length > 0 && (
                      <div className="ev">
                        {evidenceChips(f.evidence).map((c, j) => (
                          <code key={j}>{c}</code>
                        ))}
                      </div>
                    )}
                    {text(f.remediation) && <div className="fix"><b>建議：</b>{text(f.remediation)}</div>}
                  </div>
                </article>
              ))}
            </div>
          </section>
        )}

        {report && !failed && findings.length === 0 && (
          <section className="card"><p style={{ fontSize: 17, color: "#6E6E73" }}>這個 APK 沒有觸發任何規則。</p></section>
        )}

        <p className="note">靜態分析結果僅供複核參考：外部可達不等於一定能被利用。標示「待確認」的項目，請回到 APK 原始碼人工複核。</p>
      </main>
    </>
  );
}
