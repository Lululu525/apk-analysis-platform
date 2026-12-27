import { useEffect, useRef, useState } from "react";
import type { SampleItem, SamplesResponse, SampleStatus, User } from "./api";
import { API_BASE, apiFetch, formatDate, pdfUrl, sleep } from "./api";
import { StatusChip, go } from "./ui";
import type { AuthMode } from "./ui";

type Notify = (message: string, kind?: "info" | "success" | "error") => void;

const PAGE_SIZE = 10;

export default function Workspace({
  notify,
  user,
  onAuth,
}: {
  notify: Notify;
  user: User | null;
  onAuth: (mode: AuthMode) => void;
}) {
  const [samples, setSamples] = useState<SampleItem[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const polling = useRef<Record<string, boolean>>({});

  async function load(targetPage = page, targetQuery = query) {
    try {
      const data = await apiFetch<SamplesResponse>(
        `/v1/samples?page=${targetPage}&page_size=${PAGE_SIZE}&query=${encodeURIComponent(targetQuery)}`
      );
      setSamples(data.items);
      setPage(data.page);
      setTotal(data.total);
      setTotalPages(Math.max(1, data.total_pages));
      setLoadError("");
      data.items
        .filter((s) => s.status === "queued" || s.status === "running")
        .forEach((s) => poll(s.sample_id));
    } catch {
      setLoadError("連不上分析後端。請確認後端視窗仍在執行。");
    }
  }

  useEffect(() => {
    load(1, query);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  useEffect(() => {
    const t = setTimeout(() => setQuery(queryInput.trim()), 250);
    return () => clearTimeout(t);
  }, [queryInput]);

  function patch(id: string, status: SampleStatus) {
    setSamples((prev) => prev.map((s) => (s.sample_id === id ? { ...s, status } : s)));
  }

  async function poll(id: string) {
    if (polling.current[id]) return;
    polling.current[id] = true;
    try {
      for (let i = 0; i < 300; i++) {
        const st = await apiFetch<{ status: SampleStatus }>(`/v1/samples/${id}/status`);
        patch(id, st.status);
        if (st.status === "finished") {
          notify("分析完成，可以查看結果。", "success");
          break;
        }
        if (st.status === "failed") {
          notify("分析失敗，請查看結果頁的錯誤訊息。", "error");
          break;
        }
        await sleep(2000);
      }
    } catch {
      notify("無法取得分析進度。", "error");
    } finally {
      delete polling.current[id];
    }
  }

  async function run(id: string) {
    patch(id, "queued");
    try {
      await apiFetch(`/v1/samples/${id}/run-analysis`, { method: "POST" });
      poll(id);
    } catch (e) {
      patch(id, "failed");
      notify(`無法開始分析：${(e as Error).message}`, "error");
    }
  }

  function pick(f: File | null | undefined) {
    if (!f) return;
    if (f.size > 100 * 1024 * 1024) {
      notify("檔案超過 100 MB，請改用較小的 APK。", "error");
      return;
    }
    if (!f.name.toLowerCase().endsWith(".apk")) {
      notify("只接受 .apk 檔案。", "error");
      return;
    }
    setFile(f);
  }

  async function upload() {
    if (!file) return;
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch(`${API_BASE}/v1/samples/upload`, { method: "POST", body: fd });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          detail = (await res.json()).detail ?? detail;
        } catch {
          /* ignore */
        }
        throw new Error(detail);
      }
      const up = (await res.json()) as { sample_id: string; filename: string };
      notify(`已上傳 ${up.filename}，開始分析。`, "info");
      setFile(null);
      setQueryInput("");
      await load(1, "");
      run(up.sample_id);
    } catch (e) {
      notify(`上傳失敗：${(e as Error).message}`, "error");
    } finally {
      setUploading(false);
    }
  }

  return (
    <main className="page">
      <div className="page-title rise">
        <p className="mini-kicker">ANALYZE</p>
        <h1>APK 分析</h1>
        <p>上傳 Android 安裝檔，平台會解析 Manifest 與程式碼，找出對外開放的元件與相關的敏感 API 線索。</p>
      </div>

      <section
        className={`drop rise d1 ${over ? "over" : ""}`}
        aria-label="上傳 APK"
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          pick(e.dataTransfer.files?.[0]);
        }}
      >
        <svg className="bob" width="56" height="56" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3" fill="none" stroke="#2F6BFF" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <h2>{file ? "準備好了" : "把 APK 拖曳到這裡"}</h2>
        {file ? (
          <span className="file">{file.name}</span>
        ) : (
          <p>或從電腦選擇檔案。只接受 .apk，檔案不會被安裝或執行。</p>
        )}
        <input
          ref={inputRef}
          type="file"
          accept=".apk"
          className="sr-only"
          aria-label="選擇 APK 檔案"
          onChange={(e) => {
            pick(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
        <div className="drop-actions">
          {file ? (
            <>
              <button className="pill lg blue" onClick={upload} disabled={uploading}>
                {uploading ? "上傳中…" : "上傳並分析"}
              </button>
              <button className="pill lg gray" onClick={() => setFile(null)} disabled={uploading}>
                取消
              </button>
            </>
          ) : (
            <button className="pill lg blue" onClick={() => inputRef.current?.click()}>
              選擇 APK
            </button>
          )}
        </div>
      </section>

      <section className="steps rise d2" aria-label="分析流程">
        <div><span className="badge">1</span><b>上傳</b><span>建立樣本識別碼與 SHA-256</span></div>
        <div><span className="badge">2</span><b>解析</b><span>讀取 Manifest、元件與 DEX</span></div>
        <div><span className="badge">3</span><b>判定</b><span>Manifest 規則判定並標出敏感 API 線索</span></div>
        <div><span className="badge">4</span><b>報告</b><span>檢視證據並下載 PDF</span></div>
      </section>

      <section aria-label="分析紀錄" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        {!user && (
          <div className="guest-bar">
            <div>
              <b>目前是訪客模式</b>
              <span>紀錄只存在這個瀏覽器。登入或註冊後會自動保存到帳號，換電腦也看得到。</span>
            </div>
            <div className="guest-actions">
              <button className="pill sm gray" onClick={() => onAuth("login")}>登入</button>
              <button className="pill sm blue" onClick={() => onAuth("signup")}>註冊</button>
            </div>
          </div>
        )}
        <div className="list-head">
          <h2>{user ? "我的分析紀錄" : "這個瀏覽器的分析"}{total ? `（${total}）` : ""}</h2>
          <label className="search">
            <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="11" cy="11" r="7" fill="none" stroke="#86868B" strokeWidth="2" />
              <path d="M20 20l-4-4" stroke="#86868B" strokeWidth="2" strokeLinecap="round" />
            </svg>
            <input
              type="search"
              aria-label="搜尋樣本"
              placeholder="搜尋檔名或樣本 ID"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
            />
          </label>
        </div>

        {loadError && <div className="err">{loadError}</div>}

        <div className="table-card">
          <div className="trow thead">
            <span>檔案</span>
            <span>狀態</span>
            <span>上傳時間</span>
            <span style={{ textAlign: "right" }}>報告</span>
          </div>
          {samples.length === 0 && !loadError && (
            <div className="empty">{query ? "找不到符合的樣本。" : "還沒有分析紀錄。上傳第一個 APK 開始吧。"}</div>
          )}
          {samples.map((s) => {
            const busy = s.status === "queued" || s.status === "running";
            return (
              <div className="trow" key={s.sample_id}>
                <div className="fname">
                  <b>{s.filename}</b>
                  <span className="mono">{s.sample_id.slice(0, 8)}</span>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6, alignItems: "flex-start" }}>
                  <StatusChip status={s.status} />
                  {busy && <div className="progress" aria-hidden="true"><i /></div>}
                </div>
                <span style={{ fontSize: 13, color: "#6E6E73" }}>{formatDate(s.uploaded_at)}</span>
                <div className="row-actions">
                  {(s.status === "finished" || s.status === "failed") && (
                    <>
                      <button className="pill md soft" onClick={() => go({ name: "result", id: s.sample_id })}>
                        查看結果
                      </button>
                      <a href={pdfUrl(s.sample_id)} target="_blank" rel="noreferrer" style={{ fontSize: 14, fontWeight: 600 }}>
                        PDF
                      </a>
                    </>
                  )}
                  {(s.status === "failed" || s.status === "received") && (
                    <button className="pill md soft" onClick={() => run(s.sample_id)}>
                      {s.status === "failed" ? "重新分析" : "開始分析"}
                    </button>
                  )}
                  {busy && <span style={{ fontSize: 13, color: "#86868B" }}>完成後可查看</span>}
                </div>
              </div>
            );
          })}
        </div>

        {totalPages > 1 && (
          <div className="pager">
            <button className="pill sm gray" disabled={page <= 1} onClick={() => load(page - 1)}>
              上一頁
            </button>
            <span>
              第 {page} / {totalPages} 頁
            </span>
            <button className="pill sm gray" disabled={page >= totalPages} onClick={() => load(page + 1)}>
              下一頁
            </button>
          </div>
        )}
      </section>
    </main>
  );
}
