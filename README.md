# 用 GitHub Codespaces 開啟 Apkris（外部可連）

1. 在 GitHub 打開這個 repo，切到 `feat/apkris-redesign-codespaces` 分支。
2. 按 **Code → Codespaces → Create codespace on feat/apkris-redesign-codespaces**。
3. 第一次建立約需 5–10 分鐘（安裝 Python 套件、中文字型與前端套件），完成後平台會自動啟動。
4. 打開下方 **Ports** 分頁，找到 `8000 Apkris`：
   - 點地球圖示開啟網頁。
   - 要給別人連：在該列按右鍵 → **Port Visibility → Public**，再複製網址分享。
5. 不用時請到 github.com/codespaces **Stop** 這個 Codespace，避免用掉免費時數。

網頁與 API 由同一個服務在 8000 埠提供（前端先建置成 `FrontendUI/dist`，再由 FastAPI 一起送出），本機分析模式（`CELERY_TASK_ALWAYS_EAGER=1`）不需要 Redis。只需要公開 8000 埠。公開後任何拿到網址的人都能上傳 APK 並看到分析紀錄，展示結束請改回 Private 或停止 Codespace。

帳號與紀錄：沒登入時，分析紀錄只屬於當下那個瀏覽器；註冊或登入後會自動搬進帳號，換電腦登入也看得到，別人看不到你的紀錄。帳號、紀錄和「聯絡我們」的留言都存在 `apk-platform/metadata/metadata.db`（不會被 commit）。查看留言：`python scripts/contact-messages.py`。

紀錄檔在 `.logs/api.log`；若服務停了，或要更新到最新程式，執行 `bash scripts/codespace-restart.sh`（會自動更新、建置、重啟並顯示網址）。改了前端程式後，執行 `npm run build --prefix FrontendUI` 再重新整理網頁。

---

# APK Analysis Platform

## Multi-page security PDF report

`GET /v1/samples/{sample_id}/report.pdf` now returns a structured A4 security report built with ReportLab Platypus. The four report sections cover the score and executive summary, evidence and extracted features, findings and permissions, and sensitive APIs/reverse-engineering methodology. Tables wrap long and multilingual text, and an installed CJK font is embedded when available so Chinese findings and filenames render correctly. Missing analysis inputs are shown as `Not available`; modules that are not executed, such as Sandbox, are shown as `Not run`.

The server continues to store PDFs by `sample_id`, while downloads use `<original_apk_name>_security_report.pdf`. Existing reports can be rebuilt with:

```powershell
python regenerate_reports.py
python regenerate_reports.py <sample_id>
```

### Windows verification

```powershell
setup.bat
.venv\Scripts\python -m pytest
.venv\Scripts\python regenerate_reports.py <sample_id>
```

Open `http://127.0.0.1:8000/v1/samples/<sample_id>/report.pdf` and verify that the report contains multiple pages, wrapped table cells, the dark-blue header and `Generated report | Page N` footer.

APK Analysis Platform 是一個 **Android APK 安全分析平台原型
(Prototype)**。

系統分為兩個主要模組：

-   **apk-platform** FastAPI backend，負責：
    -   上傳 APK
    -   建立 request.json
    -   呼叫 AI 分析模組
    -   回傳 report.json
-   **AI-model** AI / rule-based analysis engine，負責：
    -   讀取 request.json
    -   分析 APK
    -   產生 report.json

------------------------------------------------------------------------

# Project Structure

```
apk-analysis-platform
│
├─ apk-platform
│   ├─ apps
│   │   └─ api
│   │       ├─ main.py
│   │       └─ db.py
│   │
│   ├─ metadata
│   │   ├─ requests
│   │   ├─ results
│   │   └─ artifacts
│   │
│   └─ storage
│       └─ objects
│           └─ apks
│
├─ AI-model
│   ├─ app
│   │   ├─ __init__.py
│   │   ├─ main.py
│   │   ├─ pipeline.py
│   │   ├─ schemas.py
│   │   ├─ schema_validation.py
│   │   │
│   │   ├─ detectors
│   │   │   ├─ __init__.py
│   │   │   └─ rules.py
│   │   │
│   │   └─ report
│   │       ├─ __init__.py
│   │       └─ builder.py
│   │
│   ├─ input
│   │   └─ request.json
│   ├─ output
│   │   └─ report.json
│   ├─ artifacts
│   ├─ models
│   ├─ tests
│   ├─ requirements.txt
│   └─ README.md
│
├─ .gitignore
├─ requirements.txt
├─ setup.bat
├─ run.bat
└─ README.md
```
------------------------------------------------------------------------

# Requirements

需要安裝：

-   Python 3.10+
-   Git

確認版本：

python --version git --version

------------------------------------------------------------------------

# Installation

## 1 Clone Repository

git clone https://github.com/Lululu525/apk-analysis-platform.git

cd apk-analysis-platform

------------------------------------------------------------------------

## 2 Setup Environment

執行：

setup.bat

此腳本會自動：

-   建立 Python virtual environment
-   安裝 FastAPI
-   安裝 uvicorn
-   安裝必要套件

------------------------------------------------------------------------

# Start Backend

run.bat

成功後會看到：

Uvicorn running on http://127.0.0.1:8000

------------------------------------------------------------------------

# API Testing

打開瀏覽器：

http://127.0.0.1:8000/docs

FastAPI 會自動生成 Swagger UI。

------------------------------------------------------------------------

# Testing Workflow

1 Upload APK

POST /v1/samples/upload

會回傳 sample_id

2 Run Analysis

POST /v1/samples/{sample_id}/run-analysis

或

POST /v1/samples/{sample_id}/run-mock

3 Get Result

GET /v1/samples/{sample_id}/result

回傳內容包含：

-   risk_score
-   findings
-   permissions
-   suspicious API usage

------------------------------------------------------------------------

# AI-model CLI Testing

cd AI-model

python -m app.main --in
../apk-platform/metadata/requests/`<job_id>`{=html}.request.json --out
output/report.json --artifacts artifacts

成功會顯示：

\[OK\] report written: output/report.json status=success risk_score=XX
findings=X

------------------------------------------------------------------------

# Analysis Pipeline

APK Upload │ Create request.json │ AI-model analysis │ Generate
report.json │ Return results via API

------------------------------------------------------------------------

# Current Features

-   APK upload
-   request.json generation
-   rule-based analysis
-   suspicious API detection
-   report.json generation
-   FastAPI API interface

------------------------------------------------------------------------

# Future Work

-   靜態分析 (jadx / androguard)
-   ML risk scoring
-   permission graph analysis
-   dynamic sandbox analysis
-   Web UI dashboard
