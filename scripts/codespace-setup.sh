#!/usr/bin/env bash
# One-time setup when the Codespace is created.
set -euo pipefail
cd "$(dirname "$0")/.."

# Chinese font for the PDF report (pdf_report.py needs a TrueType CJK font).
sudo apt-get update -y
sudo apt-get install -y --no-install-recommends fonts-wqy-zenhei

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

npm ci --prefix FrontendUI
npm run build --prefix FrontendUI
