# 龍神竜 – 官方網站與贊助系統

包含三語（繁中 / 日文 / 英文）官方網站、贊助表單、電子收據頁、管理員後台，以及 Node.js + Stripe + SQLite 後端 API。

## 專案檔案結構

```text
ryu-jin-ryu-site/
├── .gitignore
├── package.json
├── server.js          # Express 後端 API 與 Stripe Webhook
├── db.js              # SQLite 資料庫與 supports.csv 自動同步
├── main.html          # 官方網站主頁
├── support.html       # 贊助表單頁面
├── success.html       # 電子收據／感謝頁面
├── admin.html         # 管理員後台（需 ADMIN_KEY 登入）
├── Dragon_God_4K.jpg  # 頻道頭像
└── README.md
