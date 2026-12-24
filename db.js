const path = require("path");
const fs = require("fs");
const Database = require("better-sqlite3");

const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "supports.db");
const CSV_FILE = path.join(DATA_DIR, "supports.csv");

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(DB_FILE);

db.exec(`
  CREATE TABLE IF NOT EXISTS supports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL,
    session_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'created',
    nickname TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL,
    amount TEXT NOT NULL,
    method TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_supports_created_at ON supports(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_supports_email ON supports(email);
`);

const csvEscape = (val) => {
  const s = String(val ?? "");
  return `"${s.replace(/"/g, '""')}"`;
};

const syncCsv = () => {
  const rows = db.prepare(`SELECT * FROM supports ORDER BY id DESC`).all();
  const headers = [
    "id",
    "ref",
    "session_id",
    "status",
    "nickname",
    "email",
    "amount",
    "method",
    "message",
    "created_at",
    "updated_at"
  ];
  const lines = [
    headers.join(","),
    ...rows.map((r) => headers.map((h) => csvEscape(r[h])).join(","))
  ];
  fs.writeFileSync(CSV_FILE, "\uFEFF" + lines.join("\r\n"), "utf8");
};

const upsertSupport = (record) => {
  const now = new Date().toISOString();
  const stmt = db.prepare(`
    INSERT INTO supports (
      ref, session_id, status, nickname, email, amount, method, message, created_at, updated_at
    ) VALUES (
      @ref, @sessionId, @status, @nickname, @email, @amount, @method, @message, @createdAt, @updatedAt
    )
    ON CONFLICT(session_id) DO UPDATE SET
      status = excluded.status,
      nickname = CASE WHEN excluded.nickname != '' THEN excluded.nickname ELSE supports.nickname END,
      email = CASE WHEN excluded.email != '' THEN excluded.email ELSE supports.email END,
      amount = excluded.amount,
      method = excluded.method,
      message = CASE WHEN excluded.message != '' THEN excluded.message ELSE supports.message END,
      updated_at = excluded.updated_at
  `);

  stmt.run({
    ref: record.ref,
    sessionId: record.sessionId,
    status: record.status || "created",
    nickname: record.nickname || "",
    email: record.email || "",
    amount: record.amount || "",
    method: record.method || "",
    message: record.message || "",
    createdAt: record.createdAt || now,
    updatedAt: now
  });

  syncCsv();
};

const getSupportBySessionId = (sessionId) =>
  db.prepare(`SELECT * FROM supports WHERE session_id = ?`).get(sessionId);

const listSupports = ({ q = "", status = "" } = {}) => {
  const clauses = [];
  const params = [];

  if (status) {
    clauses.push("status = ?");
    params.push(status);
  }
  if (q) {
    clauses.push("(ref LIKE ? OR nickname LIKE ? OR email LIKE ? OR message LIKE ?)");
    const like = `%${q}%`;
    params.push(like, like, like, like);
  }

  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  return db.prepare(`SELECT * FROM supports ${where} ORDER BY id DESC`).all(...params);
};

const deleteSupportByKey = (key) => {
  const cleanKey = String(key || "").trim();
  if (!cleanKey) return false;

  const info = db
    .prepare(`DELETE FROM supports WHERE session_id = ? OR ref = ?`)
    .run(cleanKey, cleanKey);

  if (info.changes > 0) {
    syncCsv();
    return true;
  }
  return false;
};

module.exports = {
  db,
  CSV_FILE,
  upsertSupport,
  getSupportBySessionId,
  listSupports,
  deleteSupportByKey
};
