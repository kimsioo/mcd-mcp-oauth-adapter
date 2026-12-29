function safeTarget(url) {
  try {
    const u = new URL(url, "http://localhost");
    return `${u.pathname}${u.search ? "?<redacted>" : ""}`;
  } catch {
    return "<invalid-url>";
  }
}

function requestLog(req, extra = {}) {
  const entry = {
    method: req.method,
    path: req.path,
    target: safeTarget(req.originalUrl || req.url),
    status: extra.status,
    ...extra
  };
  delete entry.authorization;
  delete entry.password;
  delete entry.token;
  console.log(JSON.stringify(entry));
}

module.exports = { requestLog };
