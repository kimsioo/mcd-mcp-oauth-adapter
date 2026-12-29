const test = require("node:test");
const assert = require("node:assert/strict");

test("project contains required deployment files", () => {
  const fs = require("node:fs");
  for (const f of ["package.json", "render.yaml", ".env.example", "src/server.js"]) {
    assert.equal(fs.existsSync(f), true, `${f} missing`);
  }
});
