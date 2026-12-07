const test = require("node:test");
const assert = require("node:assert/strict");
const { analyse } = require("../services/detectionService");

test("fallback detector identifies common URL warning patterns", async () => {
  const result = await analyse("url", "http://192.168.1.10/login-verify");
  assert.ok(result.score > 0);
  assert.ok(result.findings.length > 0);
});

test("fallback detector identifies urgent message patterns", async () => {
  const result = await analyse("message", "URGENT! Your account is blocked. Share your OTP now.");
  assert.ok(result.score > 0);
  assert.ok(result.findings.length > 0);
});
