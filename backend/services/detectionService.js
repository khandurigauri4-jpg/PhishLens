const path = require("path");
const { execFile } = require("child_process");
const { promisify } = require("util");

const execFileAsync = promisify(execFile);
const enginePath = path.resolve(
  __dirname,
  "../../detection-engine/cpp/phishlens-engine"
);

function riskLevel(score) {
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

function makeFallbackResult(type, content) {
  const text = content.toLowerCase();
  const findings = [];

  function add(condition, title, description, points) {
    if (condition) findings.push({ title, description, points });
  }

  if (type === "url") {
    let parsed;
    try { parsed = new URL(content); } catch (_) { parsed = null; }

    add(/login|verify|account|secure|update|reward|claim|bank|wallet|confirm/.test(text),
      "Suspicious URL keywords", "The address contains words often used in deceptive sign-in or account-warning links.", 10);
    add(content.length > 75, "Unusually long URL", "Long addresses can hide confusing paths or extra parameters. Length alone does not prove a threat.", 8);
    add(parsed && /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname),
      "IP address used as host", "The link uses a numeric IP address instead of a normal registered domain name.", 15);
    add(parsed && parsed.username, "Credentials embedded in URL",
      "The address includes user information before the host, which can be used to mislead visitors.", 20);
    add((text.match(/-/g) || []).length >= 3, "Several hyphens in URL",
      "Several hyphens appear in the address. Check the registered domain carefully.", 8);
    add(parsed && parsed.hostname.split(".").length >= 5, "Many domain levels",
      "The host has several dot-separated parts. Review the actual registered domain.", 10);
    add(parsed && parsed.protocol === "http:", "Connection is not encrypted",
      "This link uses HTTP rather than HTTPS. Avoid entering sensitive information on an unencrypted page.", 8);
    add(/\.xyz(?:\/|$)|\.top(?:\/|$)|\.click(?:\/|$)|\.work(?:\/|$)/.test(text),
      "Domain ending to review", "This domain ending can be legitimate, but it is worth checking carefully.", 8);
  } else {
    add(/\b(win|winner|won|prize|lottery|reward|congratulations|gift card)\b/.test(text),
      "Prize or reward language", "Prize claims can be used to attract people into scams.", 18);
    add(/\b(urgent|immediately|act now|limited time|expire|within 24 hours|final warning)\b/.test(text),
      "Pressure or urgency", "The message tries to rush the reader and discourage careful checking.", 15);
    add(/\b(otp|one.time password|password|pin|cvv|bank details|card details)\b/.test(text),
      "Sensitive information mentioned", "Never share passwords, PINs, CVVs or OTPs with an unverified sender.", 20);
    add(/\b(send money|pay now|transfer|processing fee|registration fee|payment required|upi)\b/.test(text),
      "Payment request language", "The message appears to request or encourage a payment. Verify it independently.", 18);
    add(/https?:\/\/|www\./.test(text), "Link included in message",
      "The message contains a web link. Check its destination separately before opening it.", 12);
    add(/\b(account blocked|account suspended|kyc update|verify your account|account will be closed)\b/.test(text),
      "Account threat or verification claim", "Account-warning language can be used to steal personal information.", 17);
    add(/\b(click here|claim now|tap the link|download now)\b/.test(text),
      "Strong call to action", "The message urges you to click, claim or download something. Confirm the sender first.", 10);
  }

  const score = Math.min(100, findings.reduce((sum, item) => sum + item.points, 0));
  const level = riskLevel(score);
  const summary = level === "high"
    ? "Several warning signs were found. Do not interact with this content until you verify it independently."
    : level === "medium"
      ? "Some warning signs were found. Check the sender or domain through an official source before proceeding."
      : findings.length
        ? "A small number of warning signs were found. Stay cautious and review the details."
        : "The current checks did not identify common warning patterns. This does not guarantee that the content is safe.";

  const recommendation = level === "high"
    ? "Avoid opening links, replying, sending money or sharing personal information. Contact the organisation through its official website or phone number."
    : level === "medium"
      ? "Pause before responding. Visit the organisation's official website directly instead of using links in the content."
      : "No strong warning pattern was detected by these checks. Still verify unexpected requests and never share confidential information.";

  return { score, riskLevel: level, findings, summary, recommendation };
}

async function analyse(type, content) {
  try {
    const { stdout } = await execFileAsync(enginePath, [type, content], {
      timeout: 4000,
      maxBuffer: 1024 * 1024
    });
    const result = JSON.parse(stdout);
    if (typeof result.score !== "number" || !Array.isArray(result.findings)) {
      throw new Error("Detection engine returned an invalid response.");
    }
    return {
      ...result,
      riskLevel: riskLevel(Math.max(0, Math.min(100, result.score))),
      engine: "C++ detection engine with C string-matching helper"
    };
  } catch (error) {
    if (error.code !== "ENOENT" && error.code !== "EACCES") {
      console.warn("Native detector unavailable; using JavaScript rules:", error.message);
    } else {
      console.warn("Native detector has not been built. Using JavaScript rules.");
    }
    return {
      ...makeFallbackResult(type, content),
      engine: "JavaScript fallback detection engine"
    };
  }
}

module.exports = { analyse, riskLevel };
