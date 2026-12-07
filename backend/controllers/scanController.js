const pool = require("../config/database");
const { analyse, riskLevel } = require("../services/detectionService");

async function createScan(req, res, next) {
  try {
    const { type, content } = req.body || {};

    if (!["url", "message"].includes(type)) {
      return res.status(400).json({ error: "Scan type must be 'url' or 'message'." });
    }
    if (typeof content !== "string" || !content.trim()) {
      return res.status(400).json({ error: "Please provide content to scan." });
    }

    const cleanContent = content.trim();
    if (type === "url" && cleanContent.length > 2048) {
      return res.status(400).json({ error: "URL must be 2048 characters or fewer." });
    }
    if (type === "message" && cleanContent.length > 5000) {
      return res.status(400).json({ error: "Message must be 5000 characters or fewer." });
    }
    if (type === "url") {
      let parsed;
      try { parsed = new URL(cleanContent); } catch (_) {
        return res.status(400).json({ error: "Enter a valid URL beginning with http:// or https://." });
      }
      if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
        return res.status(400).json({ error: "Only http:// and https:// website URLs can be scanned." });
      }
    } else if (cleanContent.length < 8) {
      return res.status(400).json({ error: "Please enter at least 8 characters to analyse a message." });
    }

    const result = await analyse(type, cleanContent);
    const saved = await pool.query(
      `INSERT INTO scans (scan_type, content, risk_score, risk_level, findings, summary, recommendation, engine)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
       RETURNING id, scan_type, content, risk_score, risk_level, findings, summary, recommendation, engine, created_at`,
      [type, cleanContent, result.score, riskLevel(result.score),
        JSON.stringify(result.findings), result.summary, result.recommendation, result.engine]
    );

    return res.status(201).json(formatScan(saved.rows[0]));
  } catch (error) {
    next(error);
  }
}

function formatScan(row) {
  return {
    id: row.id,
    type: row.scan_type,
    content: row.content,
    score: Number(row.risk_score),
    riskLevel: row.risk_level,
    findings: row.findings || [],
    summary: row.summary,
    recommendation: row.recommendation,
    engine: row.engine,
    createdAt: row.created_at
  };
}

async function getHistory(req, res, next) {
  try {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 500);
    const offset = Math.max(Number.parseInt(req.query.offset, 10) || 0, 0);
    const result = await pool.query(
      `SELECT id, scan_type, content, risk_score, risk_level, findings, summary, recommendation, engine, created_at
       FROM scans ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
      [limit, offset]
    );
    const count = await pool.query("SELECT COUNT(*)::int AS total FROM scans");
    res.json({ scans: result.rows.map(formatScan), total: count.rows[0].total, limit, offset });
  } catch (error) {
    next(error);
  }
}

async function getOneScan(req, res, next) {
  try {
    const result = await pool.query(
      `SELECT id, scan_type, content, risk_score, risk_level, findings, summary, recommendation, engine, created_at
       FROM scans WHERE id = $1`,
      [req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Scan not found." });
    res.json(formatScan(result.rows[0]));
  } catch (error) {
    next(error);
  }
}

async function getAnalytics(req, res, next) {
  try {
    const result = await pool.query(`
      SELECT
        COUNT(*)::int AS total_scans,
        COUNT(*) FILTER (WHERE scan_type = 'url')::int AS url_scans,
        COUNT(*) FILTER (WHERE scan_type = 'message')::int AS message_scans,
        COUNT(*) FILTER (WHERE risk_level = 'low')::int AS low_risk,
        COUNT(*) FILTER (WHERE risk_level = 'medium')::int AS medium_risk,
        COUNT(*) FILTER (WHERE risk_level = 'high')::int AS high_risk,
        ROUND(COALESCE(AVG(risk_score), 0), 1)::float AS average_score
      FROM scans
    `);
    const recent = await pool.query(`
      SELECT DATE(created_at) AS scan_date, COUNT(*)::int AS total
      FROM scans
      WHERE created_at >= NOW() - INTERVAL '6 days'
      GROUP BY DATE(created_at)
      ORDER BY scan_date
    `);
    res.json({ totals: result.rows[0], lastSevenDays: recent.rows });
  } catch (error) {
    next(error);
  }
}

module.exports = { createScan, getHistory, getOneScan, getAnalytics };
