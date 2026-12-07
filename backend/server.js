require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const pool = require("./config/database");
const scanRoutes = require("./routes/scanRoutes");
const { notFound, errorHandler } = require("./middleware/errorHandler");

const app = express();
const PORT = Number(process.env.PORT) || 5001;

const allowedOrigins = (process.env.CLIENT_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(helmet({ contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("This website origin is not allowed by the API."));
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use("/api", rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

app.get("/api/health", async (req, res, next) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected", service: "PhishLens API" });
  } catch (error) {
    next(error);
  }
});

app.use("/api", scanRoutes);

// Serve the existing frontend from the same Express server if desired.
const frontendPath = path.resolve(__dirname, "../frontend");
app.use(express.static(frontendPath));

app.use(notFound);
app.use(errorHandler);

async function start() {
  try {
    await pool.query("SELECT 1");
    app.listen(PORT, () => {
      console.log(`PhishLens API is running at http://localhost:${PORT}`);
      console.log(`Health check: http://localhost:${PORT}/api/health`);
      console.log(`Frontend:     http://localhost:${PORT}/`);
    });
  } catch (error) {
    console.error("Could not connect to PostgreSQL.");
    console.error("Check DATABASE_URL in backend/.env and make sure PostgreSQL is running.");
    console.error(error.message);
    process.exit(1);
  }
}

start();
