const express = require("express");
const {
  createScan,
  getHistory,
  getOneScan,
  getAnalytics
} = require("../controllers/scanController");

const router = express.Router();

router.post("/scans", createScan);
router.get("/scans", getHistory);
router.get("/scans/:id", getOneScan);
router.get("/analytics", getAnalytics);

module.exports = router;
