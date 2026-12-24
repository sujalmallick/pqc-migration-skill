const crypto = require("node:crypto");

// Hashing and HMAC are not key agreement.
const digest = crypto.createHash("sha256").update("data").digest("hex");
const mac = crypto.createHmac("sha256", "key").update("data").digest("hex");
