"use strict";

const { createPrivateKey, createSign } = require("node:crypto");

function normalizePrivateKey(raw) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("GitHub App private key is missing");
  }
  let value = raw.replace(/^\uFEFF/, "").trim();
  if (value.startsWith("@Microsoft.KeyVault(")) {
    throw new Error("GitHub App private-key Key Vault reference was not resolved by Azure");
  }
  if (value.startsWith('"') && value.endsWith('"')) {
    try { value = JSON.parse(value); } catch { /* retain the original for the controlled error below */ }
  }
  value = value.replace(/\\r\\n/g, "\n").replace(/\\n/g, "\n").trim();

  const match = value.match(
    /^(-----BEGIN (?:RSA )?PRIVATE KEY-----)([\s\S]*?)(-----END (?:RSA )?PRIVATE KEY-----)$/,
  );
  if (!match) {
    throw new Error("GitHub App private key does not contain a supported PEM header and footer");
  }
  const body = match[2].replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) {
    throw new Error("GitHub App private key PEM body is not valid base64 text");
  }
  const lines = body.match(/.{1,64}/g) ?? [];
  const normalized = `${match[1]}\n${lines.join("\n")}\n${match[3]}\n`;
  try {
    createPrivateKey(normalized);
  } catch {
    throw new Error("GitHub App private key PEM could not be decoded");
  }
  return normalized;
}

function base64url(value) {
  return Buffer.from(value).toString("base64url");
}

function appJwt(appId, privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId }));
  const unsigned = `${header}.${payload}`;
  const signature = createSign("RSA-SHA256")
    .update(unsigned)
    .end()
    .sign(normalizePrivateKey(privateKey), "base64url");
  return `${unsigned}.${signature}`;
}

module.exports = { appJwt, normalizePrivateKey };
