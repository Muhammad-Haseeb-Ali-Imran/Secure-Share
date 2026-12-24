// All backend calls live here. 

const BASE =
  import.meta.env.VITE_API_URL ||
  `${location.protocol}//${location.hostname}:${location.protocol === "https:" ? 8443 : 8000}`;

let token = sessionStorage.getItem("token") || "";
let onUnauthorized = () => {};

export function setToken(t) {
  token = t || "";
  if (t) sessionStorage.setItem("token", t);
  else sessionStorage.removeItem("token");
}
export const hasToken = () => !!token;
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

// When the current login expires (ms since epoch), read from the JWT. 0 if unknown.
export function tokenExpiry() {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload)).exp * 1000;
  } catch {
    return 0;
  }
}

function errorText(body, status) {
  const d = body && body.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((e) => `${(e.loc || []).slice(1).join(".")}: ${e.msg}`).join("; ");
  return `Request failed (${status})`;
}

async function request(path, { method = "GET", json, form } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  let body;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form) {
    body = form;
  }
  let res;
  try {
    res = await fetch(BASE + path, { method, headers, body });
  } catch {
    const err = new Error(`Cannot reach the server at ${BASE}. Is the backend running (and is its certificate trusted)?`);
    err.isNetworkError = true;
    throw err;
  }
  if (res.status === 401 && token && !path.startsWith("/auth/login")) {
    onUnauthorized();
    throw new Error("Session expired. Please sign in again.");
  }
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {}
    throw new Error(errorText(data, res.status));
  }
  return res.json();
}

// ---------- auth ----------
export const register = (username, email, password) =>
  request("/auth/register", { method: "POST", json: { username, email, password } });
export const login = (username, password) =>
  request("/auth/login", { method: "POST", json: { username, password } });
export const login2fa = (tempToken, code) =>
  request("/auth/login/2fa", { method: "POST", json: { temp_token: tempToken, code } });
export const me = () => request("/auth/me");

// ---------- files ----------
export const listFiles = () => request("/files");
export const deleteFile = (id) => request(`/files/${id}`, { method: "DELETE" });

// ---------- shares ----------
export const listShares = () => request("/shares");
export const createShare = (fileId, username, canDownload) =>
  request(`/shares?file_id=${encodeURIComponent(fileId)}`, {
    method: "POST",
    json: { shared_with_username: username, can_download: canDownload },
  });
export const revokeShare = (id) => request(`/shares/${id}`, { method: "DELETE" });

// ---------- audit / admin ----------
export const myTransfers = () => request("/transfers?limit=200");
export const allTransfers = () => request("/admin/transfers?limit=500");
export const adminUsers = () => request("/admin/users");
export const adminUpdateUser = (id, patch) => request(`/admin/users/${id}`, { method: "PATCH", json: patch });

// ---------- hashing ----------
// crypto.subtle only exists on https or localhost. On plain-http LAN pages we skip hashing
// (the server still hashes everything itself and encrypts at rest).
export const canHash = () => !!(globalThis.crypto && globalThis.crypto.subtle);

export async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- chunked, resumable upload ----------
// `state` is a plain object the caller keeps so a failed upload can be resumed: { sessionId, chunkSize, sha }
// onProgress receives { stage, have: [chunk indices received], total, noHash }
//   stage: "hashing" -> "sending" -> "sealing" (server verifies + encrypts) -> "done"
export async function uploadFile(file, state, onProgress) {
  if (!state.sessionId) {
    const cfg = await request("/config");
    if (file.size > cfg.max_file_size) {
      throw new Error(`File is larger than the server limit (${Math.round(cfg.max_file_size / 1048576)} MB)`);
    }
    if (file.size === 0) throw new Error("Empty files can't be uploaded");
    state.chunkSize = cfg.chunk_size;
    onProgress({ stage: "hashing", have: [], total: Math.ceil(file.size / cfg.chunk_size), noHash: !canHash() });
    state.sha = canHash() ? await sha256Hex(await file.arrayBuffer()) : null;
    const init = await request("/files/upload/init", {
      method: "POST",
      json: {
        original_name: file.name,
        total_size: file.size,
        total_chunks: Math.ceil(file.size / cfg.chunk_size),
        content_type: file.type || "application/octet-stream",
        sha256_expected: state.sha,
      },
    });
    state.sessionId = init.session_id;
    state.chunkSize = init.chunk_size;
  }

  const total = Math.ceil(file.size / state.chunkSize);
  let status;
  try {
    status = await request(`/files/upload/${state.sessionId}/status`);
  } catch (e) {
    if (e.isNetworkError) throw new Error("Connection interrupted while resuming.");
    throw e;
  }
  const have = new Set(status.received_indices);
  const emit = (stage) => onProgress({ stage, have: [...have], total, noHash: !state.sha });
  emit("sending");

  for (let i = 0; i < total; i++) {
    if (have.has(i)) continue;
    const blob = file.slice(i * state.chunkSize, (i + 1) * state.chunkSize);
    let lastErr;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const form = new FormData();
        form.append("index", String(i));
        form.append("chunk", blob, "chunk");
        await request(`/files/upload/${state.sessionId}/chunk`, { method: "POST", form });
        lastErr = null;
        break;
      } catch (e) {
        lastErr = e;
        await new Promise((r) => setTimeout(r, 500 * (attempt + 1)));
      }
    }
    if (lastErr) {
      if (lastErr.isNetworkError) throw new Error("Connection interrupted while uploading.");
      throw lastErr;
    }
    have.add(i);
    emit("sending");
  }
  emit("sealing");
  let rec;
  try {
    rec = await request(`/files/upload/${state.sessionId}/complete`, { method: "POST" });
  } catch (e) {
    if (e.isNetworkError) throw new Error("Connection interrupted while finalizing.");
    throw e;
  }
  emit("done");
  return rec;
}

export async function abortUpload(sessionId) {
  try {
    await request(`/files/upload/${sessionId}`, { method: "DELETE" });
  } catch {}
}

// ---------- download with integrity check ----------
export class IntegrityError extends Error {
  constructor(message, { reason = "unknown", segment = null, source = "server" } = {}) {
    super(message);
    this.name = "IntegrityError";
    this.code = "INTEGRITY_FAILED";
    this.reason = reason;
    this.segment = segment;
    this.source = source;
  }
}

export async function downloadFile(rec, onProgress) {
  let res;
  try {
    res = await fetch(`${BASE}/files/${rec.id}`, { headers: { Authorization: `Bearer ${token}` } });
  } catch {
    throw new Error("Cannot reach the server. Check that the backend is running.");
  }
  if (res.status === 401) {
    onUnauthorized();
    throw new Error("Session expired. Please sign in again.");
  }
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {}
    if (data && data.code === "INTEGRITY_FAILED") {
      throw new IntegrityError(data.detail || "File integrity check failed", {
        reason: data.reason || "auth_failed",
        segment: typeof data.segment === "number" ? data.segment : null,
        source: "server",
      });
    }
    throw new Error(errorText(data, res.status));
  }

  const total = Number(res.headers.get("content-length")) || rec.size;
  const reader = res.body.getReader();
  const parts = [];
  let got = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      got += value.length;
      onProgress && onProgress(Math.min(1, got / total));
    }
  } catch {
    throw new Error("Download was interrupted before completing. The connection dropped or the server stopped the stream.");
  }
  if (got !== rec.size) {
    throw new IntegrityError("Download was incomplete — the received file size does not match the recorded size.", {
      reason: "truncated",
      source: "client",
    });
  }

  const blob = new Blob(parts, { type: rec.content_type });
  let verified = false;
  if (canHash()) {
    const actual = await sha256Hex(await blob.arrayBuffer());
    if (actual !== rec.sha256) {
      throw new IntegrityError("SHA-256 fingerprint mismatch — the downloaded file does not match its original checksum.", {
        reason: "sha256_mismatch",
        source: "client",
      });
    }
    verified = true;
  }

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = rec.original_name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  return { verified };
}
