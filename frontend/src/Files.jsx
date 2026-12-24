import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as api from "./api.js";
import { fmtSize, fmtDate, timeAgo, fileKind, KINDS, ACTION_LABEL, ACTION_ICON, prettyDetail } from "./util.js";
import { Icon, Avatar, AvatarStack, Segments, Toggle, CopyButton, EmptyState, toast, askConfirm } from "./ui.jsx";

const STEPS = [
  ["Fingerprint", "SHA-256 in your browser"],
  ["Send", "Chunks, resumable"],
  ["Verify and encrypt", "AES-256-GCM"],
  ["Stored", "Sealed on the server"],
];
const segCount = (f) => Math.max(1, Math.ceil(f.size / 1048576));
const STAGE_INDEX = { queued: -1, hashing: 0, sending: 1, sealing: 2, done: 4 };

export default function Files({ me }) {
  const [files, setFiles] = useState([]);
  const [shares, setShares] = useState([]);
  const [transfers, setTransfers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState("new");
  const [view, setView] = useState(() => {
    try {
      return localStorage.getItem("fileview") || "list";
    } catch {
      return "list";
    }
  });
  const [uploads, setUploads] = useState([]);
  const [busy, setBusy] = useState({});
  const [openId, setOpenId] = useState(null);
  const [verified, setVerified] = useState(() => new Set());
  const [tampered, setTampered] = useState(() => ({}));
  const [integrityAlert, setIntegrityAlert] = useState(null);
  const [dragging, setDragging] = useState(false);
  const uploadStates = useRef({});
  const inputRef = useRef();
  const searchRef = useRef();
  const dragDepth = useRef(0);

  const reload = useCallback(async () => {
    try {
      const [f, s, t] = await Promise.all([api.listFiles(), api.listShares(), api.myTransfers()]);
      setFiles(f);
      setShares(s);
      setTransfers(t);
    } catch (e) {
      toast.err(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  useEffect(() => {
    const onKey = (e) => {
      const typing = /input|textarea|select/i.test(e.target.tagName);
      if (e.key === "/" && !typing) {
        e.preventDefault();
        searchRef.current && searchRef.current.focus();
      }
      if (e.key === "Escape" && !typing) setOpenId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function chooseView(v) {
    setView(v);
    try {
      localStorage.setItem("fileview", v);
    } catch {}
  }

  // ---------- uploads ----------
  function patchUpload(id, patch) {
    setUploads((list) => list.map((u) => (u.id === id ? { ...u, ...patch } : u)));
  }

  async function runUpload(item) {
    patchUpload(item.id, { failed: false, error: "", stage: item.stage === "queued" ? "hashing" : item.stage });
    try {
      await api.uploadFile(item.file, uploadStates.current[item.id], (p) =>
        patchUpload(item.id, { stage: p.stage, have: p.have, total: p.total, noHash: p.noHash })
      );
      toast.ok(`${item.file.name} is uploaded and encrypted`);
      delete uploadStates.current[item.id];
      reload();
      setTimeout(() => setUploads((l) => l.filter((u) => u.id !== item.id)), 5000);
    } catch (e) {
      patchUpload(item.id, { failed: true, error: e.message });
    }
  }

  function addFiles(fileList) {
    const items = [...fileList].map((file) => ({
      id: crypto.randomUUID ? crypto.randomUUID() : String(Math.random()),
      file,
      stage: "queued",
      have: [],
      total: 0,
      failed: false,
      error: "",
    }));
    items.forEach((it) => (uploadStates.current[it.id] = {}));
    setUploads((l) => [...l, ...items]);
    (async () => {
      for (const it of items) await runUpload(it);
    })();
  }

  async function cancelUpload(item) {
    const st = uploadStates.current[item.id];
    if (st && st.sessionId) await api.abortUpload(st.sessionId);
    delete uploadStates.current[item.id];
    setUploads((l) => l.filter((u) => u.id !== item.id));
  }

  // ---------- file actions ----------
  async function download(f) {
    setBusy((b) => ({ ...b, [f.id]: 0 }));
    try {
      const { verified: ok } = await api.downloadFile(f, (p) => setBusy((b) => ({ ...b, [f.id]: p })));
      if (ok) setVerified((s) => new Set(s).add(f.id));
      setTampered((prev) => {
        if (!prev[f.id]) return prev;
        const { [f.id]: _, ...rest } = prev;
        return rest;
      });
      toast.ok(ok ? `${f.original_name} downloaded. Fingerprint matches.` : `${f.original_name} downloaded. Not checked: your browser can only hash on HTTPS.`);
      reload();
    } catch (e) {
      if (e.code === "INTEGRITY_FAILED") {
        setTampered((prev) => ({
          ...prev,
          [f.id]: { reason: e.reason, segment: e.segment, source: e.source, message: e.message },
        }));
        setIntegrityAlert({ file: f, error: e });
        reload();
      } else {
        toast.err(e.message);
      }
    } finally {
      setBusy((b) => {
        const { [f.id]: _, ...rest } = b;
        return rest;
      });
    }
  }

  async function remove(f) {
    const ok = await askConfirm({
      title: `Delete "${f.original_name}"?`,
      body: "This can't be undone. The encrypted file is erased and everyone it was shared with loses access.",
      action: "Delete file",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteFile(f.id);
      setOpenId(null);
      toast.ok(`${f.original_name} deleted`);
      await reload();
    } catch (e) {
      toast.err(e.message);
    }
  }

  const sharesFor = (id) => shares.filter((s) => s.file_id === id);

  const counts = useMemo(
    () => ({
      all: files.length,
      mine: files.filter((f) => f.owner_id === me.id).length,
      shared: files.filter((f) => f.owner_id !== me.id).length,
    }),
    [files, me.id]
  );

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = files.filter(
      (f) =>
        (filter === "mine" ? f.owner_id === me.id : filter === "shared" ? f.owner_id !== me.id : true) &&
        (!q || f.original_name.toLowerCase().includes(q) || f.owner_username.toLowerCase().includes(q))
    );
    const by = {
      new: (a, b) => b.created_at.localeCompare(a.created_at),
      old: (a, b) => a.created_at.localeCompare(b.created_at),
      name: (a, b) => a.original_name.localeCompare(b.original_name),
      size: (a, b) => b.size - a.size,
    }[sort];
    return [...list].sort(by);
  }, [files, filter, query, sort, me.id]);

  const open = files.find((f) => f.id === openId);

  function rowActions(f) {
    const mine = f.owner_id === me.id;
    const st = busy[f.id];
    if (typeof st === "number")
      return <span className="dl-progress" aria-label="Downloading"><i style={{ width: `${Math.round(st * 100)}%` }} /><b>{Math.round(st * 100)}%</b></span>;
    return (
      <>
        <button className="btn icon-btn download-icon" title="Download" aria-label={`Download ${f.original_name}`} onClick={(e) => { e.stopPropagation(); download(f); }}><Icon name="download" size={20} /></button>
        {mine && <button className="btn icon-btn share-icon" title="Share" aria-label={`Share ${f.original_name}`} onClick={(e) => { e.stopPropagation(); setOpenId(f.id); }}><Icon name="share" size={20} /></button>}
        {mine && <button className="btn icon-btn danger-icon" title="Delete" aria-label={`Delete ${f.original_name}`} onClick={(e) => { e.stopPropagation(); remove(f); }}><Icon name="trash" size={20} /></button>}
      </>
    );
  }

  return (
    <div
      className="page"
      onDragEnter={(e) => { if ([...e.dataTransfer.types].includes("Files")) { dragDepth.current++; setDragging(true); } }}
      onDragLeave={() => { dragDepth.current = Math.max(0, dragDepth.current - 1); if (!dragDepth.current) setDragging(false); }}
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => { e.preventDefault(); dragDepth.current = 0; setDragging(false); if (e.dataTransfer.files.length) addFiles(e.dataTransfer.files); }}
    >
      {dragging && (
        <div className="dropveil" aria-hidden="true">
          <div><Icon name="upload" size={30} /><strong>Drop to upload</strong><span>Files are encrypted as soon as they arrive</span></div>
        </div>
      )}

      <header className="page-head">
        <div>
          <h1>Files</h1>
          <p>Upload, share and download. Everything is encrypted on the server.</p>
        </div>
        <button className="btn primary" onClick={() => inputRef.current.click()}><Icon name="upload" size={16} />Upload files</button>
        <input ref={inputRef} type="file" multiple hidden onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
      </header>

      {uploads.length > 0 && (
        <div className="uploads">
          {uploads.map((u) => (
            <UploadItem key={u.id} u={u} onResume={() => runUpload(u)} onCancel={() => cancelUpload(u)} />
          ))}
        </div>
      )}

      <div className="toolbar">
        <div className="search">
          <Icon name="search" size={16} />
          <input ref={searchRef} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search by file or owner" aria-label="Search files" onKeyDown={(e) => e.key === "Escape" && (setQuery(""), e.target.blur())} />
          <kbd>/</kbd>
        </div>
        <div className="segctl" role="tablist" aria-label="Filter">
          {[["all", "All"], ["mine", "Mine"], ["shared", "Shared with me"]].map(([k, label]) => (
            <button key={k} role="tab" aria-selected={filter === k} className={filter === k ? "active" : ""} onClick={() => setFilter(k)}>
              {label}<em>{counts[k]}</em>
            </button>
          ))}
        </div>
        <select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort files">
          <option value="new">Newest first</option>
          <option value="old">Oldest first</option>
          <option value="name">Name</option>
          <option value="size">Largest first</option>
        </select>
        <div className="segctl icons" aria-label="Layout">
          <button className={view === "list" ? "active" : ""} onClick={() => chooseView("list")} aria-label="List view" title="List view"><Icon name="list" size={16} /></button>
          <button className={view === "grid" ? "active" : ""} onClick={() => chooseView("grid")} aria-label="Grid view" title="Grid view"><Icon name="grid" size={16} /></button>
        </div>
      </div>

      {loading ? (
        <div className="panel list">{[0, 1, 2, 3].map((i) => <div key={i} className="skel" style={{ height: 52, margin: 8 }} />)}</div>
      ) : visible.length === 0 ? (
        <div className="panel">
          {files.length === 0 ? (
            <EmptyState icon="upload" title="No files yet" text="Drop files anywhere on this page, or choose them from your computer." action={<button className="btn primary small" onClick={() => inputRef.current.click()}>Choose files</button>} />
          ) : (
            <EmptyState icon="search" title="Nothing matches" text="Try a different search or switch the filter back to All." action={<button className="btn small" onClick={() => { setQuery(""); setFilter("all"); }}>Clear filters</button>} />
          )}
        </div>
      ) : view === "list" ? (
        <div className="panel list" role="list">
          <div className="list-head" aria-hidden="true"><span>Name</span><span>Size</span><span>Owner</span><span>Added</span><span>Shared with</span><span /></div>
          {visible.map((f) => {
            const k = KINDS[fileKind(f.original_name)];
            const mine = f.owner_id === me.id;
            const bad = !!tampered[f.id];
            return (
              <div key={f.id} role="listitem" className={`${openId === f.id ? "frow open" : "frow"}${bad ? " tampered" : ""}`} tabIndex={0} onClick={() => setOpenId(f.id)} onKeyDown={(e) => e.key === "Enter" && setOpenId(f.id)}>
                <span className="fname"><span className="ficon" style={{ "--c": bad ? "var(--danger)" : k.color }}><Icon name={bad ? "alert" : k.icon} size={18} /></span><span className="ftext"><span className="ftitle"><b>{f.original_name}</b>{bad && <span className="pill bad">Tampered</span>}</span><small>{k.label.replace(/s$/, "")} · {segCount(f)} {segCount(f) === 1 ? "segment" : "segments"}</small></span></span>
                <span className="muted">{fmtSize(f.size)}</span>
                <span className="owner"><Avatar name={f.owner_username} size={22} />{mine ? "you" : f.owner_username}</span>
                <span className="muted" title={fmtDate(f.created_at)}>{timeAgo(f.created_at)}</span>
                <span>{mine ? <AvatarStack names={sharesFor(f.id).map((s) => s.shared_with_username)} /> : <span className="muted small-text">Shared with you</span>}</span>
                <span className="ractions">{rowActions(f)}</span>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="fgrid">
          {visible.map((f) => {
            const k = KINDS[fileKind(f.original_name)];
            const mine = f.owner_id === me.id;
            const bad = !!tampered[f.id];
            return (
              <div key={f.id} className={bad ? "fcard tampered" : "fcard"} style={{ "--c": bad ? "var(--danger)" : k.color }} tabIndex={0} onClick={() => setOpenId(f.id)} onKeyDown={(e) => e.key === "Enter" && setOpenId(f.id)}>
                <span className="ficon big"><Icon name={bad ? "alert" : k.icon} size={26} /></span>
                <b title={f.original_name}>{f.original_name}</b>
                <span className="muted small-text">{fmtSize(f.size)} · {timeAgo(f.created_at)}{bad && <span className="pill bad">Tampered</span>}</span>
                <div className="fcard-foot">
                  {mine ? <AvatarStack names={sharesFor(f.id).map((s) => s.shared_with_username)} /> : <span className="owner"><Avatar name={f.owner_username} size={22} />{f.owner_username}</span>}
                  <span className="ractions">{rowActions(f)}</span>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {open && (
        <Drawer
          key={open.id}
          file={open}
          me={me}
          shares={sharesFor(open.id)}
          transfers={transfers.filter((t) => t.file_id === open.id)}
          progress={busy[open.id]}
          verified={verified.has(open.id)}
          tamperError={tampered[open.id]}
          onClose={() => setOpenId(null)}
          onDownload={() => download(open)}
          onDelete={() => remove(open)}
          onChanged={reload}
        />
      )}

      {integrityAlert && (
        <TamperDialog
          alert={integrityAlert}
          me={me}
          onClose={() => setIntegrityAlert(null)}
          onInspect={(f) => {
            setIntegrityAlert(null);
            setOpenId(f.id);
          }}
        />
      )}
    </div>
  );
}

// ---------- upload pipeline ----------
function UploadItem({ u, onResume, onCancel }) {
  const idx = STAGE_INDEX[u.stage];
  const have = new Set(u.have);
  const cells = Math.min(u.total, 60);
  const pct = u.total ? Math.round((have.size / u.total) * 100) : 0;
  return (
    <div className={u.failed ? "upload failed" : "upload"}>
      <div className="upload-bar" style={{ width: u.stage === "done" ? "100%" : `${Math.max(idx >= 1 ? pct * 0.8 : 0, 0)}%` }} aria-hidden="true" />
      <div className="upload-top">
        <b>{u.file.name}</b>
        <span className="muted">{fmtSize(u.file.size)}</span>
        {u.stage === "sending" && !u.failed && <span className="muted">{pct}%</span>}
        <span className="grow" />
        {u.failed && (
          <>
            <button className="btn small" onClick={onResume}>Resume</button>
            <button className="btn small ghost" onClick={onCancel}>Cancel</button>
          </>
        )}
        {!u.failed && u.stage !== "done" && <button className="btn small ghost" onClick={onCancel}>Cancel</button>}
        {u.stage === "done" && <span className="pill ok">Stored</span>}
      </div>
      <ol className="steps">
        {STEPS.map(([name, sub], i) => {
          const state = i < idx ? "done" : i === idx ? (u.failed ? "bad" : "active") : "wait";
          const note = i === 0 && u.noHash && i < idx ? "Skipped on HTTP" : sub;
          return (
            <li key={name} className={state}>
              <span className="step-dot">{state === "done" ? <Icon name="check" size={12} /> : state === "bad" ? <Icon name="x" size={12} /> : null}</span>
              <div><b>{name}</b><span>{note}</span></div>
            </li>
          );
        })}
      </ol>
      {u.total > 0 && idx >= 1 && (
        <div className="chunks" aria-label={`${have.size} of ${u.total} chunks received`}>
          {Array.from({ length: cells }, (_, i) => (
            <i key={i} className={u.stage === "done" || (u.total <= 60 ? have.has(i) : i / cells < have.size / u.total) ? "on" : ""} />
          ))}
          {u.total > 60 && <span className="muted small-text">{u.total} chunks</span>}
        </div>
      )}
      {u.error && (
        <div className="form-error" role="alert">
          <Icon name="alert" size={16} />
          <span>
            {have.size > 0 && u.total > 0
              ? `Upload paused — ${u.error} ${have.size} of ${u.total} chunks saved. Click Resume to continue.`
              : `${u.error} Click Resume to try again.`}
          </span>
        </div>
      )}
    </div>
  );
}

// ---------- file detail drawer ----------
function describeIntegrityReason(err, totalSegments) {
  if (!err) return "";
  const segLabel = typeof err.segment === "number" ? `segment ${err.segment + 1} of ${totalSegments}` : null;
  switch (err.reason) {
    case "auth_failed":
      return segLabel
        ? `AES-256-GCM authentication tag failed on ${segLabel}`
        : "AES-256-GCM authentication tag failed";
    case "bad_header":
      return "Encrypted file header is invalid or modified";
    case "corrupt_header":
      return segLabel ? `Corrupted segment header at ${segLabel}` : "Corrupted segment header";
    case "truncated":
      return segLabel ? `Encrypted file was truncated at ${segLabel}` : "File was truncated or incomplete";
    case "size_mismatch":
      return "Decrypted file size does not match the recorded size";
    case "sha256_mismatch":
      return "SHA-256 fingerprint does not match the original upload";
    default:
      return err.message || "Cryptographic integrity check failed";
  }
}

function TamperDialog({ alert, me, onClose, onInspect }) {
  const { file, error } = alert;
  const mine = file.owner_id === me.id;
  const totalSegs = segCount(file);
  const checkDetail = describeIntegrityReason(error, totalSegs);

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="scrim center-scrim" onClick={onClose}>
      <div className="dialog tamper-dialog" role="alertdialog" aria-labelledby="tamper-title" aria-describedby="tamper-desc" onClick={(e) => e.stopPropagation()}>
        <span className="dialog-icon danger"><Icon name="alert" size={22} /></span>
        <h3 id="tamper-title">Download blocked - file tampering detected</h3>
        <p id="tamper-desc" className="muted">
          <strong>{file.original_name}</strong> failed cryptographic integrity verification. The stored file appears to have been modified or corrupted, so SecureShare blocked the download and saved nothing to your device.
        </p>
        <div className="tamper-details">
          <div className="tamper-row">
            <span className="muted small-text">Failed check</span>
            <strong>{checkDetail}</strong>
          </div>
          <div className="tamper-row">
            <span className="muted small-text">Protection</span>
            <span>No tampered data was downloaded · Event logged to Activity</span>
          </div>
        </div>
        <p className="muted small-text">
          {mine
            ? "Recommended: delete this damaged copy and re-upload the original file."
            : `Recommended: ask ${file.owner_username} to re-upload an intact copy, or report this to an administrator.`}
        </p>
        <div className="dialog-actions">
          <button className="btn ghost" onClick={() => onInspect(file)}>View file details</button>
          <button className="btn danger-solid" autoFocus onClick={onClose}>Understood</button>
        </div>
      </div>
    </div>
  );
}

function Drawer({ file, me, shares, transfers, progress, verified, tamperError, onClose, onDownload, onDelete, onChanged }) {
  const mine = file.owner_id === me.id;
  const k = KINDS[fileKind(file.original_name)];
  const [username, setUsername] = useState("");
  const [canDownload, setCanDownload] = useState(true);
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const segs = Math.max(1, Math.ceil(file.size / 1048576));
  const downloading = typeof progress === "number";

  useEffect(() => {
    const root = document.documentElement;
    root.classList.add("drawer-open");
    return () => root.classList.remove("drawer-open");
  }, []);

  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  async function add(e) {
    e.preventDefault();
    setError("");
    setWorking(true);
    try {
      await api.createShare(file.id, username.trim(), canDownload);
      toast.ok(`Shared with ${username.trim().toLowerCase()}`);
      setUsername("");
      await onChanged();
    } catch (err) {
      setError(err.message);
    } finally {
      setWorking(false);
    }
  }

  async function revoke(s) {
    setError("");
    try {
      await api.revokeShare(s.id);
      toast.ok(`${s.shared_with_username} can no longer open this file`);
      await onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label={`Details for ${file.original_name}`}>
        <div className="drawer-head">
          <span className="ficon big" style={{ "--c": k.color }}><Icon name={k.icon} size={26} /></span>
          <div>
            <h2>{file.original_name}</h2>
            <span className="muted">{fmtSize(file.size)} · added {timeAgo(file.created_at)} by {mine ? "you" : file.owner_username}</span>
          </div>
          <button className="btn icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>

        <div className="drawer-actions">
          <button className="btn primary" onClick={onDownload} disabled={downloading}>
            <Icon name="download" size={16} />{downloading ? `Downloading ${Math.round(progress * 100)}%` : "Download"}
          </button>
          {mine && <button className="btn danger" onClick={onDelete}><Icon name="trash" size={16} />Delete</button>}
        </div>

        <section className="dsec">
          <h3>How it's protected</h3>
          <Segments count={segs} max={36} />
          <p className="muted small-text">
            Stored as {segs} {segs === 1 ? "segment" : "segments"}, each encrypted with AES-256-GCM and its own nonce. The last one carries a stop flag, so a file cut short or reordered fails to open.
          </p>
          <div className="hashbox">
            <div><span className="muted small-text">SHA-256 fingerprint</span><code>{file.sha256}</code></div>
            <CopyButton text={file.sha256} />
          </div>
          {tamperError && (
            <div className="form-error" role="alert" style={{ margin: 0 }}>
              <Icon name="alert" size={16} />
              <span>
                <strong>Integrity check failed:</strong> {describeIntegrityReason(tamperError, segs)}. Download was blocked to protect your device.
              </span>
            </div>
          )}
          {verified && !tamperError && <div className="pill ok wide-pill"><Icon name="shield" size={14} />Checked in this browser: the download matches this fingerprint</div>}
        </section>

        <section className="dsec">
          <h3>Who can open it</h3>
          <ul className="access">
            <li><Avatar name={file.owner_username} size={28} /><span>{mine ? "You" : file.owner_username}</span><span className="pill">Owner</span></li>
            {!mine && <li><Avatar name={me.username} size={28} /><span>You</span><span className="pill">Shared with you</span></li>}
            {shares.map((s) => (
              <li key={s.id}>
                <Avatar name={s.shared_with_username} size={28} />
                <span>{s.shared_with_username}</span>
                <span className={s.can_download ? "pill" : "pill warn"}>{s.can_download ? "Can download" : "Can't download"}</span>
                <button className="btn small ghost danger-text" onClick={() => revoke(s)}>Revoke</button>
              </li>
            ))}
          </ul>
          {mine && (
            <form className="share-form" onSubmit={add}>
              <div className="share-row">
                <input placeholder="Username to share with" value={username} onChange={(e) => setUsername(e.target.value)} required aria-label="Username to share with" />
                <button className="btn primary" disabled={working}>Share</button>
              </div>
              <label className="check-row"><Toggle on={canDownload} onChange={setCanDownload} label="Allow download" />Allow them to download</label>
            </form>
          )}
          {error && <div className="form-error" role="alert"><Icon name="alert" size={16} />{error}</div>}
        </section>

        <section className="dsec">
          <h3>Your activity on this file</h3>
          {transfers.length === 0 ? (
            <p className="muted small-text">Nothing yet.</p>
          ) : (
            <ul className="mini-tl">
              {transfers.slice(0, 8).map((t) => (
                <li key={t.id} className={t.status === "success" ? "" : "failed"}>
                  <span className="tl-icon"><Icon name={ACTION_ICON[t.action] || "activity"} size={14} /></span>
                  <span>{ACTION_LABEL[t.action] || t.action}{t.detail && <em> {prettyDetail(t.detail)}</em>}</span>
                  <span className="muted small-text">{timeAgo(t.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </aside>
    </>
  );
}
