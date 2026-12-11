import { useEffect, useState } from "react";
import type { DaemonBridge, UpdateInfo, UpdateProgress } from "../ipc/bridge";

export interface UpdateModalProps {
  info: UpdateInfo;
  bridge: DaemonBridge;
  onLater: () => void;
  onSkip: (version: string) => void;
}

function fmtMb(bytes: number): string {
  return bytes > 0 ? `${(bytes / 1e6).toFixed(1)} MB` : "";
}

export function UpdateModal({ info, bridge, onLater, onSkip }: UpdateModalProps) {
  const [installing, setInstalling] = useState(false);
  const [progress, setProgress] = useState<UpdateProgress | null>(null);
  const [statusText, setStatusText] = useState<string>("");
  const [statusKind, setStatusKind] = useState<"idle" | "ok" | "bad">("idle");

  useEffect(() => {
    if (!installing || typeof bridge.getUpdateProgress !== "function") {
      return undefined;
    }
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const p = await bridge.getUpdateProgress!();
        if (cancelled) return;
        setProgress(p);
        if (p.stage === "verify") {
          setStatusText("Verifying SHA-256 signature…");
        } else if (p.stage === "launching") {
          setStatusKind("ok");
          setStatusText("Installer started — closing gbridge for update…");
        } else if (p.total > 0) {
          setStatusText(`Downloading… ${fmtMb(p.received)} of ${fmtMb(p.total)} (${p.percent}%)`);
        } else if (p.received > 0) {
          setStatusText(`Downloading… ${fmtMb(p.received)}`);
        }
      } catch {
        // Ignore transient progress poll error
      }
    }, 180);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [bridge, installing]);

  const canDirectInstall = info.platform === "win32" && Boolean(info.download_url);

  const handleInstallClick = async () => {
    if (!canDirectInstall) {
      if (typeof bridge.openExternalUrl === "function" && info.release_url) {
        await bridge.openExternalUrl(info.release_url);
      }
      onLater();
      return;
    }
    setInstalling(true);
    setStatusKind("idle");
    setStatusText("Starting download from GitHub Releases…");
    setProgress({
      active: true,
      stage: "download",
      received: 0,
      total: info.size_bytes,
      percent: 0,
      error: null,
    });
    try {
      const res = await bridge.installUpdate?.();
      if (!res || !res.ok) {
        setStatusKind("bad");
        setStatusText(res?.error || "Download failed.");
        setInstalling(false);
        return;
      }
      setStatusKind("ok");
      setProgress((prev) =>
        prev
          ? { ...prev, percent: 100, stage: "launching" }
          : {
              active: true,
              stage: "launching",
              received: info.size_bytes,
              total: info.size_bytes,
              percent: 100,
              error: null,
            },
      );
      setStatusText("Installer started — closing gbridge for update…");
    } catch (err) {
      setStatusKind("bad");
      setStatusText(err instanceof Error ? err.message : "Download failed.");
      setInstalling(false);
    }
  };

  return (
    <div
      className="gb-modal-backdrop"
      role="presentation"
      onClick={installing ? undefined : onLater}
    >
      <div
        className="gb-modal-card gb-update-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="gb-update-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="gb-update-head">
          <div className="gb-update-icon" aria-hidden="true">
            <svg width="26" height="26" viewBox="0 0 36 36" fill="none">
              <rect x="11" y="5" width="14" height="26" rx="4" fill="#eef2f9" />
              <rect x="12.4" y="6.5" width="11.2" height="23" rx="2.8" fill="var(--gb-accent)" />
              <circle cx="18" cy="8.5" r="0.95" fill="var(--gb-on-accent)" />
              <rect
                x="15.2"
                y="26.4"
                width="5.6"
                height="1.2"
                rx="0.6"
                fill="#ffffff"
                opacity="0.92"
              />
            </svg>
          </div>
          <div style={{ minWidth: 0 }}>
            <h2 id="gb-update-title" className="gb-update-title">
              New gbridge version available
            </h2>
            <div className="gb-update-ver">
              Installed: v{info.current_version} → New: <strong>v{info.latest_version}</strong>
              {info.size_bytes > 0 ? ` · ${fmtMb(info.size_bytes)}` : ""}
            </div>
          </div>
        </div>

        <div className="gb-update-notes">
          {info.notes || `gbridge v${info.latest_version} is ready to download on GitHub Releases.`}
        </div>

        {(installing || statusText) && (
          <div className="gb-update-progress-wrap">
            <div
              className={`gb-update-status${statusKind === "ok" ? " ok" : statusKind === "bad" ? " bad" : ""}`}
              role="status"
              aria-live="polite"
            >
              {statusText}
            </div>
            <div className="gb-update-bar">
              <i style={{ width: `${Math.max(0, Math.min(100, progress?.percent ?? 0))}%` }} />
            </div>
          </div>
        )}

        <div className="gb-update-actions">
          <button
            type="button"
            className="gb-update-btn ghost"
            disabled={installing}
            onClick={() => onSkip(info.latest_version)}
          >
            Skip version
          </button>
          <span style={{ flex: 1 }} />
          <button type="button" className="gb-update-btn" disabled={installing} onClick={onLater}>
            Later
          </button>
          <button
            type="button"
            className="gb-update-btn primary"
            disabled={installing}
            onClick={() => void handleInstallClick()}
          >
            {canDirectInstall ? "Download & install" : "Open release on GitHub"}
          </button>
        </div>
      </div>
    </div>
  );
}
