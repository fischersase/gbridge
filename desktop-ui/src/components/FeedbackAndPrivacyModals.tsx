import { useRef, useState } from "react";
import type { Messages } from "../i18n/messages";
import type {
  FeedbackAttachmentInput,
  FeedbackSubmitInput,
  FeedbackSubmitResult,
} from "../ipc/bridge";

const MAX_FEEDBACK_CHARS = 4000;
const MAX_ATTACHMENTS = 3;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;

interface FeedbackModalProps {
  msg: Messages;
  activeRoute: string;
  onSubmit: (input: FeedbackSubmitInput) => Promise<FeedbackSubmitResult>;
  onSuccess: (bannerMessage: string) => void;
  onClose: () => void;
}

export function FeedbackModal({
  msg,
  activeRoute,
  onSubmit,
  onSuccess,
  onClose,
}: FeedbackModalProps) {
  const [kind, setKind] = useState<"bug" | "idea" | "other">("bug");
  const [message, setMessage] = useState("");
  const [attachments, setAttachments] = useState<FeedbackAttachmentInput[]>([]);
  const [showDisclosure, setShowDisclosure] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [confirmReason, setConfirmReason] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const readFilesIntoAttachments = async (files: File[]) => {
    setErrorText(null);
    const allowedMimes = new Set(["image/png", "image/jpeg", "image/webp"]);
    const nextList = [...attachments];

    for (const file of files) {
      if (nextList.length >= MAX_ATTACHMENTS) {
        setErrorText(`Maximum ${MAX_ATTACHMENTS} screenshots per feedback submission.`);
        break;
      }
      if (!allowedMimes.has(file.type)) {
        setErrorText("Only PNG, JPEG, or WEBP images are supported.");
        continue;
      }
      if (file.size > MAX_ATTACHMENT_BYTES) {
        setErrorText(`${file.name || "Image"} exceeds the 5 MB limit.`);
        continue;
      }
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
        reader.onerror = () => reject(new Error("Could not read image file."));
        reader.readAsDataURL(file);
      });
      if (dataUrl) {
        nextList.push({
          filename: file.name || `screenshot-${nextList.length + 1}.png`,
          mimeType: file.type,
          dataBase64: dataUrl,
        });
      }
    }
    setAttachments(nextList);
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    const items = Array.from(e.clipboardData?.items ?? []);
    const imageFiles: File[] = [];
    for (const item of items) {
      if (item.kind === "file" && item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) {
          imageFiles.push(f);
        }
      }
    }
    if (imageFiles.length > 0) {
      e.preventDefault();
      void readFilesIntoAttachments(imageFiles);
    }
  };

  const triggerSubmit = async (forceSubmit: boolean) => {
    const trimmed = message.trim();
    if (!trimmed || trimmed.length > MAX_FEEDBACK_CHARS || submitting) {
      return;
    }
    setSubmitting(true);
    setErrorText(null);
    try {
      const res = await onSubmit({
        kind,
        message: trimmed,
        route: activeRoute,
        forceSubmit,
        attachments,
      });
      if (res.status === "needs_confirmation") {
        setConfirmReason(
          res.reason ?? "Your message looks unusual — send it to the engineering team anyway?",
        );
        return;
      }
      onSuccess(res.queued_offline ? msg.feedbackSuccessOfflineBanner : msg.feedbackSuccessBanner);
      onClose();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="pixel-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={msg.feedbackModalTitle}
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="pixel-modal-card">
        <div className="pixel-modal-header">
          <strong className="pixel-modal-title">💬 {msg.feedbackModalTitle}</strong>
          <button
            type="button"
            className="pixel-modal-close"
            aria-label={msg.cancelButton}
            onClick={onClose}
          >
            ✕
          </button>
        </div>

        <div className="pixel-feedback-kinds" role="radiogroup" aria-label="Feedback category">
          {(
            [
              ["bug", `🐞 ${msg.feedbackKindBug}`],
              ["idea", `💡 ${msg.feedbackKindIdea}`],
              ["other", `💬 ${msg.feedbackKindOther}`],
            ] as const
          ).map(([val, label]) => (
            <button
              key={val}
              type="button"
              role="radio"
              aria-checked={kind === val}
              className={`pixel-feedback-kind-pill ${kind === val ? "active" : ""}`}
              onClick={() => setKind(val)}
            >
              {label}
            </button>
          ))}
        </div>

        <textarea
          className="pixel-feedback-textarea"
          rows={4}
          maxLength={MAX_FEEDBACK_CHARS}
          placeholder={msg.feedbackPlaceholder}
          value={message}
          onPaste={handlePaste}
          onChange={(e) => {
            setMessage(e.target.value);
            if (confirmReason) {
              setConfirmReason(null);
            }
          }}
        />

        <div className="pixel-feedback-meta-row">
          <span className="pixel-feedback-hint">{msg.feedbackPasteHint}</span>
          <span className="pixel-feedback-counter">
            {message.length} / {MAX_FEEDBACK_CHARS}
          </span>
        </div>

        <div className="pixel-feedback-attach-row">
          <input
            ref={fileInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            multiple
            hidden
            onChange={(e) => {
              const files = Array.from(e.target.files ?? []);
              if (files.length > 0) {
                void readFilesIntoAttachments(files);
              }
              e.target.value = "";
            }}
          />
          {attachments.length < MAX_ATTACHMENTS && (
            <button
              type="button"
              className="pixel-secondary-btn pixel-feedback-attach-btn"
              onClick={() => fileInputRef.current?.click()}
            >
              {msg.feedbackScreenshotButton}
            </button>
          )}
          <button
            type="button"
            className="pixel-link-btn"
            onClick={() => setShowDisclosure((prev) => !prev)}
          >
            {showDisclosure ? "▾ " : "▸ "}
            {msg.feedbackDisclosureToggle}
          </button>
        </div>

        {attachments.length > 0 && (
          <div className="pixel-feedback-thumbs">
            {attachments.map((att, idx) => (
              <div key={`${att.filename}-${idx}`} className="pixel-feedback-thumb">
                <img src={att.dataBase64} alt={att.filename} />
                <button
                  type="button"
                  aria-label={`Remove ${att.filename}`}
                  onClick={() =>
                    setAttachments((prev) => prev.filter((_, itemIdx) => itemIdx !== idx))
                  }
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        )}

        {showDisclosure && (
          <div className="pixel-feedback-disclosure">{msg.feedbackDisclosureBody}</div>
        )}

        {errorText && <div className="pixel-error-toast">{errorText}</div>}

        {confirmReason && (
          <div className="pixel-feedback-confirm-box">
            <span>{confirmReason}</span>
            <button
              type="button"
              className="pixel-primary-btn"
              disabled={submitting}
              onClick={() => void triggerSubmit(true)}
            >
              {msg.feedbackForceSubmitButton}
            </button>
          </div>
        )}

        <div className="pixel-modal-actions">
          <button type="button" className="pixel-secondary-btn" onClick={onClose}>
            {msg.cancelButton}
          </button>
          <button
            type="button"
            className="pixel-primary-btn"
            disabled={submitting || message.trim().length === 0}
            onClick={() => void triggerSubmit(false)}
          >
            {submitting ? "…" : msg.feedbackSubmitButton}
          </button>
        </div>
      </div>
    </div>
  );
}

interface PrivacyLegalModalProps {
  msg: Messages;
  legalBaseUrl: string;
  onClose: () => void;
}

export function PrivacyLegalModal({ msg, legalBaseUrl, onClose }: PrivacyLegalModalProps) {
  const [tab, setTab] = useState<"privacy" | "terms" | "security">("privacy");

  return (
    <div
      className="pixel-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={msg.legalModalTitle}
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="pixel-modal-card pixel-legal-modal-card">
        <div className="pixel-modal-header">
          <strong className="pixel-modal-title">🛡️ {msg.legalModalTitle}</strong>
          <button
            type="button"
            className="pixel-modal-close"
            aria-label={msg.legalCloseButton}
            onClick={onClose}
          >
            ✕
          </button>
        </div>

        <div className="pixel-feedback-kinds" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "privacy"}
            className={`pixel-feedback-kind-pill ${tab === "privacy" ? "active" : ""}`}
            onClick={() => setTab("privacy")}
          >
            Privacy Policy
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "terms"}
            className={`pixel-feedback-kind-pill ${tab === "terms" ? "active" : ""}`}
            onClick={() => setTab("terms")}
          >
            Terms of Service
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "security"}
            className={`pixel-feedback-kind-pill ${tab === "security" ? "active" : ""}`}
            onClick={() => setTab("security")}
          >
            Security
          </button>
        </div>

        <div className="pixel-legal-scroll">
          {tab === "privacy" && (
            <>
              <h4>1. Zero-Cloud-Relay &amp; End-to-End Encryption</h4>
              <p>
                All 60 Hz app streams, clicks, Copy &amp; Paste items, synced screenshots, and
                Explorer drive operations travel strictly over your local network (LAN) directly
                between your phone and PC — end-to-end encrypted with{" "}
                <code>Ed25519 + X25519 + ChaCha20-Poly1305 / AES-256-GCM</code>. No external server
                ever sees your screen pixels, clipboard, typed text, or files.
              </p>
              <h4>2. Google Sign-In (OpenID Connect + PKCE)</h4>
              <p>
                Optional Google Sign-In requests only minimal scopes (
                <code>openid email profile</code>) to verify same-account device ownership locally
                via a key-bound cryptographic nonce. We never request access to Google Drive, Gmail,
                or Contacts.
              </p>
              <h4>3. Optional Diagnostics (Strict Opt-In · GDPR Art. 6(1)(a))</h4>
              <p>
                The &ldquo;Help improve gbridge&rdquo; checkbox is <strong>unchecked</strong> by
                default. Without your explicit opt-in, gbridge sends <strong>0 bytes</strong> of
                telemetry. When opted in, only pseudonymous feature counters and latency SLIs (time
                to first frame, click RTT, 60 Hz stability) are recorded under a random cohort ID —
                never app contents, clipboard, IPs, or account emails. You can disable diagnostics
                or erase all cohort data anytime in one click under <strong>GDPR Art. 17</strong>.
              </p>
              <h4>4. Voluntary In-App Feedback</h4>
              <p>
                Only when you actively click the Feedback button (💬) and press Send, your message,
                optional attached screenshots, and disclosed app version/OS metadata are transmitted
                encrypted to the engineering team. Full policy online:{" "}
                <code>{legalBaseUrl}/privacy</code>
              </p>
            </>
          )}

          {tab === "terms" && (
            <>
              <h4>1. Scope &amp; License</h4>
              <p>
                gbridge grants you a personal, revocable license to connect your own Android and
                Windows/Linux devices over encrypted local networking. Our cryptographic protocol
                specification is publicly documented in the Security Whitepaper; the client apps are
                open source under the MIT License.
              </p>
              <h4>2. Acceptable Use &amp; System Security Guardrails</h4>
              <p>
                You may only pair devices that you own or are authorized to operate. Sensitive
                Android system surfaces (Permission controllers, Package Installer, password fields,
                VPN/certificate prompts, and gbridge itself) are enforced against remote input at
                the OS layer.
              </p>
              <h4>3. Support &amp; Contact</h4>
              <p>
                Full Terms of Service and contact details online at{" "}
                <code>{legalBaseUrl}/terms</code> (or via the in-app 💬 Feedback button).
              </p>
            </>
          )}

          {tab === "security" && (
            <>
              <h4>Enterprise Security Architecture (v6.0.2)</h4>
              <p>
                • <strong>Mutual Auth &amp; PFS:</strong> Ed25519 device identities + ephemeral
                X25519 ECDH + HKDF-SHA256 + AEAD transport with automatic session re-keying.
              </p>
              <p>
                • <strong>Hardware Key Vaults:</strong> Android Keystore (AES-256-GCM with key-bound
                AAD) &amp; Windows DPAPI / OS Keyring.
              </p>
              <p>
                • <strong>System-UI Firewall:</strong> Android Accessibility strictly blocks remote
                gestures and keystrokes on Permission, Installer, VPN, and Password windows.
              </p>
              <p>
                • <strong>Memory-Safe Media Bounds:</strong> Magic-byte validation &amp; strict
                pixel caps prevent image decompression bombs. Full whitepaper:{" "}
                <code>{legalBaseUrl}/security</code>
              </p>
            </>
          )}
        </div>

        <div className="pixel-modal-actions">
          <button type="button" className="pixel-primary-btn" onClick={onClose}>
            {msg.legalCloseButton}
          </button>
        </div>
      </div>
    </div>
  );
}
