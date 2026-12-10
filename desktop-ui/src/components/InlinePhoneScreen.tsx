import {
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type WheelEvent as ReactWheelEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { Messages } from "../i18n/messages";
import type {
  DaemonBridge,
  InlineDisplayMode,
  ScreenTextBlockItem,
  StreamRuntimeState,
  StreamSessionInfo,
} from "../ipc/bridge";

export interface ContainRenderBox {
  offsetX: number;
  offsetY: number;
  renderW: number;
  renderH: number;
}

export function computeContainRenderBox(
  boxW: number,
  boxH: number,
  videoW: number,
  videoH: number,
): ContainRenderBox {
  const safeBoxW = Math.max(1, boxW);
  const safeBoxH = Math.max(1, boxH);
  const safeVidW = Math.max(1, videoW);
  const safeVidH = Math.max(1, videoH);
  const boxAspect = safeBoxW / safeBoxH;
  const videoAspect = safeVidW / safeVidH;
  if (boxAspect > videoAspect) {
    const renderW = safeBoxH * videoAspect;
    return {
      offsetX: (safeBoxW - renderW) * 0.5,
      offsetY: 0,
      renderW,
      renderH: safeBoxH,
    };
  }
  const renderH = safeBoxW / videoAspect;
  return {
    offsetX: 0,
    offsetY: (safeBoxH - renderH) * 0.5,
    renderW: safeBoxW,
    renderH,
  };
}

export interface ParsedVideoPacket {
  isConfig: boolean;
  isKeyframe: boolean;
  ptsUs: number;
  data: Uint8Array;
}

export interface ParsedVideoBatch {
  latestSeq: number;
  width: number;
  height: number;
  displayMode: InlineDisplayMode;
  packets: ParsedVideoPacket[];
}

export interface ParsedAudioBatch {
  latestSeq: number;
  sampleRate: number;
  channels: number;
  stateCode: number;
  pcmBytes: Uint8Array;
}

export interface FlattenedLensWord {
  flatIndex: number;
  blockId: number;
  text: string;
  rect: [number, number, number, number];
}

export function parseVideoPacketBatch(buffer: ArrayBuffer): ParsedVideoBatch | null {
  if (buffer.byteLength < 19) {
    return null;
  }
  const view = new DataView(buffer);
  const latestSeq = Number(view.getBigUint64(0, false));
  const width = view.getUint32(8, false);
  const height = view.getUint32(12, false);
  const displayMode: InlineDisplayMode =
    view.getUint8(16) === 1 ? "physical_mirror" : "virtual_app";
  const count = view.getUint16(17, false);

  const packets: ParsedVideoPacket[] = [];
  let offset = 19;
  for (let i = 0; i < count; i += 1) {
    if (offset + 13 > buffer.byteLength) {
      break;
    }
    const flags = view.getUint8(offset);
    const ptsUs = Number(view.getBigUint64(offset + 1, false));
    const len = view.getUint32(offset + 9, false);
    offset += 13;
    if (offset + len > buffer.byteLength) {
      break;
    }
    packets.push({
      isConfig: (flags & 0x01) !== 0,
      isKeyframe: (flags & 0x02) !== 0,
      ptsUs,
      data: new Uint8Array(buffer, offset, len),
    });
    offset += len;
  }

  return { latestSeq, width, height, displayMode, packets };
}

export function parseAudioPacketBatch(buffer: ArrayBuffer): ParsedAudioBatch | null {
  if (buffer.byteLength < 15) {
    return null;
  }
  const view = new DataView(buffer);
  const latestSeq = Number(view.getBigUint64(0, false));
  const sampleRate = view.getUint32(8, false) || 48000;
  const channels = Math.max(1, Math.min(2, view.getUint8(12) || 2));
  const stateCode = view.getUint8(13);
  const pcmBytes = new Uint8Array(buffer, 15, buffer.byteLength - 15);
  return { latestSeq, sampleRate, channels, stateCode, pcmBytes };
}

export function flattenScreenTextBlocks(blocks: ScreenTextBlockItem[]): FlattenedLensWord[] {
  const out: FlattenedLensWord[] = [];
  for (const block of blocks) {
    if (!Array.isArray(block.words)) continue;
    for (const word of block.words) {
      const clean = typeof word.w === "string" ? word.w.trim() : "";
      if (!clean || !Array.isArray(word.r) || word.r.length < 4) continue;
      const x0 = Math.max(0, Math.min(1, Number(word.r[0]) || 0));
      const y0 = Math.max(0, Math.min(1, Number(word.r[1]) || 0));
      const x1 = Math.max(x0 + 0.004, Math.min(1, Number(word.r[2]) || x0 + 0.02));
      const y1 = Math.max(y0 + 0.004, Math.min(1, Number(word.r[3]) || y0 + 0.02));
      out.push({
        flatIndex: out.length,
        blockId: block.id,
        text: clean,
        rect: [x0, y0, x1, y1],
      });
    }
  }
  return out;
}

export function joinSelectedLensWords(
  words: FlattenedLensWord[],
  startIdx: number,
  endIdx: number,
): string {
  if (words.length === 0) return "";
  const lo = Math.max(0, Math.min(startIdx, endIdx));
  const hi = Math.min(words.length - 1, Math.max(startIdx, endIdx));
  if (hi < lo) return "";
  let acc = "";
  let prev: FlattenedLensWord | null = null;
  for (let idx = lo; idx <= hi; idx += 1) {
    const cur = words[idx];
    if (!cur) continue;
    if (!prev) {
      acc = cur.text;
    } else {
      const prevMidY = (prev.rect[1] + prev.rect[3]) * 0.5;
      const prevH = Math.max(0.008, prev.rect[3] - prev.rect[1]);
      const curMidY = (cur.rect[1] + cur.rect[3]) * 0.5;
      const newBlockOrLine =
        cur.blockId !== prev.blockId || Math.abs(curMidY - prevMidY) > prevH * 0.72;
      acc += newBlockOrLine ? `\n${cur.text}` : ` ${cur.text}`;
    }
    prev = cur;
  }
  return acc.trim();
}

export function findClosestLensWordIndex(
  words: FlattenedLensWord[],
  nx: number,
  ny: number,
  maxDistance = 0.065,
): number {
  let bestIdx = -1;
  let bestDist = maxDistance;
  for (const w of words) {
    const [x0, y0, x1, y1] = w.rect;
    if (nx >= x0 && nx <= x1 && ny >= y0 && ny <= y1) {
      return w.flatIndex;
    }
    const dx = nx < x0 ? x0 - nx : nx > x1 ? nx - x1 : 0;
    const dy = ny < y0 ? y0 - ny : ny > y1 ? ny - y1 : 0;
    const dist = Math.hypot(dx, dy);
    if (dist <= bestDist) {
      bestDist = dist;
      bestIdx = w.flatIndex;
    }
  }
  return bestIdx;
}

function hexByte(val: number): string {
  return (val & 0xff).toString(16).padStart(2, "0");
}

export function extractAvcCodecFromAnnexB(annexB: Uint8Array): string {
  const len = annexB.length;
  let i = 0;
  while (i + 6 < len) {
    let startLen = 0;
    if (annexB[i] === 0 && annexB[i + 1] === 0 && annexB[i + 2] === 1) {
      startLen = 3;
    } else if (
      annexB[i] === 0 &&
      annexB[i + 1] === 0 &&
      annexB[i + 2] === 0 &&
      annexB[i + 3] === 1
    ) {
      startLen = 4;
    }
    if (startLen > 0) {
      const nalIdx = i + startLen;
      const nalType = (annexB[nalIdx] ?? 0) & 0x1f;
      if (nalType === 7 && nalIdx + 3 < len) {
        const profile = annexB[nalIdx + 1] ?? 0x64;
        const constraints = annexB[nalIdx + 2] ?? 0x00;
        const level = annexB[nalIdx + 3] ?? 0x2a;
        return `avc1.${hexByte(profile)}${hexByte(constraints)}${hexByte(level)}`;
      }
      i = nalIdx + 1;
    } else {
      i += 1;
    }
  }
  return "avc1.64002a";
}

export function isFrameSampleAllBlack(rgba: Uint8ClampedArray): boolean {
  if (rgba.length < 16) {
    return false;
  }
  const totalPixels = Math.floor(rgba.length / 4);
  let darkPixels = 0;
  let opaquePixels = 0;
  for (let idx = 0; idx < rgba.length; idx += 4) {
    const r = rgba[idx] ?? 0;
    const g = rgba[idx + 1] ?? 0;
    const b = rgba[idx + 2] ?? 0;
    const a = rgba[idx + 3] ?? 0;
    if (a > 16) {
      opaquePixels += 1;
      if (r <= 6 && g <= 6 && b <= 6) {
        darkPixels += 1;
      }
    }
  }
  if (opaquePixels < Math.floor(totalPixels * 0.5)) {
    return false;
  }
  return darkPixels / opaquePixels >= 0.985;
}

const KEY_TO_ANDROID_KEYCODE: Record<string, number> = {
  Enter: 66,
  Backspace: 67,
  Delete: 112,
  Tab: 61,
  ArrowUp: 19,
  ArrowDown: 20,
  ArrowLeft: 21,
  ArrowRight: 22,
  Home: 122,
  End: 123,
  PageUp: 92,
  PageDown: 93,
};

function computeAndroidMetaState(ev: ReactKeyboardEvent): number {
  let meta = 0;
  if (ev.shiftKey) meta |= 1;
  if (ev.altKey) meta |= 2;
  if (ev.ctrlKey) meta |= 0x1000;
  return meta;
}

type LensDragMode = "range" | "handle_start" | "handle_end" | null;

export interface InlinePhoneScreenProps {
  bridge: DaemonBridge;
  session: StreamSessionInfo;
  msg: Messages;
  textPickMode?: boolean;
  pcAudioEnabled?: boolean;
  pcMicListening?: boolean;
  isTrueFullscreen?: boolean;
  externalCopyNotice?: string | null;
  onExitTextPickMode?: () => void;
  onStopPcMic?: () => void;
  onToggleTrueFullscreen?: () => void;
  onStreamDimensionsObserved?: (width: number, height: number) => void;
  onAudioStateCode?: (stateCode: number) => void;
  onBackToLauncher: () => void;
  onPhoneTakeover?: () => void;
  onOrientationChange: (landscape: boolean) => void;
}

export function InlinePhoneScreen({
  bridge,
  session,
  msg,
  textPickMode = false,
  pcAudioEnabled = true,
  pcMicListening = false,
  isTrueFullscreen = false,
  externalCopyNotice = null,
  onExitTextPickMode,
  onStopPcMic,
  onToggleTrueFullscreen,
  onStreamDimensionsObserved,
  onAudioStateCode,
  onBackToLauncher,
  onPhoneTakeover,
  onOrientationChange,
}: InlinePhoneScreenProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const videoDimsRef = useRef<{ width: number; height: number }>({
    width: session.width && session.width > 0 ? session.width : 1080,
    height: session.height && session.height > 0 ? session.height : 2400,
  });
  const lastReportedDimsRef = useRef<string>("");
  const pointerDownRef = useRef(false);
  const pointerDownStartClientRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const pointerDownDevicePtRef = useRef<{ x: number; y: number; w: number; h: number } | null>(
    null,
  );
  const pointerDownTimeMsRef = useRef<number>(0);
  const longPressTimerRef = useRef<number | null>(null);
  const longPressFiredRef = useRef(false);
  const hoverDevicePtRef = useRef<{ x: number; y: number; w: number; h: number } | null>(null);
  const lastTappedDevicePtRef = useRef<{ x: number; y: number; w: number; h: number }>({
    x: 540,
    y: 1200,
    w: 1080,
    h: 2400,
  });
  const wheelAccumRef = useRef<{
    dx: number;
    dy: number;
    pt: { x: number; y: number; w: number; h: number } | null;
  }>({ dx: 0, dy: 0, pt: null });
  const wheelFlushTimerRef = useRef<number | null>(null);
  const wheelIdleResetTimerRef = useRef<number | null>(null);
  const lastScrollSentMsRef = useRef<number>(0);
  const lastWheelEventMsRef = useRef<number>(0);
  const decodedFrameCountRef = useRef(0);
  const lastLandscapeRef = useRef(false);

  const [hasFirstFrame, setHasFirstFrame] = useState(false);
  const [streamHintState, setStreamHintState] = useState<StreamRuntimeState>("streaming");
  const [streamInputReady, setStreamInputReady] = useState(true);
  const [copyFeedbackText, setCopyFeedbackText] = useState<string | null>(null);

  // Google Lens Visual Text Overlay state (active when toolbar button `textPickMode` is ON OR
  // when user double-clicks a word directly on the live app canvas)
  const [inlineLensActive, setInlineLensActive] = useState(false);
  const [lensBlocks, setLensBlocks] = useState<ScreenTextBlockItem[]>([]);
  const [selStartIdx, setSelStartIdx] = useState<number | null>(null);
  const [selEndIdx, setSelEndIdx] = useState<number | null>(null);
  const lensAnchorIdxRef = useRef<number | null>(null);
  const lensDragModeRef = useRef<LensDragMode>(null);

  const lensWords = useMemo(() => flattenScreenTextBlocks(lensBlocks), [lensBlocks]);
  const isLensOpen = textPickMode || inlineLensActive;
  const [fullscreenLensStyle, setFullscreenLensStyle] = useState<{
    left: string;
    top: string;
    width: string;
    height: string;
  } | null>(null);

  useEffect(() => {
    if (!isTrueFullscreen || !isLensOpen) {
      return undefined;
    }
    const syncLensBox = () => {
      const el = stageRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        setFullscreenLensStyle(null);
        return;
      }
      const box = computeContainRenderBox(
        rect.width,
        rect.height,
        videoDimsRef.current.width,
        videoDimsRef.current.height,
      );
      setFullscreenLensStyle({
        left: `${box.offsetX}px`,
        top: `${box.offsetY}px`,
        width: `${box.renderW}px`,
        height: `${box.renderH}px`,
      });
    };
    const raf = window.requestAnimationFrame(syncLensBox);
    window.addEventListener("resize", syncLensBox);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", syncLensBox);
    };
  }, [isLensOpen, isTrueFullscreen]);

  const selectedLensText = useMemo(() => {
    if (selStartIdx === null || selEndIdx === null) return "";
    return joinSelectedLensWords(lensWords, selStartIdx, selEndIdx);
  }, [lensWords, selEndIdx, selStartIdx]);

  const resumeWebAudioIfSuspended = useCallback(() => {
    const ctx = audioCtxRef.current;
    if (ctx && ctx.state === "suspended") {
      void ctx.resume().catch(() => {});
    }
  }, []);

  const reportExactStreamDimensions = useCallback(
    (fw: number, fh: number) => {
      if (fw < 120 || fh < 120) return;
      videoDimsRef.current = { width: fw, height: fh };
      const key = `${fw}x${fh}`;
      if (key !== lastReportedDimsRef.current) {
        lastReportedDimsRef.current = key;
        onStreamDimensionsObserved?.(fw, fh);
        if (typeof bridge.setStreamDimensions === "function") {
          void bridge.setStreamDimensions(fw, fh);
        }
      }
      const isLandscape = fw > fh;
      if (isLandscape !== lastLandscapeRef.current) {
        lastLandscapeRef.current = isLandscape;
        if (typeof bridge.setStreamDimensions !== "function") {
          onOrientationChange(isLandscape);
        }
      }
    },
    [bridge, onOrientationChange, onStreamDimensionsObserved],
  );

  useEffect(() => {
    if (session.width && session.height && session.width >= 120 && session.height >= 120) {
      reportExactStreamDimensions(session.width, session.height);
    }
  }, [reportExactStreamDimensions, session.height, session.width]);

  const observeInputDispatch = useCallback((promise: Promise<unknown>) => {
    void promise.catch((err: unknown) => {
      const text = err instanceof Error ? err.message : String(err);
      if (text.includes("INPUT_ACCESSIBILITY_NOT_READY")) {
        setStreamInputReady(false);
      }
    });
  }, []);

  const showTemporaryCopyFeedback = useCallback((text: string) => {
    setCopyFeedbackText(text);
    window.setTimeout(() => {
      setCopyFeedbackText((prev) => (prev === text ? null : prev));
    }, 1900);
  }, []);

  const visibleCopyNotice = copyFeedbackText ?? externalCopyNotice;

  const closeLensOverlay = useCallback(() => {
    setInlineLensActive(false);
    setSelStartIdx(null);
    setSelEndIdx(null);
    lensAnchorIdxRef.current = null;
    lensDragModeRef.current = null;
    onExitTextPickMode?.();
  }, [onExitTextPickMode]);

  const commitSelectedTextToClipboard = useCallback(
    async (rawText: string, closeAfter = true) => {
      const clean = rawText.trim();
      if (!clean) {
        showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
        return false;
      }
      let ok = false;
      if (typeof bridge.commitCopiedText === "function") {
        try {
          ok = await bridge.commitCopiedText(clean);
        } catch {
          ok = false;
        }
      } else if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(clean);
          ok = true;
        } catch {
          ok = false;
        }
      }
      if (ok) {
        showTemporaryCopyFeedback(msg.copyAppTextSuccessPill);
        if (closeAfter) {
          closeLensOverlay();
        }
      }
      return ok;
    },
    [
      bridge,
      closeLensOverlay,
      msg.copyAppTextEmptyPill,
      msg.copyAppTextSuccessPill,
      showTemporaryCopyFeedback,
    ],
  );

  const loadLensTextMap = useCallback(
    async (opts?: { targetNorm?: { nx: number; ny: number }; autoCopyWord?: boolean }) => {
      if (typeof bridge.getStreamTextMap !== "function") {
        if (opts?.targetNorm) {
          const vw = videoDimsRef.current.width;
          const vh = videoDimsRef.current.height;
          const extracted = await bridge.copyStreamTextAt(
            Math.round(opts.targetNorm.nx * (vw - 1)),
            Math.round(opts.targetNorm.ny * (vh - 1)),
            vw,
            vh,
            false,
          );
          if (extracted) {
            showTemporaryCopyFeedback(msg.copyAppTextSuccessPill);
          } else {
            showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
          }
        }
        return;
      }

      try {
        const res = await bridge.getStreamTextMap();
        const blocks = Array.isArray(res?.blocks) ? res.blocks : [];
        setLensBlocks(blocks);
        if (!opts?.targetNorm) {
          setSelStartIdx(null);
          setSelEndIdx(null);
        }
        const words = flattenScreenTextBlocks(blocks);
        if (words.length === 0) {
          if (opts?.targetNorm) {
            showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
          }
          return;
        }
        if (opts?.targetNorm) {
          const hitIdx = findClosestLensWordIndex(
            words,
            opts.targetNorm.nx,
            opts.targetNorm.ny,
            0.08,
          );
          if (hitIdx >= 0) {
            setInlineLensActive(true);
            setSelStartIdx(hitIdx);
            setSelEndIdx(hitIdx);
            lensAnchorIdxRef.current = hitIdx;
            const hitWord = words[hitIdx];
            if (opts.autoCopyWord && hitWord) {
              await commitSelectedTextToClipboard(hitWord.text, false);
            }
          } else {
            showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
          }
        }
      } catch {
        showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
      }
    },
    [
      bridge,
      commitSelectedTextToClipboard,
      msg.copyAppTextEmptyPill,
      msg.copyAppTextSuccessPill,
      showTemporaryCopyFeedback,
    ],
  );

  useEffect(() => {
    if (!textPickMode || typeof bridge.getStreamTextMap !== "function") {
      return undefined;
    }
    let cancelled = false;
    void bridge
      .getStreamTextMap()
      .then((res) => {
        if (cancelled) return;
        const blocks = Array.isArray(res?.blocks) ? res.blocks : [];
        setLensBlocks(blocks);
        setSelStartIdx(null);
        setSelEndIdx(null);
      })
      .catch(() => {
        // Keep empty word layer fallback on transient fetch error
      });
    return () => {
      cancelled = true;
    };
  }, [bridge, textPickMode]);

  const clearLongPressTimer = useCallback(() => {
    if (longPressTimerRef.current !== null) {
      window.clearTimeout(longPressTimerRef.current);
      longPressTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      clearLongPressTimer();
      if (wheelFlushTimerRef.current !== null) {
        window.clearTimeout(wheelFlushTimerRef.current);
      }
      if (wheelIdleResetTimerRef.current !== null) {
        window.clearTimeout(wheelIdleResetTimerRef.current);
      }
    };
  }, [clearLongPressTimer]);

  const triggerCopyAtPoint = useCallback(
    async (pt: { x: number; y: number; w: number; h: number }, cut = false) => {
      try {
        const extracted = await bridge.copyStreamTextAt(pt.x, pt.y, pt.w, pt.h, cut);
        if (extracted && extracted.length > 0) {
          showTemporaryCopyFeedback(msg.copyAppTextSuccessPill);
        } else {
          showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
        }
      } catch {
        showTemporaryCopyFeedback(msg.copyAppTextEmptyPill);
      }
    },
    [bridge, msg.copyAppTextEmptyPill, msg.copyAppTextSuccessPill, showTemporaryCopyFeedback],
  );

  const triggerCopyAtCurrentPointer = useCallback(
    async (cut = false) => {
      if (isLensOpen && selectedLensText) {
        await commitSelectedTextToClipboard(selectedLensText, true);
        return;
      }
      const pt = hoverDevicePtRef.current ?? lastTappedDevicePtRef.current;
      await triggerCopyAtPoint(pt, cut);
    },
    [commitSelectedTextToClipboard, isLensOpen, selectedLensText, triggerCopyAtPoint],
  );

  useEffect(() => {
    stageRef.current?.focus();
  }, [session.session_id]);

  // Poll live single-window state hints (`accessibility_required`, `phone_locked`, `secure_window`, `phone_multitasking`)
  useEffect(() => {
    let cancelled = false;
    const pollHint = async () => {
      try {
        const hint = await bridge.getStreamRuntimeHint();
        if (!cancelled) {
          setStreamHintState(hint.state);
          setStreamInputReady(hint.input_ready !== false);
        }
      } catch {
        // Ignore transient hint poll error
      }
    };
    void pollHint();
    const timer = window.setInterval(() => void pollHint(), 650);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [bridge, session.session_id]);

  // Low-latency 48 kHz 16-bit LE stereo PCM WebAudio playback over encrypted `LanBridgeV2`
  // Continues seamlessly even during `phone_multitasking` (e.g., YouTube Music on PC + Amazon on Phone)!
  useEffect(() => {
    if (!pcAudioEnabled || typeof bridge.pullAudioPackets !== "function") {
      if (audioCtxRef.current) {
        void audioCtxRef.current.close().catch(() => {});
        audioCtxRef.current = null;
      }
      return undefined;
    }

    let cancelled = false;
    let afterAudioSeq = 0;
    let nextPlayTime = 0;
    let lastReportedCode = -1;

    const ensureAudioContext = (sampleRate: number): AudioContext | null => {
      if (audioCtxRef.current && audioCtxRef.current.state !== "closed") {
        return audioCtxRef.current;
      }
      const Ctor =
        typeof window !== "undefined"
          ? window.AudioContext ||
            (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
          : undefined;
      if (!Ctor) return null;
      try {
        const ctx = new Ctor({ sampleRate, latencyHint: "interactive" });
        audioCtxRef.current = ctx;
        return ctx;
      } catch {
        return null;
      }
    };

    const runAudioLoop = async () => {
      while (!cancelled) {
        try {
          const rawBuf = await bridge.pullAudioPackets!(session.session_id, afterAudioSeq);
          if (cancelled) break;
          const batch = parseAudioPacketBatch(rawBuf);
          if (!batch) {
            await new Promise((r) => setTimeout(r, 40));
            continue;
          }
          if (batch.stateCode !== lastReportedCode) {
            lastReportedCode = batch.stateCode;
            onAudioStateCode?.(batch.stateCode);
          }
          if (batch.latestSeq > afterAudioSeq) {
            afterAudioSeq = batch.latestSeq;
          }
          const bytesPerFrame = batch.channels * 2;
          const frameCount = Math.floor(batch.pcmBytes.byteLength / bytesPerFrame);
          if (frameCount <= 0) {
            await new Promise((r) => setTimeout(r, 18));
            continue;
          }
          const ctx = ensureAudioContext(batch.sampleRate);
          if (!ctx) {
            await new Promise((r) => setTimeout(r, 120));
            continue;
          }
          if (ctx.state === "suspended") {
            void ctx.resume().catch(() => {});
          }
          const audioBuffer = ctx.createBuffer(batch.channels, frameCount, batch.sampleRate);
          const pcmView = new DataView(
            batch.pcmBytes.buffer,
            batch.pcmBytes.byteOffset,
            batch.pcmBytes.byteLength,
          );
          for (let ch = 0; ch < batch.channels; ch += 1) {
            const channelData = audioBuffer.getChannelData(ch);
            for (let i = 0; i < frameCount; i += 1) {
              const sample = pcmView.getInt16((i * batch.channels + ch) * 2, true);
              channelData[i] = sample / 32768;
            }
          }
          const now = ctx.currentTime;
          if (nextPlayTime < now + 0.008 || nextPlayTime > now + 0.24) {
            nextPlayTime = now + 0.024;
          }
          const src = ctx.createBufferSource();
          src.buffer = audioBuffer;
          src.connect(ctx.destination);
          src.start(nextPlayTime);
          nextPlayTime += audioBuffer.duration;
        } catch (err) {
          if (cancelled) break;
          const text = err instanceof Error ? err.message : String(err);
          if (text.includes("STREAM_ENDED")) {
            break;
          }
          await new Promise((r) => setTimeout(r, 140));
        }
      }
    };

    void runAudioLoop();

    return () => {
      cancelled = true;
      if (audioCtxRef.current) {
        void audioCtxRef.current.close().catch(() => {});
        audioCtxRef.current = null;
      }
    };
  }, [bridge, onAudioStateCode, pcAudioEnabled, session.session_id]);

  // Binary H.264 pull & WebCodecs GPU decoding loop over encrypted `LanBridgeV2`
  useEffect(() => {
    let cancelled = false;
    let afterSeq = 0;
    let spsPpsConfig: Uint8Array | null = null;
    let waitingForKeyframe = true;
    let decoder: VideoDecoder | null = null;

    const closeDecoder = () => {
      if (decoder) {
        try {
          if (decoder.state !== "closed") {
            decoder.close();
          }
        } catch {
          // Ignore decoder teardown error
        }
        decoder = null;
      }
    };

    const ensureDecoderConfigured = async (codec: string) => {
      if (typeof VideoDecoder === "undefined") {
        return;
      }
      closeDecoder();
      decoder = new VideoDecoder({
        output: (frame: VideoFrame) => {
          if (cancelled) {
            frame.close();
            return;
          }
          const canvas = canvasRef.current;
          if (canvas) {
            const fw = frame.displayWidth || frame.codedWidth;
            const fh = frame.displayHeight || frame.codedHeight;
            if (fw > 0 && fh > 0) {
              if (canvas.width !== fw || canvas.height !== fh) {
                canvas.width = fw;
                canvas.height = fh;
              }
              reportExactStreamDimensions(fw, fh);
            }
            const ctx = canvas.getContext("2d");
            if (ctx) {
              ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
            }
          }
          frame.close();
          decodedFrameCountRef.current += 1;
          if (decodedFrameCountRef.current === 1) {
            setHasFirstFrame(true);
          }
        },
        error: () => {
          waitingForKeyframe = true;
        },
      });

      const hwConfig: VideoDecoderConfig = {
        codec,
        optimizeForLatency: true,
        hardwareAcceleration: "prefer-hardware",
      };
      try {
        const sup = await VideoDecoder.isConfigSupported(hwConfig);
        if (cancelled || !decoder) return;
        if (sup.supported) {
          decoder.configure(hwConfig);
        } else {
          decoder.configure({ codec, optimizeForLatency: true });
        }
      } catch {
        if (!cancelled && decoder) {
          try {
            decoder.configure({ codec, optimizeForLatency: true });
          } catch {
            // Leave unconfigured if codec unsupported in headless test environment
          }
        }
      }
      waitingForKeyframe = true;
    };

    const runStreamLoop = async () => {
      while (!cancelled) {
        try {
          const rawBuf = await bridge.pullVideoPackets(session.session_id, afterSeq);
          if (cancelled) break;
          const batch = parseVideoPacketBatch(rawBuf);
          if (!batch) {
            await new Promise((r) => setTimeout(r, 40));
            continue;
          }

          if (batch.width > 0 && batch.height > 0) {
            reportExactStreamDimensions(batch.width, batch.height);
          }

          if (batch.latestSeq > afterSeq) {
            afterSeq = batch.latestSeq;
          }

          for (const pkt of batch.packets) {
            if (cancelled) break;
            if (pkt.isConfig) {
              spsPpsConfig = new Uint8Array(pkt.data);
              const codec = extractAvcCodecFromAnnexB(spsPpsConfig);
              await ensureDecoderConfigured(codec);
              continue;
            }

            if (!decoder || decoder.state !== "configured") {
              if (spsPpsConfig) {
                await ensureDecoderConfigured(extractAvcCodecFromAnnexB(spsPpsConfig));
              }
              if (!decoder || decoder.state !== "configured") {
                continue;
              }
            }

            if (pkt.isKeyframe) {
              let chunkBytes = pkt.data;
              if (spsPpsConfig) {
                const combined = new Uint8Array(spsPpsConfig.length + pkt.data.length);
                combined.set(spsPpsConfig, 0);
                combined.set(pkt.data, spsPpsConfig.length);
                chunkBytes = combined;
              }
              try {
                decoder.decode(
                  new EncodedVideoChunk({
                    type: "key",
                    timestamp: pkt.ptsUs,
                    data: chunkBytes,
                  }),
                );
                waitingForKeyframe = false;
              } catch {
                waitingForKeyframe = true;
              }
            } else if (!waitingForKeyframe) {
              try {
                decoder.decode(
                  new EncodedVideoChunk({
                    type: "delta",
                    timestamp: pkt.ptsUs,
                    data: pkt.data,
                  }),
                );
              } catch {
                waitingForKeyframe = true;
              }
            }
          }
        } catch (err) {
          if (cancelled) break;
          const text = err instanceof Error ? err.message : String(err);
          if (text.includes("PHONE_TAKEOVER")) {
            if (onPhoneTakeover) {
              onPhoneTakeover();
            } else {
              onBackToLauncher();
            }
            break;
          }
          if (text.includes("STREAM_ENDED")) {
            onBackToLauncher();
            break;
          }
          await new Promise((r) => setTimeout(r, 140));
        }
      }
    };

    void runStreamLoop();

    return () => {
      cancelled = true;
      closeDecoder();
    };
  }, [bridge, onBackToLauncher, onPhoneTakeover, reportExactStreamDimensions, session.session_id]);

  const mapClientToNormalized = useCallback(
    (clientX: number, clientY: number): { nx: number; ny: number } | null => {
      const el = canvasRef.current ?? stageRef.current;
      if (!el) return null;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 1 || rect.height <= 1) return null;
      let rawX: number;
      let rawY: number;
      if (isTrueFullscreen) {
        const fit = computeContainRenderBox(
          rect.width,
          rect.height,
          videoDimsRef.current.width,
          videoDimsRef.current.height,
        );
        rawX = (clientX - rect.left - fit.offsetX) / fit.renderW;
        rawY = (clientY - rect.top - fit.offsetY) / fit.renderH;
      } else {
        rawX = (clientX - rect.left) / rect.width;
        rawY = (clientY - rect.top) / rect.height;
      }
      if (rawX < -0.02 || rawX > 1.02 || rawY < -0.02 || rawY > 1.02) {
        return null;
      }
      return {
        nx: Math.max(0, Math.min(1, rawX)),
        ny: Math.max(0, Math.min(1, rawY)),
      };
    },
    [isTrueFullscreen],
  );

  const mapPointerToDevice = useCallback(
    (clientX: number, clientY: number): { x: number; y: number; w: number; h: number } | null => {
      const norm = mapClientToNormalized(clientX, clientY);
      if (!norm) return null;
      const vw = Math.max(1, Math.min(65535, Math.round(videoDimsRef.current.width)));
      const vh = Math.max(1, Math.min(65535, Math.round(videoDimsRef.current.height)));
      return {
        x: Math.round(norm.nx * (vw - 1)),
        y: Math.round(norm.ny * (vh - 1)),
        w: vw,
        h: vh,
      };
    },
    [mapClientToNormalized],
  );

  const handleCanvasDoubleClick = (ev: ReactMouseEvent<HTMLCanvasElement>) => {
    ev.preventDefault();
    clearLongPressTimer();
    pointerDownRef.current = false;
    pointerDownDevicePtRef.current = null;
    const norm = mapClientToNormalized(ev.clientX, ev.clientY);
    if (!norm) return;
    void loadLensTextMap({ targetNorm: norm, autoCopyWord: true });
  };

  const handleLensLayerPointerDown = (ev: ReactPointerEvent<HTMLDivElement>) => {
    stageRef.current?.focus();
    if (ev.button === 2) {
      ev.preventDefault();
      closeLensOverlay();
      return;
    }
    if (ev.button !== 0) return;
    const target = ev.target as HTMLElement | null;
    if (target?.closest(".lens-floating-toolbar")) {
      return;
    }
    ev.preventDefault();
    try {
      ev.currentTarget.setPointerCapture(ev.pointerId);
    } catch {
      // Synthetic test event without active pointerId
    }

    if (target?.classList.contains("start") && selEndIdx !== null && selStartIdx !== null) {
      lensDragModeRef.current = "handle_start";
      lensAnchorIdxRef.current = Math.max(selStartIdx, selEndIdx);
      return;
    }
    if (target?.classList.contains("end") && selEndIdx !== null && selStartIdx !== null) {
      lensDragModeRef.current = "handle_end";
      lensAnchorIdxRef.current = Math.min(selStartIdx, selEndIdx);
      return;
    }

    const wordAttr = target?.getAttribute("data-word-idx");
    let hitIdx = wordAttr !== null && wordAttr !== undefined ? Number(wordAttr) : -1;
    if (!Number.isInteger(hitIdx) || hitIdx < 0) {
      const norm = mapClientToNormalized(ev.clientX, ev.clientY);
      if (norm) {
        hitIdx = findClosestLensWordIndex(lensWords, norm.nx, norm.ny, 0.08);
      }
    }

    if (hitIdx >= 0 && hitIdx < lensWords.length) {
      lensDragModeRef.current = "range";
      lensAnchorIdxRef.current = hitIdx;
      setSelStartIdx(hitIdx);
      setSelEndIdx(hitIdx);
    } else if (lensWords.length === 0) {
      const pt = mapPointerToDevice(ev.clientX, ev.clientY);
      closeLensOverlay();
      if (pt) {
        void triggerCopyAtPoint(pt, false);
      }
    } else if (inlineLensActive && !textPickMode) {
      closeLensOverlay();
    }
  };

  const handleLensLayerPointerMove = (ev: ReactPointerEvent<HTMLDivElement>) => {
    if (!lensDragModeRef.current || lensAnchorIdxRef.current === null) return;
    const norm = mapClientToNormalized(ev.clientX, ev.clientY);
    if (!norm) return;
    const hitIdx = findClosestLensWordIndex(lensWords, norm.nx, norm.ny, 0.14);
    if (hitIdx < 0) return;
    const anchor = lensAnchorIdxRef.current;
    setSelStartIdx(Math.min(anchor, hitIdx));
    setSelEndIdx(Math.max(anchor, hitIdx));
  };

  const handleLensLayerPointerUp = (ev: ReactPointerEvent<HTMLDivElement>) => {
    lensDragModeRef.current = null;
    try {
      if (ev.currentTarget.hasPointerCapture(ev.pointerId)) {
        ev.currentTarget.releasePointerCapture(ev.pointerId);
      }
    } catch {
      // Ignore synthetic release error
    }
  };

  const handleSelectWholeLensBlock = () => {
    if (selStartIdx === null || lensWords.length === 0) return;
    const anchorWord = lensWords[selStartIdx];
    if (!anchorWord) return;
    const blockWords = lensWords.filter((w) => w.blockId === anchorWord.blockId);
    const first = blockWords[0];
    const last = blockWords[blockWords.length - 1];
    if (first && last) {
      setSelStartIdx(first.flatIndex);
      setSelEndIdx(last.flatIndex);
    }
  };

  const handlePointerDown = (ev: ReactPointerEvent<HTMLCanvasElement>) => {
    stageRef.current?.focus();
    resumeWebAudioIfSuspended();
    if (ev.button === 2) {
      ev.preventDefault();
      if (isLensOpen) {
        closeLensOverlay();
        return;
      }
      observeInputDispatch(bridge.sendStreamNav("back"));
      return;
    }
    if (ev.button !== 0) return;
    // Ignore spurious touchpad tap events emitted simultaneously during two-finger scrolling
    if (performance.now() - lastWheelEventMsRef.current < 115) {
      return;
    }
    const pt = mapPointerToDevice(ev.clientX, ev.clientY);
    if (!pt) return;
    hoverDevicePtRef.current = pt;
    lastTappedDevicePtRef.current = pt;

    pointerDownRef.current = true;
    longPressFiredRef.current = false;
    pointerDownStartClientRef.current = { x: ev.clientX, y: ev.clientY };
    pointerDownDevicePtRef.current = pt;
    pointerDownTimeMsRef.current = performance.now();
    clearLongPressTimer();
    try {
      ev.currentTarget.setPointerCapture(ev.pointerId);
    } catch {
      // Synthetic test events may not have an active pointerId
    }

    longPressTimerRef.current = window.setTimeout(() => {
      longPressTimerRef.current = null;
      if (pointerDownRef.current) {
        longPressFiredRef.current = true;
        const cur = lastTappedDevicePtRef.current;
        observeInputDispatch(bridge.sendStreamTouch(3, cur.x, cur.y, cur.w, cur.h, 1));
      }
    }, 520);
  };

  const handlePointerMove = (ev: ReactPointerEvent<HTMLCanvasElement>) => {
    const pt = mapPointerToDevice(ev.clientX, ev.clientY);
    if (pt) {
      hoverDevicePtRef.current = pt;
    }
    if (!pointerDownRef.current) return;
    if (pt) {
      lastTappedDevicePtRef.current = pt;
    }
    const dx = ev.clientX - pointerDownStartClientRef.current.x;
    const dy = ev.clientY - pointerDownStartClientRef.current.y;
    if (Math.hypot(dx, dy) > 16) {
      clearLongPressTimer();
    }
  };

  const handlePointerUp = (ev: ReactPointerEvent<HTMLCanvasElement>) => {
    clearLongPressTimer();
    if (!pointerDownRef.current) return;
    pointerDownRef.current = false;
    const downPt = pointerDownDevicePtRef.current;
    pointerDownDevicePtRef.current = null;
    const heldMs = Math.max(45, Math.round(performance.now() - pointerDownTimeMsRef.current));
    try {
      if (ev.currentTarget.hasPointerCapture(ev.pointerId)) {
        ev.currentTarget.releasePointerCapture(ev.pointerId);
      }
    } catch {
      // Ignore synthetic release error
    }
    if (performance.now() - lastWheelEventMsRef.current < 115) {
      return;
    }
    if (longPressFiredRef.current) {
      longPressFiredRef.current = false;
      return;
    }
    const upPt = mapPointerToDevice(ev.clientX, ev.clientY) ?? lastTappedDevicePtRef.current;
    lastTappedDevicePtRef.current = upPt;

    if (downPt) {
      const normDx = (upPt.x - downPt.x) / Math.max(1, upPt.w - 1);
      const normDy = (upPt.y - downPt.y) / Math.max(1, upPt.h - 1);
      if (Math.hypot(normDx, normDy) >= 0.042 && typeof bridge.sendStreamDrag === "function") {
        observeInputDispatch(
          bridge.sendStreamDrag(downPt.x, downPt.y, upPt.x, upPt.y, upPt.w, upPt.h, heldMs),
        );
        return;
      }
    }
    observeInputDispatch(bridge.sendStreamTouch(1, upPt.x, upPt.y, upPt.w, upPt.h, 0));
  };

  function flushCoalescedWheelScroll() {
    wheelFlushTimerRef.current = null;
    const acc = wheelAccumRef.current;
    const pt = acc.pt;
    if (!pt) {
      acc.dx = 0;
      acc.dy = 0;
      return;
    }
    if (Math.abs(acc.dx) < 22 && Math.abs(acc.dy) < 22) {
      return;
    }
    const now = performance.now();
    const sinceLast = now - lastScrollSentMsRef.current;
    if (sinceLast < 115) {
      wheelFlushTimerRef.current = window.setTimeout(
        flushCoalescedWheelScroll,
        Math.max(16, Math.ceil(115 - sinceLast)),
      );
      return;
    }
    const dx = acc.dx;
    const dy = acc.dy;
    acc.dx = 0;
    acc.dy = 0;
    lastScrollSentMsRef.current = now;

    const vscroll = Math.max(-3.6, Math.min(3.6, -dy / 105));
    const hscroll = Math.max(-3.6, Math.min(3.6, -dx / 105));
    if (Math.abs(vscroll) < 0.05 && Math.abs(hscroll) < 0.05) return;
    observeInputDispatch(bridge.sendStreamScroll(pt.x, pt.y, pt.w, pt.h, hscroll, vscroll));
  }

  const handleWheel = (ev: ReactWheelEvent<HTMLCanvasElement>) => {
    ev.preventDefault();
    const pt = mapPointerToDevice(ev.clientX, ev.clientY);
    if (!pt) return;

    lastWheelEventMsRef.current = performance.now();
    clearLongPressTimer();
    pointerDownRef.current = false;
    pointerDownDevicePtRef.current = null;

    const unitScale = ev.deltaMode === 1 ? 36 : ev.deltaMode === 2 ? 360 : 1;
    wheelAccumRef.current.dx += ev.deltaX * unitScale;
    wheelAccumRef.current.dy += ev.deltaY * unitScale;
    wheelAccumRef.current.pt = pt;

    if (wheelIdleResetTimerRef.current !== null) {
      window.clearTimeout(wheelIdleResetTimerRef.current);
    }
    wheelIdleResetTimerRef.current = window.setTimeout(() => {
      wheelAccumRef.current.dx = 0;
      wheelAccumRef.current.dy = 0;
      wheelIdleResetTimerRef.current = null;
    }, 160);

    if (wheelFlushTimerRef.current === null) {
      flushCoalescedWheelScroll();
    }
  };

  const handleKeyDown = (ev: ReactKeyboardEvent<HTMLDivElement>) => {
    resumeWebAudioIfSuspended();
    const isAltGraph =
      (typeof ev.getModifierState === "function" && ev.getModifierState("AltGraph")) ||
      (ev.ctrlKey && ev.altKey);

    if ((ev.ctrlKey || ev.metaKey) && !isAltGraph) {
      const lower = ev.key.toLowerCase();
      if (lower === "v") {
        ev.preventDefault();
        void bridge.sendStreamClipboardPaste();
        return;
      }
      if (lower === "c") {
        ev.preventDefault();
        void triggerCopyAtCurrentPointer(false);
        return;
      }
      if (lower === "x") {
        ev.preventDefault();
        void triggerCopyAtCurrentPointer(true);
        return;
      }
    }

    if (ev.key === "F11" || (ev.altKey && ev.key === "Enter" && !ev.ctrlKey && !ev.metaKey)) {
      ev.preventDefault();
      onToggleTrueFullscreen?.();
      return;
    }

    if (ev.key === "Escape") {
      ev.preventDefault();
      if (pcMicListening) {
        onStopPcMic?.();
        return;
      }
      if (isLensOpen) {
        closeLensOverlay();
        return;
      }
      if (isTrueFullscreen) {
        onToggleTrueFullscreen?.();
        return;
      }
      observeInputDispatch(bridge.sendStreamNav("back"));
      return;
    }

    if (isLensOpen) {
      return;
    }

    const mappedKeycode = KEY_TO_ANDROID_KEYCODE[ev.key];
    if (mappedKeycode !== undefined) {
      ev.preventDefault();
      const meta = computeAndroidMetaState(ev);
      observeInputDispatch(bridge.sendStreamKey(0, mappedKeycode, meta));
      observeInputDispatch(bridge.sendStreamKey(1, mappedKeycode, meta));
      return;
    }

    if (ev.key.length === 1 && (!ev.ctrlKey || isAltGraph) && !ev.metaKey) {
      ev.preventDefault();
      observeInputDispatch(bridge.sendStreamText(ev.key));
    }
  };

  const blockingHint =
    streamHintState === "accessibility_required"
      ? {
          title: msg.streamHintAccessibilityTitle,
          body: msg.streamHintAccessibilityBody,
        }
      : streamHintState === "phone_locked"
        ? {
            title: msg.streamHintLockedTitle,
            body: msg.streamHintLockedBody,
          }
        : streamHintState === "secure_window"
          ? {
              title: msg.streamHintSecureTitle,
              body: msg.streamHintSecureBody,
            }
          : !streamInputReady
            ? {
                title: msg.streamHintInputUnboundTitle,
                body: msg.streamHintInputUnboundBody,
              }
            : null;

  const selLo =
    selStartIdx !== null && selEndIdx !== null ? Math.min(selStartIdx, selEndIdx) : null;
  const selHi =
    selStartIdx !== null && selEndIdx !== null ? Math.max(selStartIdx, selEndIdx) : null;
  const firstSelectedWord = selLo !== null ? lensWords[selLo] : undefined;
  const lastSelectedWord = selHi !== null ? lensWords[selHi] : undefined;

  const toolbarPos = useMemo(() => {
    if (!firstSelectedWord || !lastSelectedWord) return null;
    const minY = Math.min(firstSelectedWord.rect[1], lastSelectedWord.rect[1]);
    const maxY = Math.max(firstSelectedWord.rect[3], lastSelectedWord.rect[3]);
    const midX = Math.max(
      0.24,
      Math.min(0.76, (firstSelectedWord.rect[0] + lastSelectedWord.rect[2]) * 0.5),
    );
    const placeBelow = minY < 0.16;
    const topPct = placeBelow ? Math.min(88, maxY * 100 + 4.5) : Math.max(6, minY * 100 - 11.5);
    return { leftPct: midX * 100, topPct };
  }, [firstSelectedWord, lastSelectedWord]);

  return (
    <section
      ref={stageRef}
      className="inline-stream-stage"
      tabIndex={0}
      aria-label={session.app_label}
      onKeyDown={handleKeyDown}
      onContextMenu={(e) => e.preventDefault()}
    >
      <canvas
        ref={canvasRef}
        width={1080}
        height={2400}
        className="inline-stream-canvas"
        onDoubleClick={handleCanvasDoubleClick}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
        onWheel={handleWheel}
      />

      {isLensOpen && (
        <div
          className="lens-text-layer"
          data-testid="lens-text-layer"
          style={isTrueFullscreen && fullscreenLensStyle ? fullscreenLensStyle : undefined}
          onPointerDown={handleLensLayerPointerDown}
          onPointerMove={handleLensLayerPointerMove}
          onPointerUp={handleLensLayerPointerUp}
          onPointerCancel={handleLensLayerPointerUp}
        >
          {textPickMode &&
            lensBlocks.map((blk) => {
              const [x0, y0, x1, y1] = blk.rect;
              return (
                <div
                  key={`blk-${blk.id}`}
                  className="lens-block-outline"
                  style={{
                    left: `${x0 * 100}%`,
                    top: `${y0 * 100}%`,
                    width: `${Math.max(1, (x1 - x0) * 100)}%`,
                    height: `${Math.max(1, (y1 - y0) * 100)}%`,
                  }}
                />
              );
            })}

          {lensWords.map((word) => {
            const [x0, y0, x1, y1] = word.rect;
            const isSelected =
              selLo !== null &&
              selHi !== null &&
              word.flatIndex >= selLo &&
              word.flatIndex <= selHi;
            return (
              <div
                key={`w-${word.flatIndex}`}
                data-word-idx={word.flatIndex}
                data-testid={`lens-word-${word.flatIndex}`}
                className={`lens-word-chip${isSelected ? " selected" : ""}`}
                title={word.text}
                style={{
                  left: `${x0 * 100}%`,
                  top: `${y0 * 100}%`,
                  width: `${Math.max(0.8, (x1 - x0) * 100)}%`,
                  height: `${Math.max(1.2, (y1 - y0) * 100)}%`,
                }}
                onDoubleClick={(ev) => {
                  ev.stopPropagation();
                  setSelStartIdx(word.flatIndex);
                  setSelEndIdx(word.flatIndex);
                  void commitSelectedTextToClipboard(word.text, false);
                }}
              />
            );
          })}

          {firstSelectedWord && lastSelectedWord && (
            <>
              <div
                className="lens-selection-handle start"
                data-testid="lens-handle-start"
                style={{
                  left: `${firstSelectedWord.rect[0] * 100}%`,
                  top: `${firstSelectedWord.rect[3] * 100}%`,
                }}
              />
              <div
                className="lens-selection-handle end"
                data-testid="lens-handle-end"
                style={{
                  left: `${lastSelectedWord.rect[2] * 100}%`,
                  top: `${lastSelectedWord.rect[3] * 100}%`,
                }}
              />
            </>
          )}

          {toolbarPos && selectedLensText && (
            <div
              className="lens-floating-toolbar"
              role="toolbar"
              aria-label={msg.copyAppTextButton}
              style={{
                left: `${toolbarPos.leftPct}%`,
                top: `${toolbarPos.topPct}%`,
              }}
            >
              <button
                type="button"
                className="lens-toolbar-btn primary"
                onClick={() => void commitSelectedTextToClipboard(selectedLensText, true)}
              >
                {msg.lensCopySelectionButton}
              </button>
              <button
                type="button"
                className="lens-toolbar-btn"
                onClick={handleSelectWholeLensBlock}
              >
                {msg.lensSelectBlockButton}
              </button>
              <button type="button" className="lens-toolbar-btn" onClick={closeLensOverlay}>
                {msg.lensDoneButton}
              </button>
            </div>
          )}
        </div>
      )}

      {isLensOpen && !selectedLensText && (
        <div
          className="stream-loading-pill"
          role="status"
          style={{
            top: "10px",
            bottom: "auto",
            zIndex: 15,
            pointerEvents: "auto",
            borderColor: "var(--gb-accent)",
          }}
        >
          <span>{msg.copyAppTextPickPromptPill}</span>
          <button
            type="button"
            aria-label={msg.cancelButton}
            onClick={closeLensOverlay}
            style={{
              border: "none",
              background: "transparent",
              color: "var(--gb-text)",
              cursor: "pointer",
              padding: "0 2px",
              fontWeight: 700,
              lineHeight: 1,
            }}
          >
            ✕
          </button>
        </div>
      )}

      {pcMicListening && (
        <div
          className="stream-loading-pill"
          role="status"
          style={{
            top: "10px",
            bottom: "auto",
            zIndex: 16,
            pointerEvents: "auto",
            borderColor: "#ff8a80",
          }}
        >
          <span>{msg.pcMicListeningPill}</span>
          <button
            type="button"
            aria-label={msg.cancelButton}
            onClick={() => onStopPcMic?.()}
            style={{
              border: "none",
              background: "transparent",
              color: "var(--gb-text)",
              cursor: "pointer",
              padding: "0 2px",
              fontWeight: 700,
              lineHeight: 1,
            }}
          >
            ✕
          </button>
        </div>
      )}

      {visibleCopyNotice && !pcMicListening && (
        <div
          className="stream-loading-pill"
          role="status"
          style={{
            top: isLensOpen && !selectedLensText ? "48px" : "10px",
            bottom: "auto",
            zIndex: 16,
            pointerEvents: "none",
          }}
        >
          <span>{visibleCopyNotice}</span>
        </div>
      )}

      {blockingHint ? (
        <div
          className="runtime-card"
          role="status"
          style={{
            position: "absolute",
            inset: "auto 16px 24px 16px",
            zIndex: 4,
            pointerEvents: "none",
          }}
        >
          <h2 className="runtime-card-title">{blockingHint.title}</h2>
          <p className="runtime-card-body" style={{ marginBottom: 0 }}>
            {blockingHint.body}
          </p>
        </div>
      ) : (
        !hasFirstFrame && (
          <div className="stream-loading-pill" role="status">
            <span className="stream-spinner" aria-hidden="true" />
            <span>{msg.streamConnectingLabel.replace("{app}", session.app_label)}</span>
          </div>
        )
      )}
    </section>
  );
}
