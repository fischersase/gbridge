import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import {
  computeContainRenderBox,
  extractAvcCodecFromAnnexB,
  flattenScreenTextBlocks,
  isFrameSampleAllBlack,
  joinSelectedLensWords,
  parseAudioPacketBatch,
  parseVideoPacketBatch,
} from "./components/InlinePhoneScreen";
import { createDefaultDaemonBridge } from "./ipc/bridge";

afterEach(() => {
  cleanup();
});

describe("gbridge v5.0.0 Zero-Click Single-Window Phone App Frame & 1-Click Google Login", () => {
  it("shows ONLY the single 'Mit Google anmelden' CTA on the Welcome screen with zero Client-ID fields and zero competing phone buttons", async () => {
    const bridge = createDefaultDaemonBridge();
    const signInSpy = vi.spyOn(bridge, "signInWithGoogle");
    render(<App initialLocale="de" bridge={bridge} />);

    expect(await screen.findByRole("heading", { name: "Mit Google anmelden" })).toBeTruthy();
    const googleBtn = screen.getByRole("button", { name: "Mit Google anmelden" });
    expect(googleBtn).toBeTruthy();

    // No Client-ID / Client-Secret boxes and no competing "Mit Google Pixel 10 Pro koppeln" button upfront
    expect(screen.queryByPlaceholderText(/Client-ID/)).toBeNull();
    expect(screen.queryByText(/OAuth-Client/)).toBeNull();
    expect(screen.queryByRole("button", { name: /Google Pixel 10 Pro koppeln/ })).toBeNull();

    fireEvent.click(googleBtn);
    await waitFor(() => {
      expect(signInSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();
    expect(await screen.findByText("Chess.com")).toBeTruthy();
  });

  it("reveals manual Wi-Fi phone discovery ONLY when the user explicitly clicks 'Ohne Google-Konto im WLAN suchen'", async () => {
    const bridge = createDefaultDaemonBridge();
    render(<App initialLocale="de" bridge={bridge} />);

    expect(await screen.findByRole("button", { name: "Mit Google anmelden" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mit Google Pixel 10 Pro koppeln" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Ohne Google-Konto im WLAN suchen" }));

    const connectBtn = await screen.findByRole("button", {
      name: "Mit Google Pixel 10 Pro koppeln",
    });
    fireEvent.click(connectBtn);

    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();
    expect(await screen.findByText("Spotify")).toBeTruthy();
  });

  it("opens clicked phone apps (Chess.com) immediately with 0 phone taps and 0 VM downloads, and stops capture immediately on Back", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const launchSpy = vi.spyOn(base, "launchApp");
    const stopSpy = vi.spyOn(base, "stopInlineStream");
    const navSpy = vi.spyOn(base, "sendStreamNav");
    const pasteSpy = vi.spyOn(base, "sendStreamClipboardPaste");

    render(<App initialLocale="de" bridge={base} />);

    const searchInput = await screen.findByPlaceholderText("Apps vom Smartphone suchen");
    fireEvent.change(searchInput, { target: { value: "chess" } });
    fireEvent.click(screen.getByText("Chess.com"));

    await waitFor(() => {
      expect(launchSpy).toHaveBeenCalledWith("com.chess", "Chess.com");
    });

    expect(screen.queryByPlaceholderText("Apps vom Smartphone suchen")).toBeNull();
    expect(screen.queryByText(/Lokale 60-fps Android-16-Engine/)).toBeNull();
    expect(
      await screen.findByText("Chess.com wird geöffnet (Handy-Display bleibt dunkel)…"),
    ).toBeTruthy();

    const backLauncherBtn = await screen.findByRole("button", {
      name: "Zurück zum App-Launcher",
    });

    const stage = screen.getByLabelText("Chess.com");
    fireEvent.keyDown(stage, { key: "v", ctrlKey: true });
    await waitFor(() => {
      expect(pasteSpy).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole("button", { name: /Zurück$/ }));
    await waitFor(() => {
      expect(navSpy).toHaveBeenCalledWith("back");
    });

    fireEvent.click(screen.getByRole("button", { name: /Letzte Apps/ }));
    await waitFor(() => {
      expect(navSpy).toHaveBeenCalledWith("recents");
    });

    fireEvent.click(backLauncherBtn);
    await waitFor(() => {
      expect(stopSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();
  });

  it("displays an inline 1-time setup hint inside the Pixel window when Accessibility 0-Click Control is not yet enabled on the phone", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    base.getStreamRuntimeHint = vi.fn().mockResolvedValue({
      state: "accessibility_required",
      target_package: "com.chess",
      input_ready: false,
    });

    render(<App initialLocale="de" bridge={base} />);
    fireEvent.click(await screen.findByText("Chess.com"));

    expect(await screen.findByText("Einmalig 0-Klick-Steuerung am Pixel aktivieren")).toBeTruthy();
  });

  it("stops active stream and returns to launcher state when Minimize or Close is clicked", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const minSpy = vi.spyOn(base, "minimizeWindow");
    const closeSpy = vi.spyOn(base, "closeWindow");

    render(<App initialLocale="de" bridge={base} />);
    fireEvent.click(await screen.findByText("WhatsApp"));
    expect(await screen.findByLabelText("WhatsApp")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Fenster minimieren" }));
    await waitFor(() => {
      expect(minSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Fenster schließen" }));
    await waitFor(() => {
      expect(closeSpy).toHaveBeenCalledTimes(1);
    });
  });

  it("preserves the v4.0.1 gbridge App Icon SVG on the launcher drive bar chip and quick sheet tile", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const openDriveSpy = vi.spyOn(base, "openDriveInExplorer");
    render(<App initialLocale="de" bridge={base} />);

    await screen.findByText("WhatsApp");
    const launcherDriveChip = screen.getByRole("button", {
      name: "Google Pixel 10 Pro (P:) öffnen",
    });
    expect(launcherDriveChip.querySelector('[data-testid="gbridge-drive-app-icon"]')).toBeTruthy();
    expect(launcherDriveChip.textContent?.includes("📁")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Schnellaktionen anzeigen" }));

    const driveTile = await screen.findByRole("button", {
      name: "Google Pixel 10 Pro (P:) öffnen",
    });
    expect(driveTile.querySelector('[data-testid="gbridge-drive-app-icon"]')).toBeTruthy();
    fireEvent.click(driveTile);
    await waitFor(() => {
      expect(openDriveSpy).toHaveBeenCalledTimes(1);
    });
  });

  it("auto-pairs with zero clicks in the background as soon as both PC and Pixel are signed into the same Google Account", async () => {
    const bridge = createDefaultDaemonBridge();
    bridge.getGoogleAccount = vi.fn().mockResolvedValue({
      signed_in: true,
      email: "sebastian@example.com",
      display_name: "Sebastian",
      client_id_configured: true,
      token_fresh: true,
    });
    bridge.discoverLanPhones = vi.fn().mockResolvedValue([
      {
        host: "192.168.178.55",
        tcp_port: 42421,
        device_id: "a1b2c3d4e5f60708",
        ed25519_pub_hex: "11".repeat(32),
        enroll_x25519_pub_hex: "33".repeat(32),
        oidc_tag_hex: "44".repeat(32),
        same_google_account: true,
        model_name: "Google Pixel 10 Pro",
      },
    ]);
    const approvalSpy = vi.spyOn(bridge, "requestPhoneApproval");

    render(<App initialLocale="de" bridge={bridge} />);

    await waitFor(() => {
      expect(approvalSpy).toHaveBeenCalledWith("192.168.178.55", "11".repeat(32), "33".repeat(32));
    });
    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();
    expect(screen.getByText("WhatsApp")).toBeTruthy();
  });

  it("adapts UI CSS variables dynamically to a reddish Windows 11 taskbar accent color", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    base.getSystemTheme = vi.fn().mockResolvedValue({
      accent_hex: "#d43842",
      bg_hex: "#321d23",
      surface_hex: "#42272e",
      surface_hover_hex: "#523139",
      pill_hex: "#442830",
      text_hex: "#f7eef0",
      text_muted_hex: "#c4a3a9",
      accent_ui_hex: "#e68b91",
      on_accent_hex: "#3d1115",
      border_css: "rgba(255, 255, 255, 0.11)",
      tile_hover_css: "rgba(255, 255, 255, 0.09)",
      light_mode: false,
    });

    render(<App initialLocale="de" bridge={base} />);
    await screen.findByText("WhatsApp");

    await waitFor(() => {
      expect(document.documentElement.style.getPropertyValue("--gb-bg")).toBe("#321d23");
      expect(document.documentElement.style.getPropertyValue("--gb-accent")).toBe("#e68b91");
    });
  });

  it("parses binary H.264 video batches, extracts SPS codec strings, and detects black frames", () => {
    const sps = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xac]);
    expect(extractAvcCodecFromAnnexB(sps)).toBe("avc1.640028");

    const buf = new ArrayBuffer(19 + 13 + sps.length);
    const view = new DataView(buf);
    view.setBigUint64(0, 7n, false);
    view.setUint32(8, 1080, false);
    view.setUint32(12, 2400, false);
    view.setUint8(16, 0);
    view.setUint16(17, 1, false);
    view.setUint8(19, 0x01);
    view.setBigUint64(20, 12345n, false);
    view.setUint32(28, sps.length, false);
    new Uint8Array(buf, 32, sps.length).set(sps);

    const parsed = parseVideoPacketBatch(buf);
    expect(parsed).not.toBeNull();
    expect(parsed?.latestSeq).toBe(7);
    expect(parsed?.width).toBe(1080);
    expect(parsed?.height).toBe(2400);
    expect(parsed?.packets[0]?.isConfig).toBe(true);

    const blackRgba = new Uint8ClampedArray(16 * 4);
    for (let i = 0; i < 16; i += 1) {
      blackRgba[i * 4 + 3] = 255;
    }
    expect(isFrameSampleAllBlack(blackRgba)).toBe(true);

    blackRgba[0] = 180;
    blackRgba[4] = 180;
    expect(isFrameSampleAllBlack(blackRgba)).toBe(false);
  });

  it("shows 1-click Re-pair button when phone was reinstalled (empty apps) and returns directly to Welcome screen", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro", []);
    const revokeSpy = vi.spyOn(base, "revokePeer");

    render(<App initialLocale="de" bridge={base} />);

    const repairBtn = await screen.findByRole("button", {
      name: "Neu koppeln (Verbindung zurücksetzen)",
    });
    expect(screen.getByRole("button", { name: "Verbindung prüfen & Apps laden" })).toBeTruthy();

    fireEvent.click(repairBtn);
    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByRole("heading", { name: "Mit Google anmelden" })).toBeTruthy();
  });

  it("yields immediately to physical phone takeover (PHONE_TAKEOVER) and locks phone in 1 click via 🔒 button", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const lockSpy = vi.spyOn(base, "lockPhone");
    base.pullVideoPackets = vi.fn().mockRejectedValue(new Error("PHONE_TAKEOVER"));

    render(<App initialLocale="de" bridge={base} />);
    fireEvent.click(await screen.findByText("Chess.com"));

    // Physical phone touch takes priority: PC view closes automatically and shows takeover banner
    const takeoverAlert = await screen.findByRole("alert");
    expect(takeoverAlert.textContent).toBe("Auf dem Smartphone übernommen — PC-Ansicht pausiert.");
    expect(await screen.findByPlaceholderText("Apps vom Smartphone suchen")).toBeTruthy();

    // 1-click 🔒 button locks the paired Pixel immediately
    fireEvent.click(screen.getByRole("button", { name: "Smartphone sofort sperren" }));
    await waitFor(() => {
      expect(lockSpy).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toBe("Smartphone wurde sicher gesperrt.");
    });
  });

  it("copies app text via 1-click Pick Mode / Strg+C, coalesces touchpad scroll without accidental clicks, and fires live 520ms hold", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const copyAtSpy = vi
      .spyOn(base, "copyStreamTextAt")
      .mockImplementation(async (x) => (x < 0 ? null : "Kopierter Text aus Android-App"));
    const touchSpy = vi.spyOn(base, "sendStreamTouch");
    const scrollSpy = vi.spyOn(base, "sendStreamScroll");

    render(<App initialLocale="de" bridge={base} />);
    fireEvent.click(await screen.findByText("WhatsApp"));

    const stage = await screen.findByLabelText("WhatsApp");
    const canvas = stage.querySelector("canvas");
    expect(canvas).not.toBeNull();
    if (!canvas) return;
    vi.spyOn(canvas, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      right: 360,
      bottom: 800,
      width: 360,
      height: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    // 1. Top-bar Text Copy button enters visual Lens Text-Pick Mode when no text is pre-selected,
    // and clicking when no layout blocks are present falls back cleanly WITHOUT tapping the app!
    const copyBtn = await screen.findByRole("button", { name: "Text markieren & kopieren" });
    fireEvent.click(copyBtn);
    expect(
      await screen.findByText(
        "✦ Ziehe über Wörter oder doppelklicke auf ein Wort zum Kopieren (Esc = Beenden)",
      ),
    ).toBeTruthy();

    const lensLayer = await screen.findByTestId("lens-text-layer");
    fireEvent.pointerDown(lensLayer, { button: 0, clientX: 180, clientY: 400, pointerId: 1 });
    fireEvent.pointerUp(lensLayer, { button: 0, clientX: 180, clientY: 400, pointerId: 1 });

    await waitFor(() => {
      expect(copyAtSpy).toHaveBeenCalledWith(540, 1200, 1080, 2400, false);
    });
    expect(touchSpy).not.toHaveBeenCalled();
    expect(await screen.findByText("✓ In Windows-Zwischenablage kopiert")).toBeTruthy();

    // 2. Ctrl+C / Strg+C while hovering over text copies immediately
    fireEvent.pointerMove(canvas, { clientX: 90, clientY: 200 });
    fireEvent.keyDown(stage, { key: "c", ctrlKey: true });
    await waitFor(() => {
      expect(copyAtSpy).toHaveBeenCalledWith(270, 600, 1080, 2400, false);
    });

    // 3. Touchpad scroll micro-jitter (<22px) never triggers scroll or click; real two-finger scroll
    // coalesces cleanly and blocks accidental trackpad taps during scroll!
    fireEvent.wheel(canvas, { clientX: 180, clientY: 400, deltaY: 5, deltaMode: 0 });
    expect(scrollSpy).not.toHaveBeenCalled();

    fireEvent.wheel(canvas, { clientX: 180, clientY: 400, deltaY: 85, deltaMode: 0 });
    expect(scrollSpy).toHaveBeenCalledTimes(1);
    fireEvent.pointerDown(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 2 });
    fireEvent.pointerUp(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 2 });
    expect(touchSpy).not.toHaveBeenCalled();

    // Wait out the 115ms post-scroll touchpad tap guard, then verify:
    // a) 0ms Windows 11 Precision Touchpad tap-to-click dispatches ONE atomic tap (`action = 1`) with zero `action = 0` race!
    // b) Drag dispatches ONE atomic `sendStreamDrag`!
    // c) 520ms hold dispatches ONE atomic long-press (`action = 3`) and zero tap on release!
    await new Promise((resolve) => setTimeout(resolve, 140));

    const dragSpy = vi.spyOn(base, "sendStreamDrag");
    fireEvent.pointerDown(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 10 });
    fireEvent.pointerUp(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 10 });
    expect(touchSpy).toHaveBeenCalledTimes(1);
    expect(touchSpy).toHaveBeenCalledWith(1, 540, 1200, 1080, 2400, 0);

    fireEvent.pointerDown(canvas, { button: 0, clientX: 180, clientY: 500, pointerId: 11 });
    fireEvent.pointerMove(canvas, { button: 0, clientX: 180, clientY: 200, pointerId: 11 });
    fireEvent.pointerUp(canvas, { button: 0, clientX: 180, clientY: 200, pointerId: 11 });
    expect(dragSpy).toHaveBeenCalledTimes(1);

    touchSpy.mockClear();
    fireEvent.pointerDown(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 3 });
    expect(touchSpy).not.toHaveBeenCalled();

    await new Promise((resolve) => setTimeout(resolve, 550));
    expect(touchSpy).toHaveBeenCalledWith(3, 540, 1200, 1080, 2400, 1);

    fireEvent.pointerUp(canvas, { button: 0, clientX: 180, clientY: 400, pointerId: 3 });
    const tapCalls = touchSpy.mock.calls.filter((args) => args[0] === 1);
    expect(tapCalls).toHaveLength(0);
  });

  it("immediately alerts the user when video streams (60Hz) while Android Accessibility input was unbound after an APK update", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    base.getStreamRuntimeHint = vi.fn().mockResolvedValue({
      state: "streaming",
      target_package: "com.chess",
      input_ready: false,
    });

    render(<App initialLocale="de" bridge={base} />);
    fireEvent.click(await screen.findByText("Chess.com"));

    expect(
      await screen.findByText("Klick-Steuerung am Pixel nach Update kurz neu einschalten"),
    ).toBeTruthy();
  });

  it("enforces mandatory DSGVO privacy checkbox on fresh onboarding, keeps analytics unchecked by default, and opens titlebar feedback modal next to Minimize", async () => {
    const base = createDefaultDaemonBridge(undefined, undefined, {
      initialLegalAccepted: false,
    });
    const consentSpy = vi.spyOn(base, "setPrivacyConsent");
    const feedbackSpy = vi.spyOn(base, "submitFeedback");

    render(<App bridge={base} />);

    // 1. Fresh onboarding displays spacious Step-1 English consent view with BOTH checkboxes unchecked
    // by default, and disables the Continue button until the mandatory Privacy Policy checkbox is ticked!
    const consentCard = await screen.findByTestId("onboarding-consent-card");
    const checkboxes = consentCard.querySelectorAll('input[type="checkbox"]');
    expect(checkboxes.length).toBe(2);
    expect((checkboxes[0] as HTMLInputElement).checked).toBe(false);
    expect((checkboxes[1] as HTMLInputElement).checked).toBe(false);

    const continueBtn = screen.getByTestId("consent-continue-btn") as HTMLButtonElement;
    expect(continueBtn.disabled).toBe(true);

    // Tick mandatory Privacy Policy checkbox (leaving optional analytics opt-in unchecked!)
    fireEvent.click(checkboxes[0]);
    expect(continueBtn.disabled).toBe(false);
    expect((checkboxes[1] as HTMLInputElement).checked).toBe(false);

    fireEvent.click(continueBtn);
    await waitFor(() => {
      expect(consentSpy).toHaveBeenCalledWith(true, false);
    });

    // Step 2: Clean English Google Sign-In screen appears
    const googleBtn = await screen.findByRole("button", { name: "Sign in with Google" });
    fireEvent.click(googleBtn);
    expect(await screen.findByText("Chess.com")).toBeTruthy();

    // 2. Titlebar Feedback button sits right next to Minimize and supports gibberish confirmation + submission
    const feedbackBtn = screen.getByRole("button", { name: "Send feedback" });
    const minimizeBtn = screen.getByRole("button", { name: "Minimize window" });
    expect(feedbackBtn.nextElementSibling).toBe(minimizeBtn);

    fireEvent.click(feedbackBtn);
    const textarea = await screen.findByPlaceholderText(/What isn't working/i);
    fireEvent.change(textarea, { target: { value: "hi" } });

    const dialogSubmit = screen
      .getAllByRole("button", { name: "Send feedback" })
      .find((el) => el.classList.contains("pixel-primary-btn"));
    expect(dialogSubmit).toBeTruthy();
    if (dialogSubmit) {
      fireEvent.click(dialogSubmit);
    }

    // Short/gibberish message asks for confirmation ("Send anyway")
    const forceBtn = await screen.findByRole("button", { name: "Send anyway" });
    fireEvent.click(forceBtn);

    await waitFor(() => {
      expect(feedbackSpy).toHaveBeenCalledTimes(2);
    });
    const alertBanner = await screen.findByRole("alert");
    expect(alertBanner.textContent).toMatch(/Thank you! Your feedback has been sent/i);
  });

  it("auto-reconnects after an update even when the 1-hour Google id_token expired (token_fresh === false), without requiring Sign-Out/Sign-In", async () => {
    const base = createDefaultDaemonBridge();
    base.getGoogleAccount = vi.fn().mockResolvedValue({
      signed_in: true,
      email: "user@example.com",
      display_name: "Test User",
      client_id_configured: true,
      token_fresh: false,
    });
    base.discoverLanPhones = vi.fn().mockResolvedValue([
      {
        host: "192.168.178.41",
        tcp_port: 42421,
        device_id: "a1b2c3d4e5f60708",
        ed25519_pub_hex: "11".repeat(32),
        model_name: "Google Pixel 10 Pro",
        enroll_x25519_pub_hex: "22".repeat(32),
        same_google_account: true,
      },
    ]);
    const approvalSpy = vi.spyOn(base, "requestPhoneApproval");

    render(<App initialLocale="de" bridge={base} />);

    // Automatically connects and loads the App Grid without any user click or sign-out!
    expect(await screen.findByText("Chess.com")).toBeTruthy();
    expect(approvalSpy).toHaveBeenCalledTimes(1);
  });

  it("displays 1-click Open in Browser pill when an Amazon link is copied and Open/Folder buttons when a file arrives from Android Files", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    let currentNotice: Awaited<ReturnType<NonNullable<typeof base.getLatestTransferNotice>>> = {
      seq: 1,
      kind: "copied_url",
      label: "https://amzn.eu/d/test123",
      url: "https://amzn.eu/d/test123",
      saved_path: null,
    };
    base.getLatestTransferNotice = vi.fn().mockImplementation(async () => currentNotice);
    const openUrlSpy = vi.spyOn(base, "openExternalUrl");
    const openFileSpy = vi.spyOn(base, "openDownloadedFile");

    render(<App bridge={base} />);
    expect(await screen.findByText("WhatsApp")).toBeTruthy();

    const openBrowserBtn = await screen.findByRole("button", { name: /Open in Browser/i });
    fireEvent.click(openBrowserBtn);
    expect(openUrlSpy).toHaveBeenCalledWith("https://amzn.eu/d/test123");

    currentNotice = {
      seq: 2,
      kind: "saved_file",
      label: "Invoice_2026.pdf",
      url: null,
      saved_path: "C:\\Users\\Sebastian\\Downloads\\Invoice_2026.pdf",
    };
    const openFileBtn = await screen.findByRole("button", { name: "Open" });
    fireEvent.click(openFileBtn);
    expect(openFileSpy).toHaveBeenCalledWith(
      "C:\\Users\\Sebastian\\Downloads\\Invoice_2026.pdf",
      false,
    );
  });

  it("snaps window to exact phone display aspect ratio, highlights words visually on double-click & drag (Google Lens UX), toggles True Windows Fullscreen (F11/Esc), and streams native WinRT PC microphone dictation", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    base.launchApp = vi.fn().mockResolvedValue({
      session_id: "lan-stream-v630",
      package_name: "com.google.android.youtube",
      app_label: "YouTube",
      mode: "app_window",
      display_mode: "virtual_app",
      engine: "lan_single_window",
      width: 576,
      height: 1280,
    });
    base.getStreamTextMap = vi.fn().mockResolvedValue({
      blocks: [
        {
          id: 1,
          text: "PETKIT PUROBOT Ultra\nSelf-Cleaning Box",
          rect: [0.1, 0.5, 0.82, 0.66],
          words: [
            { w: "PETKIT", r: [0.1, 0.5, 0.28, 0.56] },
            { w: "PUROBOT", r: [0.3, 0.5, 0.54, 0.56] },
            { w: "Ultra", r: [0.56, 0.5, 0.74, 0.56] },
            { w: "Self-Cleaning", r: [0.1, 0.6, 0.48, 0.66] },
            { w: "Box", r: [0.5, 0.6, 0.64, 0.66] },
          ],
        },
      ],
    });
    base.pollPcMicText = vi.fn().mockResolvedValueOnce(["lofi hip hop "]).mockResolvedValue([]);

    const dimsSpy = vi.spyOn(base, "setStreamDimensions");
    const fullscreenSpy = vi.spyOn(base, "setTrueFullscreen");
    const commitCopySpy = vi.spyOn(base, "commitCopiedText");
    const audioToggleSpy = vi.spyOn(base, "setPcAudioEnabled");
    const startMicSpy = vi.spyOn(base, "startPcMic");
    const stopMicSpy = vi.spyOn(base, "stopPcMic");
    const sendTextSpy = vi.spyOn(base, "sendStreamText");
    const navSpy = vi.spyOn(base, "sendStreamNav");

    const { container } = render(<App bridge={base} />);
    fireEvent.click(await screen.findByText("YouTube"));

    // 1. Exact Pixel 10 Pro 9:20 aspect ratio reported & curved `.is-streaming` bezel engaged
    await waitFor(() => {
      expect(dimsSpy).toHaveBeenCalledWith(576, 1280);
    });
    expect(container.querySelector(".pixel-window-stage.is-streaming")).not.toBeNull();
    expect(container.querySelector(".pixel-oled-screen.is-streaming")).not.toBeNull();

    const stage = await screen.findByLabelText("YouTube");
    const canvas = stage.querySelector("canvas");
    expect(canvas).not.toBeNull();
    if (!canvas) return;
    vi.spyOn(canvas, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      right: 360,
      bottom: 800,
      width: 360,
      height: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    // 2. Direct Double-Click on "PETKIT" (nx=0.18 -> x=65, ny=0.53 -> y=424) highlights & copies it visually!
    fireEvent.doubleClick(canvas, { clientX: 65, clientY: 424 });
    const word0 = await screen.findByTestId("lens-word-0");
    await waitFor(() => {
      expect(word0.classList.contains("selected")).toBe(true);
      expect(commitCopySpy).toHaveBeenCalledWith("PETKIT");
    });
    expect(screen.getByTestId("lens-handle-start")).toBeTruthy();
    expect(screen.getByTestId("lens-handle-end")).toBeTruthy();

    // 3. Dragging across words ("PETKIT" -> "Ultra") highlights multi-word range and copies via floating toolbar!
    const lensLayer = screen.getByTestId("lens-text-layer");
    fireEvent.pointerDown(word0, { button: 0, clientX: 65, clientY: 424, pointerId: 7 });
    fireEvent.pointerMove(lensLayer, { button: 0, clientX: 230, clientY: 424, pointerId: 7 });
    fireEvent.pointerUp(lensLayer, { button: 0, clientX: 230, clientY: 424, pointerId: 7 });

    await waitFor(() => {
      expect(screen.getByTestId("lens-word-1").classList.contains("selected")).toBe(true);
      expect(screen.getByTestId("lens-word-2").classList.contains("selected")).toBe(true);
    });

    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => {
      expect(commitCopySpy).toHaveBeenCalledWith("PETKIT PUROBOT Ultra");
    });

    // 4. Verify multi-line block joiner, fullscreen contain letterbox math, and 48 kHz PCM audio packet framing
    const flat = flattenScreenTextBlocks([
      {
        id: 1,
        text: "Line1\nLine2",
        rect: [0.1, 0.1, 0.8, 0.3],
        words: [
          { w: "Hello", r: [0.1, 0.1, 0.3, 0.14] },
          { w: "World", r: [0.32, 0.1, 0.55, 0.14] },
          { w: "NextLine", r: [0.1, 0.22, 0.45, 0.26] },
        ],
      },
    ]);
    expect(joinSelectedLensWords(flat, 0, 2)).toBe("Hello World\nNextLine");

    const letterbox = computeContainRenderBox(1920, 1080, 1280, 576);
    expect(letterbox.offsetX).toBe(0);
    expect(Math.round(letterbox.offsetY)).toBe(108);
    expect(Math.round(letterbox.renderH)).toBe(864);

    const pillarbox = computeContainRenderBox(2560, 1080, 1920, 1080);
    expect(Math.round(pillarbox.offsetX)).toBe(320);
    expect(Math.round(pillarbox.renderW)).toBe(1920);

    const audioBuf = new ArrayBuffer(15 + 8);
    const av = new DataView(audioBuf);
    av.setBigUint64(0, 42n, false);
    av.setUint32(8, 48000, false);
    av.setUint8(12, 2);
    av.setUint8(13, 1);
    av.setInt16(15, 16384, true);
    av.setInt16(17, -16384, true);
    const parsedAudio = parseAudioPacketBatch(audioBuf);
    expect(parsedAudio?.latestSeq).toBe(42);
    expect(parsedAudio?.sampleRate).toBe(48000);
    expect(parsedAudio?.channels).toBe(2);
    expect(parsedAudio?.stateCode).toBe(1);
    expect(parsedAudio?.pcmBytes.byteLength).toBe(8);

    // Toggle PC Audio mute / unmute in top header
    const audioBtn = screen.getByRole("button", { name: /PC audio active/i });
    fireEvent.click(audioBtn);
    await waitFor(() => {
      expect(audioToggleSpy).toHaveBeenCalledWith(false);
    });

    // 5. True Windows Monitor Fullscreen (⛶ button + Esc to exit fullscreen without navigating back out of YouTube!)
    const fsBtn = screen.getByRole("button", { name: /Enter Windows fullscreen/i });
    fireEvent.click(fsBtn);
    await waitFor(() => {
      expect(fullscreenSpy).toHaveBeenCalledWith(true, 1080, 2400);
      expect(container.querySelector(".pixel-window-stage.is-true-fullscreen")).not.toBeNull();
    });

    fireEvent.keyDown(stage, { key: "Escape" });
    await waitFor(() => {
      expect(fullscreenSpy).toHaveBeenCalledWith(false, 1080, 2400);
      expect(container.querySelector(".pixel-window-stage.is-true-fullscreen")).toBeNull();
    });
    expect(navSpy).not.toHaveBeenCalled();

    // 6. Native Windows 11 WinRT Microphone Dictation (`startPcMic` + `pollPcMicText` -> `sendStreamText`)
    const micBtn = screen.getByRole("button", { name: "Dictate with Windows PC microphone" });
    fireEvent.click(micBtn);
    await waitFor(() => {
      expect(startMicSpy).toHaveBeenCalledTimes(1);
      expect(sendTextSpy).toHaveBeenCalledWith("lofi hip hop ");
    });

    fireEvent.keyDown(stage, { key: "Escape" });
    await waitFor(() => {
      expect(stopMicSpy).toHaveBeenCalledTimes(1);
    });
  });

  it("provides a top-header Sign Out & Re-sign In button and never stalls on the green signed-in Welcome card", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    let signedIn = true;
    base.getGoogleAccount = vi.fn().mockImplementation(async () => ({
      signed_in: signedIn,
      email: signedIn ? "user@example.com" : null,
      display_name: signedIn ? "Test User" : null,
      client_id_configured: true,
      token_fresh: signedIn,
    }));
    const signOutGoogleSpy = vi.fn().mockImplementation(async () => {
      signedIn = false;
      return {
        signed_in: false,
        email: null,
        display_name: null,
        client_id_configured: true,
        token_fresh: false,
      };
    });
    base.signOutGoogle = signOutGoogleSpy;
    const revokeSpy = vi.spyOn(base, "revokePeer");

    render(<App bridge={base} />);
    expect(await screen.findByText("Chess.com")).toBeTruthy();

    // Click the top header Sign Out button
    const headerSignOutBtn = screen.getByRole("button", { name: "Sign out & re-sign in" });
    fireEvent.click(headerSignOutBtn);

    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledTimes(1);
      expect(signOutGoogleSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByRole("button", { name: "Sign in with Google" })).toBeTruthy();
    });
  });

  it("shows the Aura-style update popup when a newer GitHub Release exists and triggers direct SHA-256 verified install", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    const installSpy = vi.fn().mockResolvedValue({
      ok: true,
      verified: true,
      file_path: "C:\\Temp\\gbridge-Setup.exe",
      error: null,
    });
    const skipSpy = vi.fn().mockResolvedValue(true);
    base.checkForUpdate = vi.fn().mockResolvedValue({
      update_available: true,
      skipped: false,
      current_version: "6.4.1",
      latest_version: "6.5.0",
      tag: "v6.5.0",
      name: "gbridge v6.5.0",
      notes: "• Automatic Aura-style update popup & 1-click SHA-256 verified install",
      published_at: "2026-12-11T10:00:00Z",
      release_url: "https://github.com/fischersase/gbridge/releases/tag/v6.5.0",
      asset_name: "gbridge-Setup.exe",
      download_url:
        "https://github.com/fischersase/gbridge/releases/download/v6.5.0/gbridge-Setup.exe",
      sums_url: "https://github.com/fischersase/gbridge/releases/download/v6.5.0/SHA256SUMS",
      size_bytes: 6320000,
      platform: "win32",
    });
    base.installUpdate = installSpy;
    base.skipUpdateVersion = skipSpy;
    base.getUpdateProgress = vi.fn().mockResolvedValue({
      active: true,
      stage: "launching",
      received: 6320000,
      total: 6320000,
      percent: 100,
      error: null,
    });

    render(<App bridge={base} />);
    expect(await screen.findByText("Chess.com")).toBeTruthy();

    // Open Quick Actions and trigger manual check so the test doesn't wait 3.5s
    const quickBtn = screen.getByRole("button", { name: "Toggle quick actions" });
    fireEvent.click(quickBtn);
    const checkBtn = await screen.findByRole("button", { name: "Check for updates" });
    fireEvent.click(checkBtn);

    expect(await screen.findByText("New gbridge version available")).toBeTruthy();
    expect(screen.getByText(/v6\.5\.0/)).toBeTruthy();

    const installBtn = screen.getByRole("button", { name: "Download & install" });
    fireEvent.click(installBtn);

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Installer started/i)).toBeTruthy();
    });
  });

  it("opens the top-right Profile & Settings popover displaying the version number and switching Dark/Light mode", async () => {
    const base = createDefaultDaemonBridge("Google Pixel 10 Pro");
    render(<App bridge={base} />);
    expect(await screen.findByText("Chess.com")).toBeTruthy();

    const profileBtn = screen.getByRole("button", { name: "Profile & Settings" });
    fireEvent.click(profileBtn);

    const versionPill = await screen.findByTestId("profile-app-version");
    expect(versionPill.textContent).toMatch(/gbridge v\d+\.\d+\.\d+/);

    const lightBtn = screen.getByRole("button", { name: "Light" });
    fireEvent.click(lightBtn);
    await waitFor(() => {
      expect(document.documentElement.style.colorScheme).toBe("light");
    });

    const darkBtn = screen.getByRole("button", { name: "Dark" });
    fireEvent.click(darkBtn);
    await waitFor(() => {
      expect(document.documentElement.style.colorScheme).toBe("dark");
    });
  });

  it("never sends a pairing request to a foreign household phone (same_google_account === false) after Google Sign-In", async () => {
    const base = createDefaultDaemonBridge();
    base.discoverLanPhones = vi.fn().mockResolvedValue([
      {
        host: "192.168.178.55",
        tcp_port: 42421,
        device_id: "deadbeef11223344",
        ed25519_pub_hex: "33".repeat(32),
        model_name: "Google Pixel 8 Pro",
        enroll_x25519_pub_hex: "44".repeat(32),
        same_google_account: false,
      },
    ]);
    const approvalSpy = vi.spyOn(base, "requestPhoneApproval");

    render(<App bridge={base} />);
    const signInBtn = await screen.findByRole("button", { name: "Sign in with Google" });
    fireEvent.click(signInBtn);

    await waitFor(() => {
      expect(screen.getByText(/Google Account active/i)).toBeTruthy();
    });
    expect(approvalSpy).not.toHaveBeenCalled();
    expect(screen.queryByText(/Pixel 8 Pro/i)).toBeNull();
  });

  it("displays the subtle Encrypted Relay transport badge when connected remotely over 5G / separate Wi-Fi", async () => {
    const base = createDefaultDaemonBridge();
    base.getStatus = vi.fn().mockResolvedValue({
      app_version: "7.0.0",
      platform: "linux",
      protocol_version: 2,
      device_id: "pc-remote-test",
      pairing_in_progress: false,
      paired_peers: [
        {
          device_id: "a1b2c3d4e5f60708",
          fingerprint_hex: "aa".repeat(32),
          display_name: "Google Pixel 10 Pro",
        },
      ],
    });
    base.getTransportStatus = vi.fn().mockResolvedValue({
      active_mode: "encrypted_relay",
      transport_label: "Encrypted Relay",
      usb_cable_connected: false,
      throughput_mbps: 80,
      seamless_migrations: 0,
    });

    render(<App bridge={base} />);
    const pill = await screen.findByText("Relay");
    expect(pill.getAttribute("title")).toContain("Encrypted Relay");
  });
});
