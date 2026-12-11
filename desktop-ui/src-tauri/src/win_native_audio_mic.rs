//! Window placement memory (`v6.3.0`) and native Windows 11 `WinRT` Microphone Dictation
//! (`Windows.Media.SpeechRecognition`) + Bluetooth A2DP Audio Sink (`AudioPlaybackConnection`).

use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowLayoutMode {
    Portrait,
    FloatingLandscape,
    TrueFullscreen { was_landscape: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullscreenTransition {
    NoOp(bool),
    EnterFullscreen,
    ExitToFloatingLandscape,
    ExitToPortrait(Option<(i32, i32)>),
}

/// Remembers the user's exact launcher & portrait `(x, y)` outer window position before switching
/// into ANY phone app stream (portrait, floating landscape, or true monitor fullscreen) so closing
/// an app or returning to portrait ALWAYS restores the window pixel-for-pixel where the user put it.
#[derive(Debug, Default)]
pub struct WindowPlacementMemory {
    mode: Option<WindowLayoutMode>,
    in_stream: bool,
    saved_launcher_pos: Option<(i32, i32)>,
    saved_portrait_pos: Option<(i32, i32)>,
}

impl WindowPlacementMemory {
    pub fn is_true_fullscreen(&self) -> bool {
        matches!(self.mode, Some(WindowLayoutMode::TrueFullscreen { .. }))
    }

    /// Snapshots the user's manual Standard Launcher `(x, y)` position the first time any phone
    /// app stream starts (portrait OR landscape), so exiting the app restores it pixel-for-pixel.
    pub fn record_stream_start_if_from_launcher(&mut self, current_outer_pos: Option<(i32, i32)>) {
        if !self.in_stream {
            if let Some(pos) = current_outer_pos {
                self.saved_launcher_pos = Some(pos);
            }
            self.in_stream = true;
        }
    }

    /// Records returning from an active app stream back to the Standard App Launcher.
    /// Always returns `(was_true_fullscreen, exact_launcher_pos_to_restore)`.
    pub fn on_return_to_launcher(&mut self) -> (bool, Option<(i32, i32)>) {
        let was_fs = matches!(self.mode, Some(WindowLayoutMode::TrueFullscreen { .. }));
        let restore_pos = self
            .saved_launcher_pos
            .take()
            .or_else(|| self.saved_portrait_pos.take());
        self.saved_portrait_pos = None;
        self.in_stream = false;
        self.mode = Some(WindowLayoutMode::Portrait);
        (was_fs, restore_pos)
    }

    /// Records the transition into landscape (`aspect > 1.0`).
    /// Returns `true` if the window should be resized to the floating landscape bezel, or `false`
    /// if the window is currently in `TrueFullscreen` and must remain fullscreen.
    pub fn on_enter_landscape(&mut self, current_outer_pos: Option<(i32, i32)>) -> bool {
        if matches!(self.mode, Some(WindowLayoutMode::TrueFullscreen { .. })) {
            self.mode = Some(WindowLayoutMode::TrueFullscreen {
                was_landscape: true,
            });
            return false;
        }
        if self.mode != Some(WindowLayoutMode::FloatingLandscape)
            && let Some(pos) = current_outer_pos
        {
            self.saved_portrait_pos = Some(pos);
        }
        self.mode = Some(WindowLayoutMode::FloatingLandscape);
        true
    }

    /// Records the transition back into portrait (`aspect <= 1.0` or returning to App Launcher).
    /// Returns `(was_true_fullscreen, saved_portrait_pos_to_restore)`.
    pub fn on_enter_portrait(&mut self) -> (bool, Option<(i32, i32)>) {
        let was_fs = matches!(self.mode, Some(WindowLayoutMode::TrueFullscreen { .. }));
        let restore_pos = if matches!(
            self.mode,
            Some(WindowLayoutMode::FloatingLandscape | WindowLayoutMode::TrueFullscreen { .. })
        ) {
            self.saved_portrait_pos.take()
        } else {
            None
        };
        self.mode = Some(WindowLayoutMode::Portrait);
        (was_fs, restore_pos)
    }

    /// Handles an explicit user toggle of True Windows Fullscreen (`⛶` / `F11` / `Esc`).
    pub fn on_set_true_fullscreen(
        &mut self,
        enable: bool,
        current_outer_pos: Option<(i32, i32)>,
    ) -> FullscreenTransition {
        if enable {
            let was_landscape = match self.mode {
                Some(WindowLayoutMode::TrueFullscreen { .. }) => {
                    return FullscreenTransition::NoOp(true);
                }
                Some(WindowLayoutMode::FloatingLandscape) => true,
                _ => {
                    if let Some(pos) = current_outer_pos {
                        self.saved_portrait_pos = Some(pos);
                    }
                    false
                }
            };
            self.mode = Some(WindowLayoutMode::TrueFullscreen { was_landscape });
            FullscreenTransition::EnterFullscreen
        } else {
            match self.mode {
                Some(WindowLayoutMode::TrueFullscreen { was_landscape }) => {
                    if was_landscape {
                        self.mode = Some(WindowLayoutMode::FloatingLandscape);
                        FullscreenTransition::ExitToFloatingLandscape
                    } else {
                        self.mode = Some(WindowLayoutMode::Portrait);
                        FullscreenTransition::ExitToPortrait(self.saved_portrait_pos.take())
                    }
                }
                _ => FullscreenTransition::NoOp(false),
            }
        }
    }
}

/// Thread-safe controller for native Windows 11 `WinRT` `SpeechRecognizer` microphone dictation
/// and optional `WinRT` `AudioPlaybackConnection` Bluetooth A2DP Sink.
#[derive(Default)]
pub struct NativeWinAudioMicController {
    inner: Arc<Mutex<NativeWinAudioMicInner>>,
}

#[derive(Default)]
struct NativeWinAudioMicInner {
    mic_active: bool,
    transcript_queue: Vec<String>,
    #[cfg(windows)]
    speech_stop_tx: Option<std::sync::mpsc::Sender<()>>,
    #[cfg(windows)]
    bt_sink_stop_tx: Option<std::sync::mpsc::Sender<()>>,
    #[cfg(windows)]
    bt_sink_active: bool,
}

impl NativeWinAudioMicController {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn drain_transcripts(&self) -> Vec<String> {
        let Ok(mut g) = self.inner.lock() else {
            return Vec::new();
        };
        std::mem::take(&mut g.transcript_queue)
    }

    #[cfg(windows)]
    pub fn start_mic_dictation(&self) -> Result<String, String> {
        {
            let Ok(mut g) = self.inner.lock() else {
                return Err("MIC_STATE_LOCKED".to_owned());
            };
            if g.mic_active {
                return Ok("listening".to_owned());
            }
            g.transcript_queue.clear();
        }

        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let shared = Arc::clone(&self.inner);

        std::thread::Builder::new()
            .name("gbridge-winrt-mic".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_winrt_speech_loop(&shared, &stop_rx, &init_tx);
                }));
                if outcome.is_err() {
                    let _ = init_tx.send(Err("WIN_SPEECH_UNAVAILABLE".to_owned()));
                }
                if let Ok(mut g) = shared.lock() {
                    g.mic_active = false;
                    g.speech_stop_tx = None;
                }
            })
            .map_err(|e| e.to_string())?;

        match init_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Ok(())) => {
                if let Ok(mut g) = self.inner.lock() {
                    g.mic_active = true;
                    g.speech_stop_tx = Some(stop_tx);
                }
                Ok("listening".to_owned())
            }
            Ok(Err(code)) => Err(code),
            Err(_) => {
                let _ = stop_tx.send(());
                Err("WIN_SPEECH_TIMEOUT".to_owned())
            }
        }
    }

    #[cfg(not(windows))]
    pub fn start_mic_dictation(&self) -> Result<String, String> {
        Err("WEB_SPEECH_FALLBACK".to_owned())
    }

    pub fn stop_mic_dictation(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.mic_active = false;
            #[cfg(windows)]
            if let Some(tx) = g.speech_stop_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    #[cfg(windows)]
    pub fn set_bluetooth_audio_sink(
        &self,
        enabled: bool,
        phone_hint: &str,
    ) -> Result<String, String> {
        if !enabled {
            if let Ok(mut g) = self.inner.lock() {
                g.bt_sink_active = false;
                if let Some(tx) = g.bt_sink_stop_tx.take() {
                    let _ = tx.send(());
                }
            }
            return Ok("disabled".to_owned());
        }

        if self.inner.lock().is_ok_and(|g| g.bt_sink_active) {
            return Ok("connected".to_owned());
        }

        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<String, String>>();
        let shared = Arc::clone(&self.inner);
        let hint = phone_hint.trim().to_lowercase();

        std::thread::Builder::new()
            .name("gbridge-winrt-btsink".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_winrt_bt_a2dp_sink(&hint, &stop_rx, &init_tx);
                }));
                if outcome.is_err() {
                    let _ = init_tx.send(Err("BT_SINK_UNAVAILABLE".to_owned()));
                }
                if let Ok(mut g) = shared.lock() {
                    g.bt_sink_active = false;
                    g.bt_sink_stop_tx = None;
                }
            })
            .map_err(|e| e.to_string())?;

        match init_rx.recv_timeout(std::time::Duration::from_secs(6)) {
            Ok(Ok(device_name)) => {
                if let Ok(mut g) = self.inner.lock() {
                    g.bt_sink_active = true;
                    g.bt_sink_stop_tx = Some(stop_tx);
                }
                Ok(device_name)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                let _ = stop_tx.send(());
                Err("BT_SINK_TIMEOUT".to_owned())
            }
        }
    }

    #[cfg(not(windows))]
    pub fn set_bluetooth_audio_sink(
        &self,
        enabled: bool,
        _phone_hint: &str,
    ) -> Result<String, String> {
        if !enabled {
            return Ok("disabled".to_owned());
        }
        Err("BT_SINK_WINDOWS_ONLY".to_owned())
    }
}

#[cfg(windows)]
fn map_winrt_speech_err(err: &windows::core::Error) -> String {
    // 0x80045509 = SPERR_SPEECH_PRIVACY_POLICY_NOT_ACCEPTED (Online speech recognition off in Windows Settings)
    let code = err.code().0 as u32;
    if code == 0x8004_5509 {
        "WIN_SPEECH_PRIVACY_DISABLED".to_owned()
    } else {
        format!("WIN_SPEECH_ERROR_0x{code:08X}")
    }
}

#[cfg(windows)]
fn run_winrt_speech_loop(
    shared: &Arc<Mutex<NativeWinAudioMicInner>>,
    stop_rx: &std::sync::mpsc::Receiver<()>,
    init_tx: &std::sync::mpsc::Sender<Result<(), String>>,
) {
    use windows::Foundation::TypedEventHandler;
    use windows::Media::SpeechRecognition::{
        SpeechContinuousRecognitionResultGeneratedEventArgs, SpeechContinuousRecognitionSession,
        SpeechRecognitionResultStatus, SpeechRecognizer,
    };

    let recognizer = match SpeechRecognizer::new() {
        Ok(r) => r,
        Err(e) => {
            let _ = init_tx.send(Err(map_winrt_speech_err(&e)));
            return;
        }
    };

    let compile_res = recognizer.CompileConstraintsAsync().and_then(|op| op.get());
    match compile_res {
        Ok(res) => {
            if res.Status().ok() != Some(SpeechRecognitionResultStatus::Success) {
                let _ = init_tx.send(Err("WIN_SPEECH_COMPILE_FAILED".to_owned()));
                return;
            }
        }
        Err(e) => {
            let _ = init_tx.send(Err(map_winrt_speech_err(&e)));
            return;
        }
    }

    let session = match recognizer.ContinuousRecognitionSession() {
        Ok(s) => s,
        Err(e) => {
            let _ = init_tx.send(Err(map_winrt_speech_err(&e)));
            return;
        }
    };

    let queue_ref = Arc::clone(shared);
    let handler = TypedEventHandler::<
        SpeechContinuousRecognitionSession,
        SpeechContinuousRecognitionResultGeneratedEventArgs,
    >::new(move |_sender, args| {
        if let Some(args) = args.as_ref()
            && let Ok(result) = args.Result()
            && result.Status().ok() == Some(SpeechRecognitionResultStatus::Success)
            && let Ok(hstr) = result.Text()
        {
            let text = hstr.to_string();
            let trimmed = text.trim();
            if !trimmed.is_empty()
                && let Ok(mut g) = queue_ref.lock()
            {
                g.transcript_queue.push(format!("{trimmed} "));
            }
        }
        Ok(())
    });

    let token = match session.ResultGenerated(&handler) {
        Ok(tok) => tok,
        Err(e) => {
            let _ = init_tx.send(Err(map_winrt_speech_err(&e)));
            return;
        }
    };

    if let Err(e) = session.StartAsync().and_then(|op| op.get()) {
        let _ = session.RemoveResultGenerated(token);
        let _ = init_tx.send(Err(map_winrt_speech_err(&e)));
        return;
    }

    let _ = init_tx.send(Ok(()));
    let _ = stop_rx.recv();

    let _ = session.StopAsync().and_then(|op| op.get());
    let _ = session.RemoveResultGenerated(token);
    let _ = recognizer.Close();
}

#[cfg(windows)]
fn run_winrt_bt_a2dp_sink(
    phone_hint: &str,
    stop_rx: &std::sync::mpsc::Receiver<()>,
    init_tx: &std::sync::mpsc::Sender<Result<String, String>>,
) {
    use windows::Devices::Enumeration::DeviceInformation;
    use windows::Media::Audio::{AudioPlaybackConnection, AudioPlaybackConnectionOpenResultStatus};

    let selector = match AudioPlaybackConnection::GetDeviceSelector() {
        Ok(s) => s,
        Err(_) => {
            let _ = init_tx.send(Err("BT_NO_PAIRED_PHONE".to_owned()));
            return;
        }
    };
    let devices = match DeviceInformation::FindAllAsyncAqsFilter(&selector).and_then(|op| op.get())
    {
        Ok(d) => d,
        Err(_) => {
            let _ = init_tx.send(Err("BT_NO_PAIRED_PHONE".to_owned()));
            return;
        }
    };

    let count = devices.Size().unwrap_or(0);
    if count == 0 {
        let _ = init_tx.send(Err("BT_NO_PAIRED_PHONE".to_owned()));
        return;
    }

    let mut chosen: Option<(windows::core::HSTRING, String)> = None;
    for idx in 0..count {
        if let Ok(dev) = devices.GetAt(idx)
            && let (Ok(id), Ok(name)) = (dev.Id(), dev.Name())
        {
            let name_str = name.to_string();
            let matches_hint =
                !phone_hint.is_empty() && name_str.to_lowercase().contains(phone_hint);
            if chosen.is_none() || matches_hint {
                chosen = Some((id, name_str));
                if matches_hint {
                    break;
                }
            }
        }
    }

    let Some((dev_id, dev_name)) = chosen else {
        let _ = init_tx.send(Err("BT_NO_PAIRED_PHONE".to_owned()));
        return;
    };

    let conn = match AudioPlaybackConnection::TryCreateFromId(&dev_id) {
        Ok(c) => c,
        Err(_) => {
            let _ = init_tx.send(Err("BT_SINK_CREATE_FAILED".to_owned()));
            return;
        }
    };

    let _ = conn.Start();
    match conn.Open() {
        Ok(res) if res.Status().ok() == Some(AudioPlaybackConnectionOpenResultStatus::Success) => {
            let _ = init_tx.send(Ok(dev_name));
            let _ = stop_rx.recv();
            let _ = conn.Close();
        }
        _ => {
            let _ = conn.Close();
            let _ = init_tx.send(Err("BT_SINK_OPEN_FAILED".to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_exact_portrait_position_after_landscape_and_fullscreen_transitions() {
        let mut mem = WindowPlacementMemory::default();

        // 1. Portrait -> FloatingLandscape snapshots (1490, 180)
        assert!(mem.on_enter_landscape(Some((1490, 180))));
        // Repeated landscape dimension updates must NOT overwrite saved_portrait_pos with shifted (834, 180)
        assert!(mem.on_enter_landscape(Some((834, 180))));

        // 2. FloatingLandscape -> Portrait restores exact original (1490, 180)
        let (was_fs, restored) = mem.on_enter_portrait();
        assert!(!was_fs);
        assert_eq!(restored, Some((1490, 180)));

        // Subsequent portrait-to-portrait resizes do not force stale coordinates
        assert_eq!(mem.on_enter_portrait(), (false, None));

        // 3. Portrait (at new user-dragged position 1320, 140) -> FloatingLandscape -> TrueFullscreen -> Esc -> Portrait
        assert!(mem.on_enter_landscape(Some((1320, 140))));
        assert_eq!(
            mem.on_set_true_fullscreen(true, Some((700, 140))),
            FullscreenTransition::EnterFullscreen
        );
        assert!(mem.is_true_fullscreen());
        // Video packet dimension reports while in TrueFullscreen must NOT shrink window to floating landscape
        assert!(!mem.on_enter_landscape(Some((0, 0))));

        // Esc exits TrueFullscreen back to FloatingLandscape while keeping saved_portrait_pos intact!
        assert_eq!(
            mem.on_set_true_fullscreen(false, Some((0, 0))),
            FullscreenTransition::ExitToFloatingLandscape
        );
        assert!(!mem.is_true_fullscreen());

        // Rotating YouTube back to Portrait finally restores (1320, 140)!
        assert_eq!(mem.on_enter_portrait(), (false, Some((1320, 140))));

        // 4. Direct TrueFullscreen -> Portrait rotation (user taps minimize inside YouTube while fullscreen)
        assert!(mem.on_enter_landscape(Some((1510, 200))));
        assert_eq!(
            mem.on_set_true_fullscreen(true, Some((800, 200))),
            FullscreenTransition::EnterFullscreen
        );
        assert_eq!(mem.on_enter_portrait(), (true, Some((1510, 200))));

        // 5. Standard Launcher (user dragged to 1540, 12) -> Portrait App Stream (clamped to 1500, 50)
        //    -> Exit App back to Launcher MUST restore exact original (1540, 12)!
        let mut mem2 = WindowPlacementMemory::default();
        mem2.record_stream_start_if_from_launcher(Some((1540, 12)));
        assert_eq!(mem2.on_enter_portrait(), (false, None));
        // Repeated stream dimension updates while streaming must NOT overwrite saved_launcher_pos
        mem2.record_stream_start_if_from_launcher(Some((1500, 50)));
        assert_eq!(mem2.on_return_to_launcher(), (false, Some((1540, 12))));
        // Second return without entering a new stream does not jump
        assert_eq!(mem2.on_return_to_launcher(), (false, None));
    }
}
