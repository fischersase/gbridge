//! Desktop-to-Android input mapping (`FR-STREAM-004`).
//!
//! Maps UTF-8 text (including German umlauts `äöüß`), `Ctrl+C/V/X/A/Z` shortcuts, mouse clicks
//! (right-click -> Android Back, middle-click -> Home), wheel scroll, and `Ctrl+Scroll` pinch-zoom.

use gbridge_proto::v1;

/// Android `KeyEvent.META_CTRL_ON` bitmask.
pub const ANDROID_META_CTRL_ON: u32 = 0x1000;

/// Desktop keyboard shortcuts mapped cleanly to Android key events (`FR-STREAM-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopShortcut {
    Copy,
    Paste,
    Cut,
    SelectAll,
    Undo,
}

impl DesktopShortcut {
    /// Corresponding Android `KeyEvent.KEYCODE_*` constant.
    #[must_use]
    pub const fn android_key_code(self) -> u32 {
        match self {
            Self::Copy => 31,      // KEYCODE_C
            Self::Paste => 50,     // KEYCODE_V
            Self::Cut => 52,       // KEYCODE_X
            Self::SelectAll => 29, // KEYCODE_A
            Self::Undo => 54,      // KEYCODE_Z
        }
    }
}

/// Desktop mouse buttons mapped to Android touch & navigation actions (`FR-STREAM-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Map a UTF-8 text string (preserving German umlauts/dead keys) to a [`v1::StreamInputEvent`].
#[must_use]
pub fn map_text_input(session_id: &str, text_utf8: &str) -> v1::StreamInputEvent {
    v1::StreamInputEvent {
        session_id: session_id.to_owned(),
        kind: v1::StreamInputKind::TextUtf8 as i32,
        x_px: 0,
        y_px: 0,
        delta_x: 0,
        delta_y: 0,
        key_code: 0,
        meta_state: 0,
        text_utf8: text_utf8.to_owned(),
    }
}

/// Map a desktop `Ctrl+<key>` shortcut to an Android key event.
#[must_use]
pub fn map_shortcut(session_id: &str, shortcut: DesktopShortcut) -> v1::StreamInputEvent {
    v1::StreamInputEvent {
        session_id: session_id.to_owned(),
        kind: v1::StreamInputKind::KeyCode as i32,
        x_px: 0,
        y_px: 0,
        delta_x: 0,
        delta_y: 0,
        key_code: shortcut.android_key_code(),
        meta_state: ANDROID_META_CTRL_ON,
        text_utf8: String::new(),
    }
}

/// Map a desktop mouse click (Right -> Android Back, Middle -> Android Home, Left -> Pointer Down).
#[must_use]
pub fn map_mouse_click(
    session_id: &str,
    button: MouseButton,
    x_px: i32,
    y_px: i32,
) -> v1::StreamInputEvent {
    let kind = match button {
        MouseButton::Left => v1::StreamInputKind::PointerDown,
        MouseButton::Right => v1::StreamInputKind::NavBack,
        MouseButton::Middle => v1::StreamInputKind::NavHome,
    };
    v1::StreamInputEvent {
        session_id: session_id.to_owned(),
        kind: kind as i32,
        x_px,
        y_px,
        delta_x: 0,
        delta_y: 0,
        key_code: 0,
        meta_state: 0,
        text_utf8: String::new(),
    }
}

/// Map wheel/trackpad scroll (`Ctrl+Scroll` -> Android pinch-zoom).
#[must_use]
pub fn map_scroll(
    session_id: &str,
    x_px: i32,
    y_px: i32,
    delta_x: i32,
    delta_y: i32,
    ctrl_held: bool,
) -> v1::StreamInputEvent {
    let kind = if ctrl_held {
        v1::StreamInputKind::PinchZoom
    } else {
        v1::StreamInputKind::Scroll
    };
    v1::StreamInputEvent {
        session_id: session_id.to_owned(),
        kind: kind as i32,
        x_px,
        y_px,
        delta_x,
        delta_y,
        key_code: 0,
        meta_state: if ctrl_held { ANDROID_META_CTRL_ON } else { 0 },
        text_utf8: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_german_utf8_shortcuts_mouse_nav_and_pinch_zoom() {
        let text = map_text_input("sess-1", "Überprüfung: äöüß €");
        assert_eq!(text.text_utf8, "Überprüfung: äöüß €");

        let copy = map_shortcut("sess-1", DesktopShortcut::Copy);
        assert_eq!(copy.key_code, 31);
        assert_eq!(copy.meta_state, ANDROID_META_CTRL_ON);

        let back = map_mouse_click("sess-1", MouseButton::Right, 100, 200);
        assert_eq!(back.kind, v1::StreamInputKind::NavBack as i32);

        let home = map_mouse_click("sess-1", MouseButton::Middle, 100, 200);
        assert_eq!(home.kind, v1::StreamInputKind::NavHome as i32);

        let pinch = map_scroll("sess-1", 250, 400, 0, 120, true);
        assert_eq!(pinch.kind, v1::StreamInputKind::PinchZoom as i32);
    }
}
