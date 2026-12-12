//! Cross-platform zero-border frameless window enforcement for `gbridge` (`v7.0.2`).
//!
//! Eliminates all OS-level rectangular borders, focus outlines, and rectangular compositor
//! shadows around the rounded Google Pixel chassis on both Windows 11 (DWM) and Linux
//! (GNOME/Mutter X11, KDE KWin, XFCE).

use tauri::WebviewWindow;
use tauri::window::Color;

/// Re-applies borderless transparent window attributes so neither Windows 11 DWM nor Linux
/// GNOME/Mutter ever paints a rectangular frame or drop shadow around the rounded Pixel bezel.
pub fn enforce_frameless_window(window: &WebviewWindow, is_fullscreen: bool) {
    let _ = window.set_decorations(false);
    let _ = window.set_shadow(false);
    let _ = window.set_background_color(Some(Color(0, 0, 0, 0)));

    #[cfg(windows)]
    apply_windows_frameless(window, is_fullscreen);

    #[cfg(target_os = "linux")]
    apply_linux_frameless(window, is_fullscreen);
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_windows_frameless(window: &WebviewWindow, is_fullscreen: bool) {
    use windows::Win32::Graphics::Dwm::{
        DWM_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND, DWMWA_BORDER_COLOR, DWMWA_COLOR_NONE,
        DWMWA_WINDOW_CORNER_PREFERENCE, DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
    };
    use windows::Win32::UI::Controls::MARGINS;
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GWL_STYLE, GetWindowLongW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
        SWP_NOSIZE, SWP_NOZORDER, SetWindowLongW, SetWindowPos, WS_BORDER, WS_CAPTION, WS_DLGFRAME,
        WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_EX_STATICEDGE, WS_EX_WINDOWEDGE, WS_THICKFRAME,
    };

    let Ok(hwnd) = window.hwnd() else {
        return;
    };

    // SAFETY: `hwnd` is a valid live top-level Win32 window handle owned by Tauri on this process.
    // All DWM attributes pass stack-owned POD values with exact `size_of` byte lengths.
    unsafe {
        if !is_fullscreen {
            let cur_style = GetWindowLongW(hwnd, GWL_STYLE);
            let strip_mask = (WS_BORDER.0 | WS_THICKFRAME.0 | WS_DLGFRAME.0 | WS_CAPTION.0) as i32;
            let next_style = cur_style & !strip_mask;

            let cur_ex = GetWindowLongW(hwnd, GWL_EXSTYLE);
            let strip_ex_mask = (WS_EX_WINDOWEDGE.0
                | WS_EX_CLIENTEDGE.0
                | WS_EX_STATICEDGE.0
                | WS_EX_DLGMODALFRAME.0) as i32;
            let next_ex = cur_ex & !strip_ex_mask;

            let mut changed = false;
            if next_style != cur_style {
                let _ = SetWindowLongW(hwnd, GWL_STYLE, next_style);
                changed = true;
            }
            if next_ex != cur_ex {
                let _ = SetWindowLongW(hwnd, GWL_EXSTYLE, next_ex);
                changed = true;
            }
            if changed {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }

        // Disable Windows 11's 1 px rectangular accent/grey window border permanently
        let border_none: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&raw const border_none).cast(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
        );

        // Prevent DWM from overlaying its 8 px rectangular rounding/border clip over the Pixel bezel
        let corner_pref: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_DONOTROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner_pref).cast(),
            u32::try_from(std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>()).unwrap_or(4),
        );

        // Zero non-client margins so DWM never draws a rectangular drop shadow
        let zero_margins = MARGINS {
            cxLeftWidth: 0,
            cxRightWidth: 0,
            cyTopHeight: 0,
            cyBottomHeight: 0,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &zero_margins);
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_frameless(window: &WebviewWindow, is_fullscreen: bool) {
    use gtk::prelude::{CssProviderExt, GtkWindowExt, WidgetExt};
    use std::sync::Once;

    static GTK_CSS_ONCE: Once = Once::new();

    let Ok(gtk_win) = window.gtk_window() else {
        return;
    };

    gtk_win.set_decorated(false);
    gtk_win.set_app_paintable(true);

    if let Some(screen) = gtk::prelude::GtkWindowExt::screen(&gtk_win) {
        if let Some(visual) = screen.rgba_visual()
            && !gtk_win.is_realized()
        {
            gtk_win.set_visual(Some(&visual));
        }
        GTK_CSS_ONCE.call_once(|| {
            let provider = gtk::CssProvider::new();
            let css = b"window, window.background, .background, decoration, headerbar {\n\
                background-color: transparent;\n\
                background-image: none;\n\
                border: 0;\n\
                box-shadow: none;\n\
                outline: none;\n\
            }\n";
            if provider.load_from_data(css).is_ok() {
                gtk::StyleContext::add_provider_for_screen(
                    &screen,
                    &provider,
                    gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
                );
            }
        });
    }

    // Inform GNOME Mutter / KDE KWin / XFCE xfwm4 via `_GTK_FRAME_EXTENTS` that the transparent
    // outer stage margins are client-side space so the WM draws ZERO rectangular shadow or border!
    if let Some(gdk_win) = gtk_win.window() {
        if is_fullscreen {
            gdk_win.set_shadow_width(0, 0, 0, 0);
        } else {
            gdk_win.set_shadow_width(10, 12, 10, 10);
        }
    }
}
