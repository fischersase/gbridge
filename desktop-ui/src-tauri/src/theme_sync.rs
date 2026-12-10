//! Live Windows 11 Accent & Taskbar Color synchronization (`HKCU\...\DWM`, `Explorer\Accent`,
//! `Themes\Personalize`) + real-time SDF-anti-aliased Smartphone Icon renderer updating both the
//! Windows 11 Taskbar icon (`window.set_icon`) and System Tray icon (`tray.set_icon`) on the fly.

use std::path::Path;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawOsThemeState {
    pub accent_rgb: (u8, u8, u8),
    pub apps_use_light_theme: bool,
    pub system_uses_light_theme: bool,
    pub taskbar_color_prevalence: bool,
}

impl Default for RawOsThemeState {
    fn default() -> Self {
        Self {
            accent_rgb: (66, 133, 244), // Googlebook Blue fallback
            apps_use_light_theme: false,
            system_uses_light_theme: false,
            taskbar_color_prevalence: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemThemePalette {
    pub accent_hex: String,
    pub bg_hex: String,
    pub surface_hex: String,
    pub surface_hover_hex: String,
    pub pill_hex: String,
    pub text_hex: String,
    pub text_muted_hex: String,
    pub accent_ui_hex: String,
    pub on_accent_hex: String,
    pub border_css: String,
    pub tile_hover_css: String,
    pub light_mode: bool,
}

impl Default for SystemThemePalette {
    fn default() -> Self {
        derive_theme_palette(RawOsThemeState::default())
    }
}

/// Read live Windows 11 accent, taskbar color prevalence, and light/dark mode flags from `HKCU`.
#[must_use]
pub fn read_os_theme_state() -> RawOsThemeState {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let mut state = RawOsThemeState::default();

        if let Ok(pers) =
            hkcu.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize")
        {
            if let Ok(v) = pers.get_value::<u32, _>("AppsUseLightTheme") {
                state.apps_use_light_theme = v != 0;
            }
            if let Ok(v) = pers.get_value::<u32, _>("SystemUsesLightTheme") {
                state.system_uses_light_theme = v != 0;
            }
            if let Ok(v) = pers.get_value::<u32, _>("ColorPrevalence") {
                state.taskbar_color_prevalence = v != 0;
            }
        }

        // Decode Windows ABGR DWORD (`0xAABBGGRR` -> `(R, G, B)`).
        let decode_abgr = |val: u32| -> Option<(u8, u8, u8)> {
            let r = (val & 0xFF) as u8;
            let g = ((val >> 8) & 0xFF) as u8;
            let b = ((val >> 16) & 0xFF) as u8;
            if r == 0 && g == 0 && b == 0 {
                None
            } else {
                Some((r, g, b))
            }
        };

        let mut found_accent: Option<(u8, u8, u8)> = None;

        // When taskbar accent coloring (`ColorPrevalence`) is active, `Explorer\Accent` holds the
        // exact taskbar hue (`AccentColorMenu` + 8-entry RGBA `AccentPalette`).
        if let Ok(acc_key) =
            hkcu.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent")
        {
            if state.taskbar_color_prevalence
                && let Ok(menu_abgr) = acc_key.get_value::<u32, _>("AccentColorMenu")
            {
                found_accent = decode_abgr(menu_abgr);
            }
            if found_accent.is_none()
                && let Ok(pal) = acc_key.get_raw_value("AccentPalette")
                && pal.bytes.len() >= 16
            {
                // Entry 3 (`bytes[12..15]`) is Windows 11's primary RGBA accent swatch.
                let (r, g, b) = (pal.bytes[12], pal.bytes[13], pal.bytes[14]);
                if r != 0 || g != 0 || b != 0 {
                    found_accent = Some((r, g, b));
                }
            }
            if found_accent.is_none()
                && let Ok(menu_abgr) = acc_key.get_value::<u32, _>("AccentColorMenu")
            {
                found_accent = decode_abgr(menu_abgr);
            }
        }

        if let Ok(dwm) = hkcu.open_subkey("Software\\Microsoft\\Windows\\DWM") {
            if found_accent.is_none()
                && let Ok(abgr) = dwm.get_value::<u32, _>("AccentColor")
            {
                found_accent = decode_abgr(abgr);
            }
            if found_accent.is_none()
                && let Ok(argb) = dwm.get_value::<u32, _>("ColorizationColor")
            {
                let r = ((argb >> 16) & 0xFF) as u8;
                let g = ((argb >> 8) & 0xFF) as u8;
                let b = (argb & 0xFF) as u8;
                if r != 0 || g != 0 || b != 0 {
                    found_accent = Some((r, g, b));
                }
            }
        }

        if let Some(rgb) = found_accent {
            state.accent_rgb = rgb;
        }
        state
    }
    #[cfg(not(windows))]
    {
        RawOsThemeState::default()
    }
}

fn clamp01(x: f32) -> f32 {
    x.clamp(0.0, 1.0)
}

fn mix_rgb(a: (f32, f32, f32), b: (f32, f32, f32), t: f32) -> (f32, f32, f32) {
    let k = clamp01(t);
    (
        a.0 + (b.0 - a.0) * k,
        a.1 + (b.1 - a.1) * k,
        a.2 + (b.2 - a.2) * k,
    )
}

fn to_u8_rgb(c: (f32, f32, f32)) -> (u8, u8, u8) {
    (
        (clamp01(c.0) * 255.0).round() as u8,
        (clamp01(c.1) * 255.0).round() as u8,
        (clamp01(c.2) * 255.0).round() as u8,
    )
}

fn rgb_to_hex(rgb: (u8, u8, u8)) -> String {
    format!("#{:02x}{:02x}{:02x}", rgb.0, rgb.1, rgb.2)
}

/// Derive a complete Material-You / Windows-Fluent tonal UI palette from the active OS accent color.
#[must_use]
pub fn derive_theme_palette(raw: RawOsThemeState) -> SystemThemePalette {
    let acc_f = (
        f32::from(raw.accent_rgb.0) / 255.0,
        f32::from(raw.accent_rgb.1) / 255.0,
        f32::from(raw.accent_rgb.2) / 255.0,
    );
    // Use light UI only when Windows Apps mode is Light AND the user hasn't forced a colored dark taskbar.
    let use_light = raw.apps_use_light_theme && !raw.taskbar_color_prevalence;

    if use_light {
        let base_bg = mix_rgb((0.955, 0.962, 0.980), acc_f, 0.11);
        let surface = mix_rgb((0.992, 0.994, 1.0), acc_f, 0.06);
        let surface_hover = mix_rgb((0.925, 0.936, 0.960), acc_f, 0.16);
        let pill = mix_rgb((0.915, 0.926, 0.955), acc_f, 0.15);
        let text = mix_rgb((0.10, 0.115, 0.15), acc_f, 0.08);
        let muted = mix_rgb((0.36, 0.39, 0.45), acc_f, 0.14);
        let acc_ui = mix_rgb(acc_f, (0.08, 0.10, 0.14), 0.14);

        SystemThemePalette {
            accent_hex: rgb_to_hex(raw.accent_rgb),
            bg_hex: rgb_to_hex(to_u8_rgb(base_bg)),
            surface_hex: rgb_to_hex(to_u8_rgb(surface)),
            surface_hover_hex: rgb_to_hex(to_u8_rgb(surface_hover)),
            pill_hex: rgb_to_hex(to_u8_rgb(pill)),
            text_hex: rgb_to_hex(to_u8_rgb(text)),
            text_muted_hex: rgb_to_hex(to_u8_rgb(muted)),
            accent_ui_hex: rgb_to_hex(to_u8_rgb(acc_ui)),
            on_accent_hex: "#ffffff".to_owned(),
            border_css: "rgba(15, 23, 42, 0.11)".to_owned(),
            tile_hover_css: "rgba(15, 23, 42, 0.07)".to_owned(),
            light_mode: true,
        }
    } else {
        let tint_boost = if raw.taskbar_color_prevalence {
            0.07
        } else {
            0.0
        };
        let base_bg = mix_rgb((0.102, 0.114, 0.142), acc_f, 0.17 + tint_boost);
        let surface = mix_rgb((0.148, 0.165, 0.204), acc_f, 0.21 + tint_boost);
        let surface_hover = mix_rgb((0.190, 0.210, 0.258), acc_f, 0.25 + tint_boost);
        let pill = mix_rgb((0.156, 0.174, 0.216), acc_f, 0.22 + tint_boost);
        let text = mix_rgb((0.935, 0.950, 0.980), acc_f, 0.05);
        let muted = mix_rgb((0.620, 0.652, 0.715), acc_f, 0.15);
        let acc_ui = mix_rgb(acc_f, (1.0, 1.0, 1.0), 0.42);
        let on_acc = mix_rgb((0.04, 0.05, 0.08), acc_f, 0.28);

        SystemThemePalette {
            accent_hex: rgb_to_hex(raw.accent_rgb),
            bg_hex: rgb_to_hex(to_u8_rgb(base_bg)),
            surface_hex: rgb_to_hex(to_u8_rgb(surface)),
            surface_hover_hex: rgb_to_hex(to_u8_rgb(surface_hover)),
            pill_hex: rgb_to_hex(to_u8_rgb(pill)),
            text_hex: rgb_to_hex(to_u8_rgb(text)),
            text_muted_hex: rgb_to_hex(to_u8_rgb(muted)),
            accent_ui_hex: rgb_to_hex(to_u8_rgb(acc_ui)),
            on_accent_hex: rgb_to_hex(to_u8_rgb(on_acc)),
            border_css: "rgba(255, 255, 255, 0.11)".to_owned(),
            tile_hover_css: "rgba(255, 255, 255, 0.09)".to_owned(),
            light_mode: false,
        }
    }
}

fn smoothstep(e0: f32, e1: f32, x: f32) -> f32 {
    let t = clamp01((x - e0) / (e1 - e0));
    t * t * (3.0 - 2.0 * t)
}

fn sd_round_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    let out_d = qx.max(0.0).hypot(qy.max(0.0));
    let in_d = qx.max(qy).min(0.0);
    out_d + in_d - r
}

fn alpha_over(
    dst_rgb: (f32, f32, f32),
    dst_a: f32,
    src_rgb: (f32, f32, f32),
    src_a: f32,
) -> ((f32, f32, f32), f32) {
    if src_a <= 0.0 {
        return (dst_rgb, dst_a);
    }
    let out_a = src_a + dst_a * (1.0 - src_a);
    if out_a <= 1e-6 {
        return ((0.0, 0.0, 0.0), 0.0);
    }
    let inv = 1.0 / out_a;
    let keep = dst_a * (1.0 - src_a);
    (
        (
            (src_rgb.0 * src_a + dst_rgb.0 * keep) * inv,
            (src_rgb.1 * src_a + dst_rgb.1 * keep) * inv,
            (src_rgb.2 * src_a + dst_rgb.2 * keep) * inv,
        ),
        out_a,
    )
}

/// Render the sleek thin-bezel Google Pixel Smartphone icon (`size_px × size_px`, RGBA8)
/// dynamically tinted to the user's live Windows 11 taskbar/accent color (`accent_rgb`).
#[must_use]
#[allow(clippy::approx_constant)]
pub fn render_smartphone_icon_rgba(size_px: u32, accent_rgb: (u8, u8, u8)) -> Vec<u8> {
    let n = size_px.max(16);
    let nf = n as f32;
    let aa = 2.2 / nf;

    let acc = (
        f32::from(accent_rgb.0) / 255.0,
        f32::from(accent_rgb.1) / 255.0,
        f32::from(accent_rgb.2) / 255.0,
    );
    let dark_base = (0.075_f32, 0.088_f32, 0.118_f32);
    let white = (1.0_f32, 1.0_f32, 1.0_f32);
    let acc_bright = mix_rgb(acc, white, 0.50);
    let acc_glow = mix_rgb(acc, white, 0.20);

    let mut out = vec![0u8; (n * n * 4) as usize];

    for y in 0..n {
        let v = ((y as f32 + 0.5) / nf) * 2.0 - 1.0;
        for x in 0..n {
            let u = ((x as f32 + 0.5) / nf) * 2.0 - 1.0;
            let mut rgb = (0.0_f32, 0.0_f32, 0.0_f32);
            let mut a = 0.0_f32;

            // 1. Outer Tonal Glass Squircle Badge
            let d_bg = sd_round_box(u, v, 0.90, 0.90, 0.42);
            let bg_cov = 1.0 - smoothstep(-aa, aa, d_bg);
            if bg_cov > 0.0 {
                let grad_t = clamp01((v + 0.9) / 1.8);
                let bg_top = mix_rgb(dark_base, acc, 0.46);
                let bg_bot = mix_rgb(dark_base, acc, 0.18);
                let mut bg_col = mix_rgb(bg_top, bg_bot, grad_t);
                let rad = clamp01(1.0 - (u * 1.1).hypot(v * 0.88) / 0.86);
                bg_col = mix_rgb(bg_col, acc_glow, rad * 0.24);

                let rim = 1.0 - smoothstep(0.0, aa * 2.2, (d_bg + aa * 1.05).abs());
                let rim_col = mix_rgb(acc_bright, white, clamp01(0.45 * (1.0 - grad_t)));
                bg_col = mix_rgb(bg_col, rim_col, rim * 0.60);
                (rgb, a) = alpha_over(rgb, a, bg_col, bg_cov);
            }

            // 2. Right-Edge Smartphone Hardware Buttons (Power + Volume Rocker)
            let d_pwr = sd_round_box(u - 0.324, v + 0.19, 0.022, 0.052, 0.012);
            let d_vol = sd_round_box(u - 0.324, v - 0.03, 0.022, 0.095, 0.012);
            let btn_cov = 1.0 - smoothstep(-aa, aa, d_pwr.min(d_vol));
            if btn_cov > 0.0 {
                let btn_col = mix_rgb((0.84, 0.87, 0.93), acc_bright, 0.25);
                (rgb, a) = alpha_over(rgb, a, btn_col, btn_cov);
            }

            // 3. Slim Google Pixel 10 Pro Metallic Frame
            let d_phone = sd_round_box(u, v, 0.318, 0.635, 0.138);
            let phone_cov = 1.0 - smoothstep(-aa, aa, d_phone);
            if phone_cov > 0.0 {
                let bezel_t = clamp01((u + v + 1.0) * 0.5);
                let bezel_end = mix_rgb((0.80, 0.84, 0.91), acc_bright, 0.25);
                let bezel_col = mix_rgb((0.98, 0.99, 1.0), bezel_end, bezel_t);
                (rgb, a) = alpha_over(rgb, a, bezel_col, phone_cov);
            }

            // 4. Edge-to-Edge Illuminated OLED Display
            let d_scr = sd_round_box(u, v, 0.268, 0.582, 0.100);
            let scr_cov = 1.0 - smoothstep(-aa, aa, d_scr);
            if scr_cov > 0.0 {
                let st = clamp01(((u / 0.27) * 0.38 + (v / 0.58) * 0.62 + 1.0) * 0.5);
                let scr_bot = mix_rgb((0.055, 0.065, 0.10), acc, 0.48);
                let mut scr_col = if st < 0.52 {
                    mix_rgb(acc_bright, acc_glow, st / 0.52)
                } else {
                    mix_rgb(acc_glow, scr_bot, (st - 0.52) / 0.48)
                };

                let band = (v + 0.10 - 0.22 * (u * 4.5).sin()) / 0.22;
                let aurora = (-band * band).exp();
                scr_col = mix_rgb(scr_col, white, aurora * 0.22);
                (rgb, a) = alpha_over(rgb, a, scr_col, scr_cov);

                // 5. Front-Camera Punch-Hole Dot
                let d_cam = u.hypot(v + 0.500) - 0.024;
                let cam_cov = (1.0 - smoothstep(-aa, aa, d_cam)) * scr_cov;
                if cam_cov > 0.0 {
                    (rgb, a) = alpha_over(rgb, a, (0.06, 0.07, 0.11), cam_cov * 0.92);
                }

                // 6. Top Lockscreen Pill + Frosted Notification Card
                let d_top_pill = sd_round_box(u - 0.035, v + 0.31, 0.135, 0.032, 0.032);
                let d_sub_pill = sd_round_box(u, v + 0.18, 0.185, 0.052, 0.036);
                let top_cov = (1.0 - smoothstep(-aa, aa, d_top_pill)) * scr_cov;
                let sub_cov = (1.0 - smoothstep(-aa, aa, d_sub_pill)) * scr_cov;
                if top_cov > 0.0 {
                    (rgb, a) = alpha_over(rgb, a, white, top_cov * 0.90);
                }
                if sub_cov > 0.0 {
                    (rgb, a) = alpha_over(rgb, a, white, sub_cov * 0.44);
                }

                // 7. Bottom Android Gesture Home Bar
                let d_bar = sd_round_box(u, v - 0.500, 0.105, 0.016, 0.016);
                let bar_cov = (1.0 - smoothstep(-aa, aa, d_bar)) * scr_cov;
                if bar_cov > 0.0 {
                    (rgb, a) = alpha_over(rgb, a, white, bar_cov * 0.94);
                }
            }

            let idx = ((y * n + x) * 4) as usize;
            out[idx] = (clamp01(rgb.0) * 255.0).round() as u8;
            out[idx + 1] = (clamp01(rgb.1) * 255.0).round() as u8;
            out[idx + 2] = (clamp01(rgb.2) * 255.0).round() as u8;
            out[idx + 3] = (clamp01(a) * 255.0).round() as u8;
        }
    }

    out
}

/// Encode a multi-resolution (`16, 24, 32, 48, 64, 256` px) 32-bit BGRA Windows `.ico` file
/// containing the SDF-anti-aliased `gbridge` Smartphone App Icon tinted to `accent_rgb`.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub fn encode_smartphone_app_ico(accent_rgb: (u8, u8, u8)) -> Vec<u8> {
    const SIZES: [u32; 6] = [16, 24, 32, 48, 64, 256];

    let mut payloads: Vec<(u32, Vec<u8>)> = Vec::with_capacity(SIZES.len());
    for size in SIZES {
        let rgba = render_smartphone_icon_rgba(size, accent_rgb);
        let xor_len = (size * size * 4) as usize;
        let and_row_bytes = (size as usize).div_ceil(32) * 4;
        let and_len = and_row_bytes * (size as usize);
        let mut dib = Vec::with_capacity(40 + xor_len + and_len);

        // BITMAPINFOHEADER (40 bytes, height doubled for XOR + AND masks per Win32 ICO spec)
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&(size as i32).to_le_bytes());
        dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());
        dib.extend_from_slice(&((xor_len + and_len) as u32).to_le_bytes());
        dib.extend_from_slice(&0i32.to_le_bytes());
        dib.extend_from_slice(&0i32.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());

        // Bottom-up 32-bit BGRA XOR mask
        for y in (0..size).rev() {
            for x in 0..size {
                let idx = ((y * size + x) * 4) as usize;
                dib.push(rgba[idx + 2]);
                dib.push(rgba[idx + 1]);
                dib.push(rgba[idx]);
                dib.push(rgba[idx + 3]);
            }
        }

        // Bottom-up 1-bpp DWORD-padded AND mask (1 = transparent where alpha == 0)
        let mut and_row = vec![0u8; and_row_bytes];
        for y in (0..size).rev() {
            and_row.fill(0);
            for x in 0..size {
                let alpha = rgba[((y * size + x) * 4 + 3) as usize];
                if alpha == 0 {
                    and_row[(x / 8) as usize] |= 1u8 << (7 - (x % 8));
                }
            }
            dib.extend_from_slice(&and_row);
        }

        payloads.push((size, dib));
    }

    let count = payloads.len();
    let header_and_dir_bytes = 6 + count * 16;
    let total_bytes: usize =
        header_and_dir_bytes + payloads.iter().map(|(_, d)| d.len()).sum::<usize>();
    let mut ico = Vec::with_capacity(total_bytes);

    // ICONDIR (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&(count as u16).to_le_bytes());

    let mut offset = header_and_dir_bytes;
    for (size, dib) in &payloads {
        let dim_byte = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim_byte);
        ico.push(dim_byte);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += dib.len();
    }

    for (_, dib) in payloads {
        ico.extend_from_slice(&dib);
    }

    ico
}

/// Write `<app_data_dir>/icons/gbridge-app-<rrggbb>.ico` for the current Windows 11 accent color,
/// prune stale previous-accent `.ico` files, and return the `DefaultIcon` registry value string.
#[must_use]
pub fn write_live_app_icon_resource(
    app_data_dir: &Path,
    accent_rgb: (u8, u8, u8),
) -> Option<String> {
    let icons_dir = app_data_dir.join("icons");
    std::fs::create_dir_all(&icons_dir).ok()?;
    let file_name = format!(
        "gbridge-app-{:02x}{:02x}{:02x}.ico",
        accent_rgb.0, accent_rgb.1, accent_rgb.2
    );
    let target = icons_dir.join(&file_name);

    if !target.is_file() {
        let ico_bytes = encode_smartphone_app_ico(accent_rgb);
        let tmp = icons_dir.join(format!("{file_name}.tmp"));
        if std::fs::write(&tmp, &ico_bytes).is_ok() {
            if std::fs::rename(&tmp, &target).is_err() {
                let _ = std::fs::remove_file(&tmp);
                std::fs::write(&target, &ico_bytes).ok()?;
            }
        } else {
            std::fs::write(&target, &ico_bytes).ok()?;
        }
    }

    if let Ok(entries) = std::fs::read_dir(&icons_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("gbridge-app-")
                && Path::new(name_str.as_ref())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("ico"))
                && name_str != file_name
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    Some(format_ico_for_default_icon_registry(&target))
}

#[must_use]
fn format_ico_for_default_icon_registry(ico_path: &Path) -> String {
    let raw = ico_path.to_string_lossy();
    if raw.contains(' ') {
        format!("\"{raw}\"")
    } else {
        raw.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_distinct_reddish_and_blue_palettes_and_renders_valid_rgba_icons() {
        let red_state = RawOsThemeState {
            accent_rgb: (212, 56, 66),
            apps_use_light_theme: false,
            system_uses_light_theme: false,
            taskbar_color_prevalence: true,
        };
        let blue_state = RawOsThemeState::default();

        let red_pal = derive_theme_palette(red_state);
        let blue_pal = derive_theme_palette(blue_state);
        assert_eq!(red_pal.accent_hex, "#d43842");
        assert_ne!(red_pal.bg_hex, blue_pal.bg_hex);
        assert_ne!(red_pal.accent_ui_hex, blue_pal.accent_ui_hex);

        let rgba = render_smartphone_icon_rgba(64, (212, 56, 66));
        assert_eq!(rgba.len(), 64 * 64 * 4);
        // Corners outside squircle are transparent, center screen pixel is opaque:
        assert_eq!(rgba[3], 0);
        let center_idx = ((32 * 64 + 32) * 4) as usize;
        assert_eq!(rgba[center_idx + 3], 255);
        // Reddish accent screen center must have R > B:
        assert!(rgba[center_idx] > rgba[center_idx + 2]);
    }

    #[test]
    fn encodes_valid_multi_res_ico_and_rotates_accent_icon_files() {
        let ico = encode_smartphone_app_ico((212, 56, 66));
        // ICONDIR: reserved=0, type=1, count=6
        assert_eq!(&ico[0..6], &[0, 0, 1, 0, 6, 0]);
        // First entry is 16x16, last (6th) entry is 256x256 (encoded as width=0, height=0)
        assert_eq!(ico[6], 16);
        assert_eq!(ico[7], 16);
        let sixth_entry_offset = 6 + 5 * 16;
        assert_eq!(ico[sixth_entry_offset], 0);
        assert_eq!(ico[sixth_entry_offset + 1], 0);

        let first_img_offset = u32::from_le_bytes([ico[18], ico[19], ico[20], ico[21]]) as usize;
        assert_eq!(first_img_offset, 6 + 6 * 16);
        // BITMAPINFOHEADER biSize == 40
        assert_eq!(
            u32::from_le_bytes([
                ico[first_img_offset],
                ico[first_img_offset + 1],
                ico[first_img_offset + 2],
                ico[first_img_offset + 3],
            ]),
            40
        );

        let tmp =
            std::env::temp_dir().join(format!("gbridge-ico-writer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let app_dir = tmp.join("User With Spaces").join("gbridge");
        let first_reg = write_live_app_icon_resource(&app_dir, (66, 133, 244)).expect("first");
        assert!(first_reg.starts_with('"') && first_reg.ends_with("gbridge-app-4285f4.ico\""));
        assert!(
            app_dir
                .join("icons")
                .join("gbridge-app-4285f4.ico")
                .is_file()
        );

        let second_reg = write_live_app_icon_resource(&app_dir, (212, 56, 66)).expect("second");
        assert!(second_reg.ends_with("gbridge-app-d43842.ico\""));
        assert!(
            app_dir
                .join("icons")
                .join("gbridge-app-d43842.ico")
                .is_file()
        );
        // Previous accent file was pruned cleanly so Windows Explorer never picks a stale hue:
        assert!(
            !app_dir
                .join("icons")
                .join("gbridge-app-4285f4.ico")
                .exists()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
