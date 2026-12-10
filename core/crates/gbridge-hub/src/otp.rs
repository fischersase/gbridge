//! Local zero-cloud 2FA / OTP verification code extractor (`FR-NOTIF-004`).
//!
//! Pure-Rust deterministic parser supporting English and German SMS/authenticator notifications
//! without external regex engines or network calls.

/// Keywords indicating an authentication / one-time verification code notification (EN + DE).
const OTP_KEYWORDS: &[&str] = &[
    "code",
    "otp",
    "passcode",
    "verification",
    "verify",
    "pin",
    "tan",
    "2fa",
    "mfa",
    "one-time",
    "one time",
    "security",
    "login",
    "sign-in",
    "sign in",
    "authenticate",
    "bestätigung",
    "bestaetigung",
    "verifizierung",
    "einmalcode",
    "sicherheitscode",
    "zugangscode",
    "anmeldecode",
    "freigabe",
    "einmal-passwort",
    "einmalpasswort",
];

/// Extract a 4–8 digit 2FA/OTP verification code from notification `title` and `body`.
///
/// Returns `None` when no authentication context is present or when numeric tokens belong to
/// phone numbers, dates/years, currency amounts, URLs, or long order numbers.
#[must_use]
pub fn extract_otp(title: &str, body: &str) -> Option<String> {
    let combined = format!("{title} {body}");

    // 1. High-confidence Google SMS prefix: `G-123456` (always 6 digits).
    if let Some(google_code) = extract_google_g_code(&combined) {
        return Some(google_code);
    }

    let lowered = combined.to_lowercase();
    if !OTP_KEYWORDS.iter().any(|kw| lowered.contains(kw)) {
        return None;
    }

    // 2. Scan whitespace-delimited tokens (ignoring URLs, phone numbers, dates, and currency).
    let tokens: Vec<&str> = combined.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        if is_url_token(raw)
            || is_date_token(raw)
            || is_currency_token(raw, tokens.get(idx + 1).copied())
        {
            continue;
        }
        if is_phone_prefix(raw) {
            continue;
        }

        // Handle split 3+3 or 4+4 codes across two tokens like "123 456" when preceded by keyword.
        if let Some(code) = parse_candidate_token(raw) {
            if is_adjacent_currency(
                tokens.get(idx.wrapping_sub(1)).copied(),
                tokens.get(idx + 1).copied(),
            ) {
                continue;
            }
            if is_probable_year(&code, idx, &tokens) {
                continue;
            }
            // Merge split 3-digit + 3-digit token pair ("482 917") if next token is also 3 digits.
            if code.len() == 3
                && let Some(next_raw) = tokens.get(idx + 1)
                && let Some(next_digits) = parse_pure_digits(next_raw)
                && next_digits.len() == 3
            {
                return Some(format!("{code}{next_digits}"));
            }
            if (4..=8).contains(&code.len()) {
                return Some(code);
            }
        }
    }

    None
}

fn extract_google_g_code(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for idx in 0..bytes.len() {
        if (bytes[idx] == b'G' || bytes[idx] == b'g')
            && idx + 7 < bytes.len()
            && bytes[idx + 1] == b'-'
        {
            let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let digits = &text[idx + 2..idx + 8];
            let next_ok = idx + 8 == bytes.len() || !bytes[idx + 8].is_ascii_alphanumeric();
            if prev_ok && next_ok && digits.bytes().all(|b| b.is_ascii_digit()) {
                return Some(digits.to_owned());
            }
        }
    }
    None
}

fn is_url_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.contains("://")
}

fn is_date_token(token: &str) -> bool {
    let trimmed = token
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.' && c != '/');
    let dots = trimmed.matches('.').count();
    let slashes = trimmed.matches('/').count();
    let dashes = trimmed.matches('-').count();
    dots >= 2 || slashes >= 2 || dashes >= 2
}

fn is_phone_prefix(token: &str) -> bool {
    let trimmed = token.trim_start_matches(['(', '[']);
    trimmed.starts_with('+')
        || (trimmed.starts_with("00") && trimmed.len() > 8)
        || (trimmed.starts_with("01") && trimmed.chars().filter(char::is_ascii_digit).count() >= 9)
}

fn is_currency_token(token: &str, next: Option<&str>) -> bool {
    let has_symbol = token.contains('$') || token.contains('€') || token.contains('£');
    if has_symbol {
        return true;
    }
    // Decimal currency like "12,99" or "48.50"
    let trimmed =
        token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ':' | ';' | '!'));
    if (trimmed.contains(',') || trimmed.contains('.'))
        && trimmed
            .split(['.', ','])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && trimmed.split(['.', ',']).count() == 2
    {
        return true;
    }
    if let Some(n) = next {
        let lower = n
            .trim_matches(|c: char| !c.is_ascii_alphabetic())
            .to_ascii_lowercase();
        if matches!(lower.as_str(), "eur" | "usd" | "gbp" | "chf" | "euro") {
            return true;
        }
    }
    false
}

fn is_adjacent_currency(prev: Option<&str>, next: Option<&str>) -> bool {
    let check = |tok: &str| {
        let lower = tok
            .trim_matches(|c: char| !c.is_ascii_alphabetic() && c != '$' && c != '€' && c != '£')
            .to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "eur" | "usd" | "gbp" | "chf" | "euro" | "$" | "€" | "£"
        )
    };
    prev.is_some_and(check) || next.is_some_and(check)
}

fn is_probable_year(digits: &str, idx: usize, tokens: &[&str]) -> bool {
    if digits.len() != 4 {
        return false;
    }
    let Ok(val) = digits.parse::<u16>() else {
        return false;
    };
    if !(1990..=2099).contains(&val) {
        return false;
    }
    let prev = idx
        .checked_sub(1)
        .and_then(|p| tokens.get(p))
        .map(|s| s.to_ascii_lowercase());
    matches!(
        prev.as_deref(),
        Some("in" | "year" | "jahr" | "since" | "seit" | "©" | "copyright")
    )
}

fn parse_pure_digits(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Parse a token as either contiguous digits (3..=8) or hyphenated split digits (`123-456` / `1234-5678`).
fn parse_candidate_token(raw: &str) -> Option<String> {
    // Strip wrapping punctuation like `(482917).`, `"482917"`, `Code:482917`.
    let candidate = raw.rsplit(':').next().unwrap_or(raw);
    let trimmed = candidate.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return ((3..=8).contains(&trimmed.len())).then(|| trimmed.to_owned());
    }

    // Allow a single internal hyphen splitting equal/grouped digits, e.g. `482-917` or `1234-5678`.
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        let joined = format!("{}{}", parts[0], parts[1]);
        if (4..=8).contains(&joined.len()) {
            return Some(joined);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_english_and_german_otp_codes() {
        assert_eq!(
            extract_otp("Google", "G-482917 is your Google verification code."),
            Some("482917".to_owned())
        );
        assert_eq!(
            extract_otp("GitHub", "Your sign-in verification code is 739201."),
            Some("739201".to_owned())
        );
        assert_eq!(
            extract_otp(
                "Sparkasse",
                "Ihr Sicherheitscode lautet 847-291 (gültig 5 Min)."
            ),
            Some("847291".to_owned())
        );
        assert_eq!(
            extract_otp("Bank TAN", "Freigabe-TAN: 12345678 für Ihre Überweisung"),
            Some("12345678".to_owned())
        );
        assert_eq!(
            extract_otp("PayPal", "Einmalcode: 482 917 — nicht weitergeben!"),
            Some("482917".to_owned())
        );
        assert_eq!(
            extract_otp("Signal", "Use 4-digit PIN 9042 to verify login"),
            Some("9042".to_owned())
        );
    }

    #[test]
    fn rejects_non_otp_numbers_currency_dates_phones_and_urls() {
        // No auth keyword at all
        assert_eq!(
            extract_otp("Parcel Delivery", "Your package 482917 arrives today."),
            None
        );
        // Currency / invoice amounts even if keyword present
        assert_eq!(
            extract_otp(
                "Security Receipt",
                "Login charge €4829 or 1250 EUR confirmed."
            ),
            None
        );
        // Phone numbers and URLs
        assert_eq!(
            extract_otp(
                "Security Alert",
                "Call +491704829172 or visit https://example.com/verify/482917"
            ),
            None
        );
        // Date & year false positives
        assert_eq!(
            extract_otp("Login Alert", "Signed in on 2026-12-01 in year 2026."),
            None
        );
        // Overlong order ID (> 8 digits)
        assert_eq!(
            extract_otp("Verification", "Reference number 123456789012 processed."),
            None
        );
    }
}
