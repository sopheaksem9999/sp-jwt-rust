/// Where a code is sent, in the three forms the package needs: the channel, the normalized
/// address (hashed for comparison, never stored in clear) and a masked form safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpDestination {
    pub channel: String,
    pub normalized: String,
    pub masked: String,
    pub locale: Option<String>,
}

impl OtpDestination {
    /// Trimmed and lowercased; masked as `a***@domain` (`*` when there is no local part).
    pub fn email(raw: &str) -> Self {
        let normalized = raw.trim().to_lowercase();
        let (name, domain) = normalized.split_once('@').unwrap_or((&normalized, ""));
        let first = name.chars().next().unwrap_or('*');
        Self {
            channel: "email".to_owned(),
            masked: format!("{first}***@{domain}"),
            normalized,
            locale: None,
        }
    }

    /// All whitespace removed; masked as first four characters, `******`, last three. A number
    /// shorter than eight characters is masked entirely (the PHP form would repeat digits).
    pub fn phone(raw: &str, channel: &str) -> Self {
        let normalized: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let chars: Vec<char> = normalized.chars().collect();
        let masked = if chars.len() < 8 {
            "******".to_owned()
        } else {
            let head: String = chars[..4].iter().collect();
            let tail: String = chars[chars.len() - 3..].iter().collect();
            format!("{head}******{tail}")
        };
        Self {
            channel: channel.to_owned(),
            normalized,
            masked,
            locale: None,
        }
    }

    #[must_use]
    pub fn with_locale(mut self, locale: &str) -> Self {
        self.locale = Some(locale.to_owned());
        self
    }
}
