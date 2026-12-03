//! [`Secret`]: a string that never appears in `Debug`, `Display` or serialized output.

use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

/// A secret value (hash key, key material, test code). `Debug` and `Display` print `[redacted]`;
/// it has no `Serialize`. Read the value deliberately with [`Secret::expose`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret text. Never log or return it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes (validation only, never the value).
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl FromStr for Secret {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_and_display_are_redacted() {
        assert_eq!(format!("{:?}", Secret::new("abc")), "Secret([redacted])");
        assert!(!format!("{}", Secret::new("abc")).contains("abc"));
        assert_eq!(Secret::new("abc").expose(), "abc");
    }
}
