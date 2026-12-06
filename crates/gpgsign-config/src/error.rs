use std::fmt;

/// Bounded diagnostic code. Parser prose, aliases, paths, document fragments
/// and configuration values are never retained or echoed by errors.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConfigError {
    code: &'static str,
}

impl ConfigError {
    pub(crate) const fn new(code: &'static str) -> Self {
        Self { code }
    }
    pub const fn code(self) -> &'static str {
        self.code
    }
}

impl fmt::Debug for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigError")
            .field("code", &self.code)
            .finish()
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code)
    }
}

impl std::error::Error for ConfigError {}

impl From<gpgsign_contracts::ContractError> for ConfigError {
    fn from(error: gpgsign_contracts::ContractError) -> Self {
        Self::new(error.code())
    }
}

pub type Result<T> = std::result::Result<T, ConfigError>;
