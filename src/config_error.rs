use std::fmt;
use std::io;
use std::path::PathBuf;

#[derive(Debug)]
pub enum ConfigError {
    FileRead(PathBuf, io::Error),
    ConfigFileNotFound(PathBuf),
    /// TOML syntax, unknown keys, wrong types and unparsable sizes.
    FileParse(PathBuf, String),
    EffectiveEmpty,
    OutOfRange {
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
    PsiConfig(String),
    PsiUnavailable(String),
    Pattern {
        field: &'static str,
        index: usize,
        pattern: String,
        message: String,
    },
    InvalidPercent(String, f32),
    InvalidRatio(String, f32),
    MemInfoUnavailable,
    /// Swap/zram levels that depend on a RAM level that isn't set.
    RamGate(String),
}

impl ConfigError {
    pub fn exit_code(&self) -> i32 {
        match self {
            ConfigError::FileRead(..) | ConfigError::ConfigFileNotFound(_) => 2,
            ConfigError::FileParse(..) => 3,
            ConfigError::EffectiveEmpty => 4,
            ConfigError::OutOfRange { .. } => 5,
            ConfigError::MemInfoUnavailable => 6,
            ConfigError::PsiConfig(_) => 7,
            ConfigError::PsiUnavailable(_) => 8,
            ConfigError::Pattern { .. } => 9,
            ConfigError::InvalidPercent(..) | ConfigError::InvalidRatio(..) => 11,
            ConfigError::RamGate(_) => 12,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::FileRead(path, e) => write!(f, "Error reading config file {path:?}: {e}"),
            ConfigError::ConfigFileNotFound(path) => {
                write!(f, "Config file specified but not found: {path:?}")
            }
            ConfigError::FileParse(path, e) => write!(f, "Error parsing config file {path:?}: {e}"),
            ConfigError::EffectiveEmpty => {
                write!(
                    f,
                    "Configuration is effectively empty (no metrics enabled)."
                )
            }
            ConfigError::OutOfRange {
                field,
                value,
                min,
                max,
            } => {
                write!(f, "{field} must be between {min} and {max}, got {value}")
            }
            ConfigError::PsiConfig(e) => write!(f, "PSI configuration error: {e}"),
            ConfigError::PsiUnavailable(e) => {
                write!(
                    f,
                    "PSI enabled but /proc/pressure/memory is not usable: {e}"
                )
            }
            ConfigError::Pattern {
                field,
                index,
                pattern,
                message,
            } => {
                write!(
                    f,
                    "Invalid pattern in {field}: entry {index} ('{pattern}'): {message}"
                )
            }
            ConfigError::InvalidPercent(field, val) => {
                write!(f, "{field} must be between 0 and 100, got {val}")
            }
            ConfigError::InvalidRatio(field, val) => {
                write!(f, "{field} must be between 0 and 1, got {val}")
            }
            ConfigError::MemInfoUnavailable => {
                write!(f, "Cannot read total RAM from /proc/meminfo")
            }
            ConfigError::RamGate(e) => write!(f, "Swap/zram configuration error: {e}"),
        }
    }
}
