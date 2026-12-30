//! Lightweight rotating structured logger (zero external crates).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" | "dbg" => Ok(Self::Debug),
            other => Err(format!("invalid log level '{other}' (expected error|warn|info|debug)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    pub fn config_name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

/// Converts Unix epoch milliseconds to `YYYY-MM-DDTHH:MM:SS.mmmZ` (Howard Hinnant's algorithm).
pub fn format_utc_iso(epoch_ms: u128) -> String {
    let total_secs = (epoch_ms / 1000) as i64;
    let ms = (epoch_ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z")
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub struct Logger {
    level: LogLevel,
    path: Option<String>,
    file: Option<File>,
    cur_size: u64,
    max_bytes: u64,
    stderr_enabled: bool,
}

impl Logger {
    pub fn new(level: LogLevel, path: Option<String>, max_kb: u64) -> io::Result<Self> {
        let max_bytes = max_kb.max(16) * 1024;
        let (file, cur_size) = match path.as_deref() {
            Some(p) => {
                if let Some(parent) = Path::new(p).parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let f = OpenOptions::new().create(true).append(true).open(p)?;
                let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
                (Some(f), sz)
            }
            None => (None, 0),
        };
        Ok(Self {
            level,
            path,
            file,
            cur_size,
            max_bytes,
            stderr_enabled: true,
        })
    }

    pub fn log(&mut self, level: LogLevel, tag: &str, msg: &str) {
        if level > self.level {
            return;
        }
        let line = format!(
            "{} [{:<5}] [{}] {}\n",
            format_utc_iso(now_ms()),
            level.as_str(),
            tag,
            msg
        );
        self.write_raw(&line, level);
    }

    pub fn error(&mut self, tag: &str, msg: &str) {
        self.log(LogLevel::Error, tag, msg);
    }

    pub fn warn(&mut self, tag: &str, msg: &str) {
        self.log(LogLevel::Warn, tag, msg);
    }

    pub fn info(&mut self, tag: &str, msg: &str) {
        self.log(LogLevel::Info, tag, msg);
    }

    pub fn debug(&mut self, tag: &str, msg: &str) {
        self.log(LogLevel::Debug, tag, msg);
    }

    fn write_raw(&mut self, line: &str, level: LogLevel) {
        // Keep stderr (captured by procd -> logread) clean of high-frequency DEBUG ticks.
        if self.stderr_enabled && level <= LogLevel::Info {
            let _ = io::stderr().write_all(line.as_bytes());
        }

        if let Some(path) = self.path.clone() {
            if self.cur_size + line.len() as u64 > self.max_bytes {
                self.rotate(&path);
            }
            if let Some(f) = self.file.as_mut() {
                if f.write_all(line.as_bytes()).is_ok() {
                    let _ = f.flush();
                    self.cur_size = self.cur_size.saturating_add(line.len() as u64);
                }
            }
        }
    }

    fn rotate(&mut self, path: &str) {
        self.file = None;
        let backup = format!("{path}.1");
        let _ = fs::remove_file(&backup);
        let _ = fs::rename(path, &backup);
        match OpenOptions::new().create(true).truncate(true).write(true).open(path) {
            Ok(f) => {
                self.file = Some(f);
                self.cur_size = 0;
            }
            Err(_) => {
                self.cur_size = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn formats_utc_iso_accurately() {
        assert_eq!(format_utc_iso(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z (leap year)
        assert_eq!(format_utc_iso(1_709_210_096_789), "2024-02-29T12:34:56.789Z");
        // 2026-12-30T04:00:00.005Z
        assert_eq!(format_utc_iso(1_798_603_200_005), "2026-12-30T04:00:00.005Z");
    }

    #[test]
    fn parses_log_levels_and_filters() {
        assert_eq!(LogLevel::parse("error").unwrap(), LogLevel::Error);
        assert_eq!(LogLevel::parse("WARNING").unwrap(), LogLevel::Warn);
        assert_eq!(LogLevel::parse("info").unwrap(), LogLevel::Info);
        assert_eq!(LogLevel::parse("debug").unwrap(), LogLevel::Debug);
        assert!(LogLevel::parse("verbose").is_err());
    }

    #[test]
    fn rotates_log_file_when_exceeding_limit() {
        let dir = env::temp_dir().join(format!("linksense-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("linksense.log");
        let backup = dir.join("linksense.log.1");
        let mut lg = Logger::new(LogLevel::Info, Some(path.to_string_lossy().into_owned()), 16).unwrap();
        lg.stderr_enabled = false;

        let payload = "x".repeat(200);
        for i in 0..120 {
            lg.info("test", &format!("seq={i} {payload}"));
        }

        assert!(path.exists());
        assert!(backup.exists());
        let cur_len = fs::metadata(&path).unwrap().len();
        let bak_len = fs::metadata(&backup).unwrap().len();
        assert!(cur_len <= 16 * 1024);
        assert!(bak_len <= 16 * 1024);
        let _ = fs::remove_dir_all(&dir);
    }
}
