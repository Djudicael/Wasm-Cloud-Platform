use std::io::{BufWriter, Write as IoWrite};
use std::sync::mpsc::{self, SyncSender};

use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter, Registry};

use super::{LogFormat, LogOutput, LoggingConfig, NodeJsonFormatter, SamplingLayer};

/// Bounded queue depth for non-blocking file logging. Under severe disk I/O
/// stalls, excess log lines are dropped rather than blocking Tokio workers or
/// growing process RSS without bound.
const ASYNC_LOG_QUEUE_CAPACITY: usize = 8192;

pub enum LogWriter {
    Stdout,
    Stderr,
    File(SyncSender<Vec<u8>>),
}

pub fn build_log_writer(output: &LogOutput) -> Result<LogWriter, String> {
    match output {
        LogOutput::Stdout => Ok(LogWriter::Stdout),
        LogOutput::Stderr => Ok(LogWriter::Stderr),
        LogOutput::File { path } => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("failed to open log file {}: {}", path.display(), e))?;
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(ASYNC_LOG_QUEUE_CAPACITY);
            std::thread::Builder::new()
                .name("log-file-writer".to_string())
                .spawn(move || {
                    let mut writer = BufWriter::with_capacity(64 * 1024, file);
                    while let Ok(first) = rx.recv() {
                        let _ = writer.write_all(&first);
                        // Drain any additional queued lines before flushing once per batch.
                        let mut drained = 1usize;
                        while drained < 256 {
                            match rx.try_recv() {
                                Ok(chunk) => {
                                    let _ = writer.write_all(&chunk);
                                    drained += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = writer.flush();
                    }
                    let _ = writer.flush();
                })
                .map_err(|e| format!("failed to spawn log writer thread: {e}"))?;
            Ok(LogWriter::File(tx))
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogWriterGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        match self {
            LogWriter::Stdout => LogWriterGuard::Stdout(std::io::stdout()),
            LogWriter::Stderr => LogWriterGuard::Stderr(std::io::stderr()),
            LogWriter::File(tx) => LogWriterGuard::File(FileWriterGuard {
                tx,
                buf: Vec::with_capacity(256),
            }),
        }
    }
}

pub enum LogWriterGuard<'a> {
    Stdout(std::io::Stdout),
    Stderr(std::io::Stderr),
    File(FileWriterGuard<'a>),
}

pub struct FileWriterGuard<'a> {
    tx: &'a SyncSender<Vec<u8>>,
    buf: Vec<u8>,
}

impl Drop for FileWriterGuard<'_> {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let payload = std::mem::take(&mut self.buf);
            let _ = self.tx.try_send(payload);
        }
    }
}

impl<'a> IoWrite for FileWriterGuard<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let payload = std::mem::take(&mut self.buf);
            let _ = self.tx.try_send(payload);
        }
        Ok(())
    }
}

impl<'a> IoWrite for LogWriterGuard<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            LogWriterGuard::Stdout(w) => w.write(buf),
            LogWriterGuard::Stderr(w) => w.write(buf),
            LogWriterGuard::File(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            LogWriterGuard::Stdout(w) => w.flush(),
            LogWriterGuard::Stderr(w) => w.flush(),
            LogWriterGuard::File(w) => w.flush(),
        }
    }
}

/// Handle for hot-reloading log levels at runtime.
pub struct LogReloadHandle {
    reload: tracing_subscriber::reload::Handle<EnvFilter, Registry>,
}

impl LogReloadHandle {
    pub fn new(reload: tracing_subscriber::reload::Handle<EnvFilter, Registry>) -> Self {
        Self { reload }
    }

    pub fn update_levels(&self, directives: &str) -> Result<(), String> {
        let new_filter = EnvFilter::new(directives);
        self.reload.reload(new_filter).map_err(|e| e.to_string())
    }

    pub fn set_module_level(&self, module: &str, level: &str) -> Result<(), String> {
        let directive = format!("{}={}", module, level);
        let new_filter = self
            .reload
            .with_current(|current| {
                let current_str = current.to_string();
                let combined = if current_str.is_empty() {
                    directive.clone()
                } else {
                    format!("{},{}", current_str, directive)
                };
                EnvFilter::new(combined)
            })
            .map_err(|e| e.to_string())?;
        self.reload.reload(new_filter).map_err(|e| e.to_string())
    }
}

impl Clone for LogReloadHandle {
    fn clone(&self) -> Self {
        LogReloadHandle {
            reload: self.reload.clone(),
        }
    }
}

/// Initialize the structured logging subsystem.
pub fn init_logging(config: &LoggingConfig) -> LogReloadHandle {
    let mut directives = String::new();
    directives.push_str(&config.default_level);

    for (module, level) in &config.module_levels {
        directives.push_str(&format!(",{}={}", module, level));
    }

    let env_filter = if std::env::var("RUST_LOG").is_ok() {
        EnvFilter::from_default_env()
    } else {
        EnvFilter::new(&directives)
    };

    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(env_filter);
    let writer = build_log_writer(&config.output).unwrap_or_else(|e| {
        eprintln!("{e}; exiting");
        std::process::exit(1);
    });

    match config.format {
        LogFormat::Json => {
            let formatter = NodeJsonFormatter::new(config.node_id.clone(), config.include_source);
            let fmt_layer = tracing_subscriber::fmt::layer()
                .event_format(formatter)
                .with_writer(writer);

            let sampling_layer = if config.sampling_enabled {
                Some(SamplingLayer::new(
                    config.info_sample_rate,
                    config.debug_sample_rate,
                    config.trace_sample_rate,
                ))
            } else {
                None
            };

            Registry::default()
                .with(filter_layer)
                .with(tracing_subscriber::filter::filter_fn(super::safe_sdk_event))
                .with(fmt_layer)
                .with(sampling_layer)
                .init();
        }
        LogFormat::Text => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_thread_ids(false)
                .with_writer(writer);

            let sampling_layer = if config.sampling_enabled {
                Some(SamplingLayer::new(
                    config.info_sample_rate,
                    config.debug_sample_rate,
                    config.trace_sample_rate,
                ))
            } else {
                None
            };

            Registry::default()
                .with(filter_layer)
                .with(tracing_subscriber::filter::filter_fn(super::safe_sdk_event))
                .with(fmt_layer)
                .with(sampling_layer)
                .init();
        }
    }

    LogReloadHandle {
        reload: reload_handle,
    }
}
