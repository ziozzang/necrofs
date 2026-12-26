//! Progress counters are scoped to one command; piped human output is rate limited across phases.
//! The terminal screen reads the same counters through a Monitor, which can also stop the work.
use crate::error::Result;
use std::{
    cell::Cell,
    io::{self, IsTerminal, Write},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// Counters shared by one background job and the screen that displays it.
#[derive(Default)]
pub(crate) struct Monitor {
    stop: AtomicBool,
    done: AtomicU64,
    bytes: AtomicU64,
    found: AtomicU64,
    unreadable: AtomicU64,
    phases: Mutex<Vec<Started>>,
    /// Stop when this phase begins, to interrupt work at a known place.
    #[cfg(test)]
    pub(crate) stop_at: Mutex<Option<&'static str>>,
}

/// A phase that has begun. Its counter belongs to the monitor while it is the last one.
#[derive(Clone, Copy)]
pub(crate) struct Started {
    pub name: &'static str,
    pub total: u64,
    pub at: Instant,
}

/// Counter values read together for one frame.
pub(crate) struct Reading {
    pub phases: Vec<Started>,
    pub done: u64,
    pub bytes: u64,
    pub found: u64,
    pub unreadable: u64,
}

impl Monitor {
    /// Ask the job to stop at its next counter update or output block.
    pub(crate) fn stop(&self) {
        self.stop.store(true, Relaxed);
    }
    pub(crate) fn stopped(&self) -> bool {
        self.stop.load(Relaxed)
    }
    pub(crate) fn read(&self) -> Reading {
        let phases = self.phases.lock().unwrap_or_else(PoisonError::into_inner);
        Reading {
            phases: phases.clone(),
            done: self.done.load(Relaxed),
            bytes: self.bytes.load(Relaxed),
            found: self.found.load(Relaxed),
            unreadable: self.unreadable.load(Relaxed),
        }
    }
    fn begin(&self, name: &'static str, total: u64) {
        let mut phases = self.phases.lock().unwrap_or_else(PoisonError::into_inner);
        phases.push(Started {
            name,
            total,
            at: Instant::now(),
        });
        self.done.store(0, Relaxed);
        #[cfg(test)]
        if *self.stop_at.lock().unwrap() == Some(name) {
            self.stop();
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.stopped() {
            // Not ErrorKind::Interrupted, which std::io would retry.
            return Err(io::Error::other("stopped at the user's request"));
        }
        Ok(())
    }
}

/// Passes bytes through unchanged. Under a monitor it counts them and honors a stop request.
pub(crate) struct Watched<'a, W> {
    monitor: Option<&'a Monitor>,
    inner: W,
}

impl<W: Write> Write for Watched<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(monitor) = self.monitor {
            monitor.check()?;
            monitor.bytes.fetch_add(bytes.len() as u64, Relaxed);
        }
        self.inner.write_all(bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct Progress {
    agent: bool,
    terminal: bool,
    last_human: Cell<Option<Instant>>,
    line_open: Cell<bool>,
    monitor: Option<Arc<Monitor>>,
}

impl Progress {
    pub(crate) fn new(agent: bool) -> Self {
        Self {
            agent,
            terminal: io::stderr().is_terminal(),
            last_human: Cell::new(None),
            line_open: Cell::new(false),
            monitor: None,
        }
    }

    /// Report to the terminal screen only. Nothing is printed.
    pub(crate) fn monitored(monitor: Arc<Monitor>) -> Self {
        Self {
            agent: false,
            terminal: false,
            last_human: Cell::new(None),
            line_open: Cell::new(false),
            monitor: Some(monitor),
        }
    }

    /// Tell the screen how many candidates are known so far.
    pub(crate) fn found(&self, count: usize) {
        if let Some(monitor) = &self.monitor {
            monitor.found.store(count as u64, Relaxed);
        }
    }

    /// Tell the screen how many source ranges could not be read so far.
    pub(crate) fn unreadable(&self, ranges: usize) {
        if let Some(monitor) = &self.monitor {
            monitor.unreadable.store(ranges as u64, Relaxed);
        }
    }

    pub(crate) fn watch<W: Write>(&self, inner: W) -> Watched<'_, W> {
        Watched {
            monitor: self.monitor.as_deref(),
            inner,
        }
    }

    pub(crate) fn phase(
        &self,
        name: &'static str,
        label: &'static str,
        total: u64,
    ) -> Result<Phase<'_>> {
        if let Some(monitor) = &self.monitor {
            monitor.begin(name, total);
        }
        let mut phase = Phase {
            output: self,
            name,
            label,
            total,
            last: None,
            done: 0,
        };
        phase.set(0)?;
        Ok(phase)
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.line_open.get() {
            let _ = writeln!(io::stderr().lock());
        }
    }
}

pub(crate) struct Phase<'a> {
    output: &'a Progress,
    name: &'static str,
    label: &'static str,
    total: u64,
    last: Option<(u64, Instant)>,
    done: u64,
}

impl Phase<'_> {
    pub(crate) fn watch<W: Write>(&self, inner: W) -> Watched<'_, W> {
        self.output.watch(inner)
    }

    pub(crate) fn advance(&mut self) -> Result<()> {
        self.set(self.done + 1)
    }

    pub(crate) fn set(&mut self, done: u64) -> Result<()> {
        self.done = done;
        let p = self.output;
        if let Some(monitor) = &p.monitor {
            monitor.done.store(done, Relaxed);
            monitor.check()?;
            return Ok(());
        }
        let percent = (u128::from(done) * 100)
            .checked_div(u128::from(self.total))
            .unwrap_or(100) as u64;
        let now = Instant::now();
        if p.agent {
            if self.last.is_some_and(|(last, at)| {
                last == percent && now.duration_since(at) < Duration::from_secs(3)
            }) {
                return Ok(());
            }
            crate::json(
                &serde_json::json!({"event":"progress","phase":self.name,"done":done,"total":self.total}),
            )?;
        } else {
            let interval = if p.terminal {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(3)
            };
            if !(p.terminal && (self.last.is_none() || done == self.total))
                && p.last_human
                    .get()
                    .is_some_and(|at| now.duration_since(at) < interval)
            {
                return Ok(());
            }
            let mut err = io::stderr().lock();
            if p.terminal {
                let filled = (percent.min(100) / 5) as usize;
                let line = format!(
                    "{} [{:<20}] {:3}%  {}/{}",
                    self.label,
                    "=".repeat(filled),
                    percent,
                    done,
                    self.total
                );
                write!(err, "\r{line}\x1b[K")?;
                p.line_open.set(done != self.total);
                if done == self.total {
                    writeln!(err)?;
                }
                err.flush()?;
            } else {
                writeln!(err, "{}  {}%  {}/{}", self.label, percent, done, self.total)?;
            }
            p.last_human.set(Some(now));
        }
        self.last = Some((percent, now));
        Ok(())
    }
}
