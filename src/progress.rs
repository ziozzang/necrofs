//! Progress counters are scoped to one command; piped human output is rate limited across phases.
use crate::error::Result;
use std::{
    cell::Cell,
    io::{self, IsTerminal, Write},
    time::{Duration, Instant},
};

pub(crate) struct Progress {
    agent: bool,
    terminal: bool,
    last_human: Cell<Option<Instant>>,
    line_open: Cell<bool>,
}

impl Progress {
    pub(crate) fn new(agent: bool) -> Self {
        Self {
            agent,
            terminal: io::stderr().is_terminal(),
            last_human: Cell::new(None),
            line_open: Cell::new(false),
        }
    }

    pub(crate) fn phase(
        &self,
        name: &'static str,
        label: &'static str,
        total: u64,
    ) -> Result<Phase<'_>> {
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
    pub(crate) fn advance(&mut self) -> Result<()> {
        self.set(self.done + 1)
    }

    pub(crate) fn set(&mut self, done: u64) -> Result<()> {
        self.done = done;
        let p = self.output;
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
