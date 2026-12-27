//! Timeline formatters: Sleuth Kit `mactime` 11-field bodyfile, CSV with MACB columns, and text.

use crate::fs_ext::history::Event;
use std::io::{self, Write};

fn format_bodyfile_name(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '|' => out.push_str("%7C"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_mode(event: &Event) -> String {
    let Some(attrs) = &event.attributes else {
        return "0".into();
    };
    let mode = attrs.mode;
    let kind = match mode & 0xf000 {
        0x8000 => '-',
        0x4000 => 'd',
        0xa000 => 'l',
        0x1000 => 'p',
        0x2000 => 'c',
        0x6000 => 'b',
        0xc000 => 's',
        _ => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(kind);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// Write events in Sleuth Kit `mactime` 11-field pipe-delimited bodyfile format:
/// `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`.
pub(crate) fn write_bodyfile(
    out: &mut impl Write,
    rows: &[(Event, Option<&str>)],
) -> io::Result<()> {
    for (e, md5) in rows {
        let md5_str = md5.unwrap_or("0");
        let name = format_bodyfile_name(&e.path);
        let inode = e.ino.unwrap_or(0);
        let mode = format_mode(e);
        let uid = e.uid.unwrap_or(0);
        let gid = e.attributes.as_ref().map_or(0, |a| a.gid);
        let atime = e.atime.unwrap_or(0);
        let mtime = e.mtime.unwrap_or(0);
        let ctime = e.ctime.unwrap_or(0);
        let crtime = e.crtime.unwrap_or(0);
        writeln!(
            out,
            "{md5_str}|{name}|{inode}|{mode}|{uid}|{gid}|{}|{atime}|{mtime}|{ctime}|{crtime}",
            e.size
        )?;
    }
    Ok(())
}

/// Write CSV timeline rows preserving trailing `status,name_status` for backwards compatibility
/// while adding full MACB (`atime,mtime,ctime,crtime`) Unix-second columns.
pub(crate) fn write_csv(out: &mut impl Write, events: &[Event]) -> io::Result<()> {
    writeln!(
        out,
        "commit_time,seq,inode,name,path,uid,size,atime,mtime,ctime,crtime,status,name_status"
    )?;
    for e in events {
        writeln!(
            out,
            "{},{},{},\"{}\",\"{}\",{},{},{},{},{},{},{},{}",
            e.commit_time
                .map(|n| n.to_string())
                .or_else(|| e.deleted_at.map(|n| n.to_string()))
                .unwrap_or_default(),
            e.deleted_seq.map(|n| n.to_string()).unwrap_or_default(),
            e.ino.map(|n| n.to_string()).unwrap_or_default(),
            e.name.replace('"', "\"\""),
            e.path.replace('"', "\"\""),
            e.uid.map(|n| n.to_string()).unwrap_or_default(),
            e.size,
            e.atime.map(|n| n.to_string()).unwrap_or_default(),
            e.mtime.map(|n| n.to_string()).unwrap_or_default(),
            e.ctime.map(|n| n.to_string()).unwrap_or_default(),
            e.crtime.map(|n| n.to_string()).unwrap_or_default(),
            e.status,
            e.evidence.name_status.as_str()
        )?;
    }
    Ok(())
}

/// Write human-readable timeline lines with MACB summary.
pub(crate) fn write_text(out: &mut impl Write, events: &[Event]) -> io::Result<()> {
    for e in events {
        let fmt = |v: Option<i64>| v.map_or_else(|| "-".into(), |t| t.to_string());
        writeln!(
            out,
            "{}  {}  {} bytes  A={} M={} C={} B={}  {}",
            e.status,
            e.evidence.name_status.as_str(),
            e.size,
            fmt(e.atime),
            fmt(e.mtime),
            fmt(e.ctime),
            fmt(e.crtime),
            e.path
        )?;
    }
    Ok(())
}
