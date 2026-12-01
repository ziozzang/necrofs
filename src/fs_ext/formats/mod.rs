//! Bounded format and boundary inference for maps with no inode length.
use super::content::{Text, check_compressed, hdf_size, npy_header, npy_layout};
use crate::error::Result;
use flate2::Decompress;

#[cfg(test)]
mod tests;

pub(super) struct Analysis {
    pub ext: &'static str,
    pub size: Option<u64>,
    pub complete: bool,
    pub variables: Vec<String>,
}
impl Analysis {
    fn new(ext: &'static str, size: Option<u64>) -> Self {
        Self {
            ext,
            size,
            complete: size.is_some(),
            variables: Vec::new(),
        }
    }
}
pub(super) const HDF: &[u8] = b"\x89HDF\r\n\x1a\n";
type ReadAt<'a> = dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a;

fn code_ext(first: &[u8]) -> Option<&'static str> {
    let prefix = first.split(|&b| b == 0).next()?;
    let text = match std::str::from_utf8(prefix) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(prefix.get(..e.valid_up_to())?).ok()?
        }
        Err(_) => return None,
    };
    let text = text.trim_start_matches('\u{feff}');
    let head = text.lines().next()?.trim();
    if head.starts_with("#!") {
        if head.contains("python") {
            return Some("py");
        }
        if head.contains("Rscript") {
            return Some("R");
        }
        if head.ends_with("sh") {
            return Some("sh");
        }
    }
    for line in text.lines().take(32).map(str::trim) {
        if line.contains("<-")
            || line.contains("library(")
            || line.starts_with("print(")
                && line
                    .as_bytes()
                    .windows(3)
                    .any(|w| w[0].is_ascii_digit() && w[1] == b':' && w[2].is_ascii_digit())
        {
            return Some("R");
        }
        if ["function ", "disp(", "%"]
            .iter()
            .any(|p| line.starts_with(p))
        {
            return Some("m");
        }
        if ["echo ", "export ", "set -", "source "]
            .iter()
            .any(|p| line.starts_with(p))
        {
            return Some("sh");
        }
        if [
            "print(",
            "def ",
            "import ",
            "from ",
            "class ",
            "if __name__",
        ]
        .iter()
        .any(|p| line.starts_with(p))
        {
            return Some("py");
        }
    }
    // A printable, line-oriented prefix can support text even when its language is ambiguous.
    (text.contains('\n') && text.chars().any(char::is_alphabetic)).then_some("txt")
}
fn text_size(
    first: &[u8],
    limit: u64,
    read: &mut ReadAt<'_>,
    ext: &'static str,
) -> Result<Option<Analysis>> {
    let mut text = Text::default();
    let mut pos = 0u64;
    let mut valid_end = 0;
    let mut block = first.to_vec();
    // Bound ambiguous text runs even on images containing no terminator.
    let limit = limit.min(64 << 20);
    loop {
        let n = block.iter().position(|&b| b == 0).unwrap_or(block.len());
        text.feed(&block[..n]);
        if text.invalid {
            break;
        }
        let end = pos + n as u64;
        if n < block.len() {
            if !text.finished() || block[n..].iter().any(|&b| b != 0) {
                break;
            }
            return Ok(Some(Analysis::new(ext, Some(end))));
        }
        pos = end;
        if text.finished() {
            valid_end = pos;
        }
        if pos >= limit {
            break;
        }
        block = read(pos, first.len().min((limit - pos) as usize))?;
        if block.is_empty() {
            break;
        }
    }
    Ok((valid_end > 0).then(|| Analysis {
        ext,
        size: Some(valid_end),
        complete: false,
        variables: Vec::new(),
    }))
}
fn u32_at(b: &[u8], le: bool) -> Option<u32> {
    let bytes = *b.first_chunk::<4>()?;
    Some(if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}
fn variable(b: &[u8], le: bool) -> Option<String> {
    let mut cursor = b;
    for kind in [6, 5, 1] {
        let tag = u32_at(cursor, le)?;
        let small = tag >> 16;
        if tag & 0xffff != kind || small > 4 {
            return None;
        }
        let (at, n, span) = if small == 0 {
            let n = u32_at(cursor.get(4..)?, le)? as usize;
            (8, n, 8usize.checked_add(n.checked_next_multiple_of(8)?)?)
        } else {
            (4, small as usize, 8)
        };
        if kind == 1 {
            if n == 0 || n > 255 {
                return None;
            }
            let name = std::str::from_utf8(cursor.get(at..at + n)?).ok()?;
            return (!name.chars().any(char::is_control)).then(|| name.to_owned());
        }
        cursor = cursor.get(span..)?;
    }
    None
}
// Read the complete outer frame, retaining only enough bytes for its variable name.
fn matrix_prefix(
    read: &mut ReadAt<'_>,
    at: u64,
    span: u64,
    compressed: bool,
    le: bool,
    expanded: &mut u64,
) -> Result<Option<Vec<u8>>> {
    let mut decoder = compressed.then(|| Decompress::new(true));
    let mut prefix = Vec::new();
    let mut pos = 0;
    while pos < span {
        let n = (span - pos).min(65536) as usize;
        let data = read(at + pos, n)?;
        if data.len() != n {
            return Ok(None);
        }
        pos += n as u64;
        let mut retain = |chunk: &[u8]| {
            let keep = (4096 - prefix.len()).min(chunk.len());
            prefix.extend_from_slice(&chunk[..keep]);
        };
        if let Some(decoder) = &mut decoder {
            if !check_compressed(decoder, &data, pos == span, expanded, 32 << 20, retain) {
                return Ok(None);
            }
        } else {
            retain(&data);
        }
    }
    if let Some(decoder) = decoder {
        let length = prefix.get(4..).and_then(|b| u32_at(b, le));
        if u32_at(&prefix, le) != Some(14)
            || length.is_none_or(|n| decoder.total_out() != 8 + u64::from(n).next_multiple_of(8))
        {
            return Ok(None);
        }
        prefix.drain(..8);
    }
    Ok(Some(prefix))
}

fn matlab(first: &[u8], limit: u64, read: &mut ReadAt<'_>) -> Result<Option<Analysis>> {
    let le = match first.get(124..128) {
        Some(b"\0\x01IM") => true,
        Some(b"\x01\0MI") => false,
        _ => return Ok(None),
    };
    let mut end = 128u64;
    let mut variables = Vec::new();
    let mut frames = 0;
    let mut structural = true;
    let mut expanded = 0;
    while end < limit && frames < 65536 {
        let requested = (limit - end).min(8) as usize;
        let tag = read(end, requested)?;
        if tag.len() < requested {
            structural = false;
            break;
        }
        let Some(kind @ (14 | 15)) = u32_at(&tag, le) else {
            structural &= tag.iter().all(|b| *b == 0);
            // Zero padding is plausible only through the rest of this block.
            let bs = first.len() as u64;
            let tail = (end.next_multiple_of(bs) - end).min(limit - end) as usize;
            if structural && tail > tag.len() {
                let padding = read(end + tag.len() as u64, tail - tag.len())?;
                structural &= padding.len() == tail - tag.len() && padding.iter().all(|b| *b == 0);
            }
            break;
        };
        let Some(n) = tag.get(4..).and_then(|b| u32_at(b, le)).filter(|n| *n >= 6) else {
            structural = false;
            break;
        };
        let at = end + 8;
        let span = if kind == 15 {
            u64::from(n)
        } else {
            u64::from(n).next_multiple_of(8)
        };
        // Bound both the bytes inspected and the work spent inflating one file.
        if span > limit - at || at + span > 64 << 20 {
            structural = false;
            break;
        }
        let Some(prefix) = matrix_prefix(read, at, span, kind == 15, le, &mut expanded)? else {
            structural = false;
            break;
        };
        let name = variable(&prefix, le);
        structural &= name.is_some();
        if let Some(name) = name
            && variables.len() < 256
        {
            variables.push(name)
        }
        frames += 1;
        end = at + span;
    }
    Ok((frames != 0).then_some(Analysis {
        ext: "mat",
        size: Some(end),
        complete: structural && frames < 65536,
        variables,
    }))
}

/// Infer the format and logical length. The reader returns a short slice at gaps or EOF.
pub(super) fn analyze(
    first: &[u8],
    limit: u64,
    cross_block: bool,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>>,
) -> Result<Option<Analysis>> {
    let first = &first[..first
        .len()
        .min(usize::try_from(limit).unwrap_or(usize::MAX))];
    if first.starts_with(b"\x93NUMPY") {
        let Some((_, end)) =
            npy_header(first).filter(|(_, end)| *end <= 65536 && *end as u64 <= limit)
        else {
            return Ok(None);
        };
        let header = read(0, end)?;
        let Some(size) = npy_layout(&header) else {
            return Ok(None);
        };
        if let Some(n) = size
            && (n > limit || read(n - 1, 1)?.len() != 1)
        {
            return Ok(None);
        }
        return Ok(Some(Analysis::new("npy", size)));
    }
    if first.starts_with(b"MATLAB 5.0 MAT-file") {
        return matlab(first, limit, &mut read);
    }
    let mat73 = first.starts_with(b"MATLAB 7.3 MAT-file");
    for offset in [0, 512, 1024, 2048] {
        if mat73 && offset != 512 {
            continue;
        }
        let matches = match first.get(offset..offset + 8) {
            Some(sig) => sig == HDF,
            None if cross_block && (offset + 8) as u64 <= limit => read(offset as u64, 8)? == HDF,
            None => false,
        };
        if !matches {
            continue;
        }
        let prefix = read(0, ((offset + 96) as u64).min(limit) as usize)?;
        if let Some(size) =
            hdf_size(&prefix, offset).filter(|n| *n > offset as u64 + 32 && *n <= limit)
            && read(size - 1, 1)?.len() == 1
        {
            return Ok(Some(Analysis::new(
                if mat73 { "mat" } else { "h5" },
                Some(size),
            )));
        }
    }
    if mat73 {
        return Ok(None);
    }
    match code_ext(first) {
        Some(ext) => text_size(first, limit, &mut read, ext),
        None => Ok(None),
    }
}
