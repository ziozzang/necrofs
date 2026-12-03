//! Conservative format checks on the reconstructed byte stream. Payload formats
//! without a stored checksum cannot authenticate individual scientific values.

#[derive(Default)]
pub(super) struct Text {
    buffer: Vec<u8>,
    pub(super) invalid: bool,
    nonblank: bool,
}

impl Text {
    pub(super) fn finished(&self) -> bool {
        !self.invalid && self.buffer.is_empty() && self.nonblank
    }
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        if self.invalid {
            return;
        }
        self.buffer.extend_from_slice(bytes);
        let valid = match std::str::from_utf8(&self.buffer) {
            Ok(s) => s,
            Err(e) if e.error_len().is_none() => {
                // The valid prefix ends on a character boundary.
                self.buffer
                    .get(..e.valid_up_to())
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or("")
            }
            Err(_) => {
                self.invalid = true;
                return;
            }
        };
        self.invalid = valid
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'));
        self.nonblank |= !valid.trim().is_empty();
        self.buffer.drain(..valid.len());
    }
}

#[derive(Default)]
struct MatElements {
    decoder: Option<flate2::Decompress>,
    expanded: u64,
    tag: Vec<u8>,
    remaining: u64,
    complete: bool,
    invalid: bool,
}

impl MatElements {
    fn feed(&mut self, mut data: &[u8], little: bool) {
        while !self.invalid && !data.is_empty() {
            if self.remaining != 0 {
                let n = self.remaining.min(data.len() as u64) as usize;
                if let Some(decoder) = &mut self.decoder {
                    let last = n as u64 == self.remaining;
                    if !check_compressed(
                        decoder,
                        &data[..n],
                        last,
                        &mut self.expanded,
                        256 << 20,
                        |_| {},
                    ) {
                        self.invalid = true;
                        return;
                    }
                    if last {
                        self.decoder = None;
                    }
                }
                self.remaining -= n as u64;
                data = &data[n..];
                continue;
            }
            let n = (8 - self.tag.len()).min(data.len());
            self.tag.extend_from_slice(&data[..n]);
            data = &data[n..];
            if let [a, b, c, d, e, f, g, h] = self.tag[..] {
                let read = if little {
                    u32::from_le_bytes
                } else {
                    u32::from_be_bytes
                };
                let size = u64::from(read([e, f, g, h]));
                self.remaining = match read([a, b, c, d]) {
                    14 if size >= 8 => size.next_multiple_of(8), // miMATRIX
                    15 if size >= 6 => {
                        self.decoder = Some(flate2::Decompress::new(true));
                        size // miCOMPRESSED has no trailing padding.
                    }
                    _ => {
                        self.invalid = true;
                        return;
                    }
                };
                self.complete = true;
                self.tag.clear();
            }
        }
    }
}

// Stream and checksum one zlib element within the file-wide expansion budget.
pub(super) fn check_compressed(
    decoder: &mut flate2::Decompress,
    mut input: &[u8],
    last: bool,
    expanded: &mut u64,
    limit: u64,
    mut visit: impl FnMut(&[u8]),
) -> bool {
    let mut scratch = [0; 16 * 1024];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let Ok(status) = decoder.decompress(input, &mut scratch, flate2::FlushDecompress::None)
        else {
            return false;
        };
        let consumed = (decoder.total_in() - before_in) as usize;
        let produced = decoder.total_out() - before_out;
        *expanded += produced; // bounded by the budget plus one scratch buffer
        if *expanded > limit {
            return false;
        }
        visit(&scratch[..produced as usize]);
        input = &input[consumed..]; // flate2 consumed at most the supplied slice
        if status == flate2::Status::StreamEnd {
            return last && input.is_empty();
        }
        if !last && input.is_empty() {
            return true;
        }
        if consumed == 0 && produced == 0 {
            return false;
        }
    }
}

// Read the scalar dtype and shape subset of the Python literal NPY header.
// Structured and object arrays need additional evidence.
fn quoted<'a>(input: &mut &'a str) -> Option<&'a str> {
    let s = input.trim_start();
    let quote = s.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let (word, rest) = s.get(1..)?.split_once(quote)?;
    *input = rest;
    Some(word)
}

pub(super) fn npy_header(b: &[u8]) -> Option<(usize, usize)> {
    if !b.starts_with(b"\x93NUMPY") || b.get(7) != Some(&0) {
        return None;
    }
    let (start, len) = match b.get(6)? {
        1 => (
            10usize,
            u16::from_le_bytes(b.get(8..10)?.try_into().ok()?) as usize,
        ),
        2 | 3 => (
            12usize,
            u32::from_le_bytes(b.get(8..12)?.try_into().ok()?) as usize,
        ),
        _ => return None,
    };
    Some((start, start.checked_add(len)?))
}

// Skip a balanced structured descriptor without evaluating a Python literal.
fn skip_list(input: &str) -> Option<&str> {
    let mut depth = 0usize;
    let mut quote = None;
    let mut escape = false;
    for (offset, byte) in input.bytes().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if let Some(q) = quote {
            if byte == b'\\' {
                escape = true
            } else if byte == q {
                quote = None
            }
        } else {
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' => depth += 1,
                b']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return input.get(offset + 1..);
                    }
                }
                _ => (),
            }
        }
    }
    None
}

// NumPy stores both timestamps and durations as eight-byte integers. The unit
// and optional positive multiplier describe the value, not its storage width.
fn npy_time_width(descriptor: &str) -> Option<u64> {
    if descriptor == "8" {
        return Some(8);
    }
    let metadata = descriptor.strip_prefix("8[")?.strip_suffix(']')?;
    let unit = metadata.trim_start_matches(|c: char| c.is_ascii_digit());
    let multiplier = metadata.strip_suffix(unit)?;
    if !multiplier.is_empty() && multiplier.parse::<i32>().ok()? <= 0 {
        return None;
    }
    matches!(
        unit,
        "Y" | "M" | "W" | "D" | "h" | "m" | "s" | "ms" | "us" | "ns" | "ps" | "fs" | "as"
    )
    .then_some(8)
}

/// A valid supported header yields a known byte length or an unknown-size dtype.
pub(super) fn npy_layout(b: &[u8]) -> Option<Option<u64>> {
    let (start, end) = npy_header(b)?;
    let mut s = std::str::from_utf8(b.get(start..end)?)
        .ok()?
        .strip_suffix('\n')?
        .trim()
        .strip_prefix('{')?;
    let (mut width, mut count, mut order) = (None, None, None);
    let mut opaque = false;
    while !s.trim_start().starts_with('}') {
        let key = quoted(&mut s)?;
        s = s.trim_start().strip_prefix(':')?.trim_start();
        match key {
            "descr" if width.is_none() && !opaque && s.starts_with('[') => {
                s = skip_list(s)?;
                opaque = true;
            }
            "descr" if width.is_none() && !opaque => {
                let dtype = quoted(&mut s)?;
                let dtype = dtype.strip_prefix(['<', '>', '|', '=']).unwrap_or(dtype);
                let (kind, size) = dtype.split_at_checked(1)?;
                if kind == "O" && (size.is_empty() || size.parse::<u64>().is_ok()) {
                    opaque = true;
                } else if matches!(kind, "M" | "m") {
                    width = Some(npy_time_width(size)?);
                } else {
                    let size = size.parse::<u64>().ok()?;
                    width = Some(match (kind, size) {
                        ("b", 1)
                        | ("i" | "u", 1 | 2 | 4 | 8)
                        | ("f", 2 | 4 | 8 | 16)
                        | ("c", 8 | 16 | 32)
                        | ("S" | "V", _) => size,
                        ("U", _) => size.checked_mul(4)?,
                        _ => return None,
                    });
                }
            }
            "shape" if count.is_none() => {
                let (shape, rest) = s.strip_prefix('(')?.split_once(')')?;
                let shape = shape.trim();
                let dims = shape.strip_suffix(',').unwrap_or(shape).trim();
                if !shape.is_empty() && (dims.is_empty() || !shape.contains(',')) {
                    return None;
                }
                let mut n = 1u64;
                if !dims.is_empty() {
                    for dim in dims.split(',') {
                        n = n.checked_mul(dim.trim().parse::<u64>().ok()?)?;
                    }
                }
                count = Some(n);
                s = rest;
            }
            "fortran_order" if order.is_none() => {
                s = s.strip_prefix("True").or_else(|| s.strip_prefix("False"))?;
                order = Some(());
            }
            _ => return None,
        }
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix(',') {
            s = rest;
        } else if !s.starts_with('}') {
            return None;
        }
    }
    if s.trim() != "}" {
        return None;
    }
    order?;
    let count = count?;
    if opaque {
        return Some(None);
    }
    Some(Some((end as u64).checked_add(width?.checked_mul(count)?)?))
}

pub(super) fn hdf_size(prefix: &[u8], start: usize) -> Option<u64> {
    let b = prefix.get(start..)?.strip_prefix(b"\x89HDF\r\n\x1a\n")?;
    // All offsets here are relative to the end of the eight-byte signature.
    let (width, base) = match b.first()? {
        0 => (*b.get(5)? as usize, 16),
        1 => (*b.get(5)? as usize, 20),
        2 | 3 => (*b.get(1)? as usize, 4),
        _ => return None,
    };
    if !matches!(width, 2 | 4 | 8) {
        return None;
    }
    let address = |at| {
        let mut n = [0u8; 8];
        n.get_mut(..width)?.copy_from_slice(b.get(at..at + width)?);
        Some(u64::from_le_bytes(n))
    };
    if address(base)? != start as u64 {
        return None;
    }
    let eof = address(base + 2 * width)?;
    (eof >= (start + 8 + base + 3 * width) as u64).then_some(eof)
}

enum Format {
    Text(Text),
    Npy,
    Mat(MatElements),
    Hdf,
    Unknown,
}

pub(super) struct ContentCheck {
    format: Format,
    prefix: Vec<u8>,
    read: u64,
}

impl ContentCheck {
    pub(super) fn new(name: &str) -> Self {
        let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        let format = match ext.as_deref() {
            Some("py" | "r" | "sh" | "m" | "txt" | "csv") => Format::Text(Text::default()),
            Some("npy") => Format::Npy,
            Some("mat") => Format::Mat(MatElements::default()),
            Some("h5" | "hdf5") => Format::Hdf,
            _ => Format::Unknown,
        };
        Self {
            format,
            prefix: Vec::new(),
            read: 0,
        }
    }

    pub(super) fn feed(&mut self, chunk: &[u8]) {
        // The caller supplies consecutive blocks through the validated inode size.
        let start = self.read;
        self.read += chunk.len() as u64;
        match &mut self.format {
            Format::Text(t) => t.feed(chunk),
            Format::Unknown => (),
            format => {
                let limit = if matches!(format, Format::Npy) {
                    65536
                } else {
                    4096
                };
                let n = chunk.len().min(limit - self.prefix.len());
                self.prefix.extend_from_slice(&chunk[..n]);
                if let Format::Mat(frames) = format
                    && self.prefix.starts_with(b"MATLAB 5.0 MAT-file")
                    && let Some(marker @ (b"IM" | b"MI")) = self.prefix.get(126..128)
                {
                    let skip = 128u64.saturating_sub(start) as usize;
                    frames.feed(chunk.get(skip..).unwrap_or_default(), marker == b"IM");
                }
            }
        }
    }

    pub(super) fn matches(&self) -> bool {
        let b = &self.prefix;
        match &self.format {
            Format::Text(t) => !t.invalid && t.buffer.is_empty() && t.nonblank,
            Format::Npy => npy_layout(b) == Some(Some(self.read)),
            Format::Mat(m) if b.starts_with(b"MATLAB 5.0 MAT-file") => {
                m.complete && !m.invalid && m.tag.is_empty() && m.remaining == 0
            }
            Format::Mat(_) => {
                b.starts_with(b"MATLAB 7.3 MAT-file") && hdf_size(b, 512) == Some(self.read)
            }
            Format::Hdf => [0, 512, 1024, 2048]
                .iter()
                .any(|&i| hdf_size(b, i) == Some(self.read)),
            Format::Unknown => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_can_cross_a_block_boundary() {
        let mut text = ContentCheck::new("notes.txt");
        text.feed(b"\n\xe2");
        assert!(!text.matches());
        text.feed(b"\x82\xac");
        assert!(text.matches());
        text.feed(b"\n\x00");
        assert!(!text.matches());
    }

    #[test]
    fn numpy_payload_must_fit_its_shape_and_dtype() {
        let header = b"{'descr': '<f8', 'shape': (2, 3), 'fortran_order': True}\n";
        let mut array = ContentCheck::new("science.npy");
        array.feed(b"\x93NUMPY\x01\x00");
        array.feed(&(header.len() as u16).to_le_bytes());
        array.feed(header);
        array.feed(&[0; 47]);
        assert!(!array.matches());
        array.feed(&[1]);
        assert!(array.matches());
        array.feed(&[1]);
        assert!(!array.matches());
    }
}
