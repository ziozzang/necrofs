use super::*;
use flate2::{Compression, write::ZlibEncoder};
use std::io::Write;

fn probe(bytes: &[u8], bs: usize) -> Option<Analysis> {
    analyze(
        &bytes[..bs.min(bytes.len())],
        bytes.len() as u64,
        true,
        |at, len| {
            let start = at as usize;
            Ok(bytes
                .get(start..)
                .unwrap_or_default()
                .iter()
                .copied()
                .take(len)
                .collect())
        },
    )
    .unwrap()
}

fn word(n: u32, le: bool) -> [u8; 4] {
    if le { n.to_le_bytes() } else { n.to_be_bytes() }
}
fn element(kind: u32, data: &[u8], le: bool) -> Vec<u8> {
    let mut b = word(kind, le).to_vec();
    b.extend(word(data.len() as u32, le));
    b.extend(data);
    if kind != 15 {
        b.resize(b.len().next_multiple_of(8), 0);
    }
    b
}
fn mat(le: bool, compressed: bool) -> (Vec<u8>, usize) {
    let mut b = vec![b' '; 128];
    b[..19].copy_from_slice(b"MATLAB 5.0 MAT-file");
    b[124..].copy_from_slice(if le { b"\0\x01IM" } else { b"\x01\0MI" });
    let mut matrix = element(6, &[0; 8], le);
    matrix.extend(element(5, &[0; 8], le));
    matrix.extend(word(1 | (3 << 16), le));
    matrix.extend(b"abc\0");
    matrix.extend(element(9, &[0; 16384], le));
    let frame = element(14, &matrix, le);
    if compressed {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&frame).unwrap();
        b.extend(element(15, &z.finish().unwrap(), le));
    } else {
        b.extend(frame);
    }
    let len = b.len();
    b.resize(len.next_multiple_of(4096), 0);
    (b, len)
}
#[test]
fn mat_v5_marker_controls_element_endianness() {
    for le in [true, false] {
        let (mut bytes, len) = mat(le, false);
        assert_eq!(probe(&bytes, 1024).unwrap().size, Some(len as u64));
        bytes.swap(126, 127);
        assert!(probe(&bytes, 1024).is_none());
    }
}
#[test]
fn small_elements_expose_inline_variable_names() {
    for le in [true, false] {
        assert_eq!(probe(&mat(le, false).0, 1024).unwrap().variables, ["abc"]);
    }
}
#[test]
fn compressed_names_use_a_bounded_prefix_and_compressed_length() {
    let (bytes, len) = mat(true, true);
    let a = probe(&bytes, 1024).unwrap();
    assert_eq!(a.variables, ["abc"]);
    assert_eq!(a.size, Some(len as u64));
}
fn hdf(start: usize, version: u8) -> Vec<u8> {
    let mut b = vec![0; 8192];
    b[start..start + 8].copy_from_slice(b"\x89HDF\r\n\x1a\n");
    b[start + 8] = version;
    b[start + if version < 2 { 13 } else { 9 }] = 8;
    let eof = [0x28, 0x2c, 0x1c, 0x1c][version as usize] + start;
    b[eof - 16..eof - 8].copy_from_slice(&(start as u64).to_le_bytes());
    b[eof..eof + 8].copy_from_slice(&6000u64.to_le_bytes());
    b
}
#[test]
fn hdf_eof_is_absolute_in_all_superblock_versions() {
    for version in 0..=3 {
        for offset in [0, 512, 1024, 2048] {
            let a = probe(&hdf(offset, version), 1024).unwrap();
            assert_eq!((a.ext, a.size), ("h5", Some(6000)));
        }
    }
}
#[test]
fn mat73_requires_hdf_at_512() {
    for offset in [512, 1024] {
        let mut b = hdf(offset, 0);
        b[..19].copy_from_slice(b"MATLAB 7.3 MAT-file");
        assert_eq!(
            probe(&b, 1024).map(|a| a.ext),
            (offset == 512).then_some("mat")
        );
    }
}
#[test]
fn object_and_structured_numpy_have_unknown_size() {
    for dtype in ["'|O'", "[('cell', '<i2')]"] {
        let s = format!("{{'descr': {dtype}, 'shape': (1,), 'fortran_order': False}}\n");
        let mut b = b"\x93NUMPY\x01\0".to_vec();
        b.extend((s.len() as u16).to_le_bytes());
        b.extend(s.as_bytes());
        assert_eq!(probe(&b, 1024).unwrap().size, None);
    }
}
#[test]
fn text_tail_includes_utf8_and_requires_zero_padding() {
    let mut b = b"print('".to_vec();
    b.extend_from_slice("한')\n".as_bytes());
    let len = b.len() as u64;
    b.resize(16, 0);
    assert_eq!(probe(&b, 8).unwrap().size, Some(len));
    b[15] = b'X';
    assert!(probe(&b, 8).is_none_or(|a| !a.complete));
}

#[test]
fn damaged_numpy_headers_do_not_claim_a_file() {
    for b in [
        b"\x93NUMPY\x7f\0bad".as_slice(),
        b"\x93NUMPY\x01\x00\x06\x00nope!\n",
    ] {
        assert!(probe(b, 1024).is_none());
    }
}

#[test]
fn adjacent_mat_variables_follow_the_compressed_byte_count() {
    let (mut first, end) = mat(true, true);
    let (second, next) = mat(true, false);
    first.truncate(end);
    first.extend_from_slice(&second[128..next]);
    let a = probe(&first, 1024).unwrap();
    assert_eq!(a.size, Some(first.len() as u64));
    assert_eq!(a.variables, ["abc", "abc"]);
}

#[test]
fn full_text_block_before_binary_survives_with_uncertain_end() {
    let b = b"print(1)\xff\x01\x00\x01data";
    let a = probe(b, 8).unwrap();
    assert_eq!(a.size, Some(8));
    assert!(!a.complete);
}

#[test]
fn binary_lengths_must_fit_the_map_and_have_a_readable_end() {
    let dict = b"{'descr': '|u1', 'shape': (8000,), 'fortran_order': False}\n";
    let mut npy = b"\x93NUMPY\x01\0".to_vec();
    npy.extend((dict.len() as u16).to_le_bytes());
    npy.extend(dict);
    let mut mat73 = hdf(512, 2);
    mat73[..19].copy_from_slice(b"MATLAB 7.3 MAT-file");
    for bytes in [npy, hdf(0, 0), mat73] {
        let first = &bytes[..bytes.len().min(1024)];
        for limit in [1024, 16384] {
            assert!(
                analyze(first, limit, false, |at, n| {
                    assert!(at + n as u64 <= limit);
                    Ok(first
                        .get(at as usize..)
                        .unwrap_or_default()
                        .iter()
                        .take(n)
                        .copied()
                        .collect())
                })
                .unwrap()
                .is_none()
            );
        }
    }
}

#[test]
fn mat_requires_the_entire_frame_and_zlib_checksum() {
    for compressed in [false, true] {
        let (mut bytes, end) = mat(true, compressed);
        assert!(probe(&bytes, 1024).unwrap().complete);
        bytes.truncate(end - 1);
        assert!(probe(&bytes, 1024).is_none());
        assert!(
            analyze(&bytes[..128], end as u64, false, |at, n| {
                Ok(bytes
                    .get(at as usize..)
                    .unwrap_or_default()
                    .iter()
                    .take(n)
                    .copied()
                    .collect())
            })
            .unwrap()
            .is_none()
        );
        if compressed {
            bytes.push(0);
            bytes[end - 2] ^= 0xff;
            assert!(probe(&bytes, 1024).is_none());
            // A missing checksum inside an otherwise in-bounds compressed element.
            bytes.truncate(end - 4);
            bytes[132..136].copy_from_slice(&((end - 140) as u32).to_le_bytes());
            assert!(probe(&bytes, 1024).is_none());
        }
    }
}

#[test]
fn mat_keeps_only_verified_frames_before_damaged_tags() {
    let (mut bytes, end) = mat(true, true);
    bytes.truncate(end);
    for tag in [
        &[14, 0, 0, 0][..],
        &[42, 0, 0, 0, 8, 0, 0, 0],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        &[15, 0, 0, 0, 5, 0, 0, 0],
        &[14, 0, 0, 0, 255, 255, 255, 255],
    ] {
        let mut damaged = bytes.clone();
        damaged.extend(tag);
        let a = probe(&damaged, 1024).unwrap();
        assert_eq!(a.variables, ["abc"]);
        assert_eq!(a.size, Some(end as u64));
        assert!(!a.complete);
    }
}

#[test]
fn random_sweep_blocks_need_no_extra_format_reads() {
    for bs in [1024, 2048, 4096] {
        assert!(
            analyze(&vec![0xff; bs], 65536, false, |_, _| panic!(
                "unexpected disk probe"
            ))
            .unwrap()
            .is_none()
        );
    }
}
