#![no_main]

use chia_pos2::{Prover, temp_file::TempFile};
use libfuzzer_sys::fuzz_target;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};

// A zero Rice code in a single-plot group occupies six bits and describes a 235-byte chunk.
// Leave the chunk data as a hole because the index builder only reads the header and index.
// Return the expected validity when it can be determined without decoding the patch.
fn write_index(file: &mut File, k: u8, offset: u32, truncate: bool, patch: &[u8]) -> Option<bool> {
    let mut header = [0; 51];
    let chunks = 1u64 << (k - 6);
    let index_start = header.len() as u64 + chunks * 235;
    let index_len = chunks * 6 / 8;
    header[..5].copy_from_slice(b"PoS2\x02");
    header[37] = k;
    header[38] = 2;
    header[39..41].copy_from_slice(&1u16.to_le_bytes());
    header[42..50].copy_from_slice(&index_start.to_le_bytes());
    file.write_all(&header).unwrap();

    let start = u64::from(offset) % (index_len + 1);
    let retained_len = if truncate { start } else { index_len };
    file.set_len(index_start + retained_len).unwrap();
    file.seek(SeekFrom::Start(index_start + start)).unwrap();
    file.write_all(patch).unwrap();

    let final_len = retained_len.max(start + patch.len() as u64);
    if final_len < index_len || (start == index_len && !patch.is_empty()) {
        // Every entry needs at least six bits. Extra bytes after an intact index are invalid too.
        Some(false)
    } else if patch.iter().all(|&byte| byte == 0) {
        // Zero bytes reproduce the original codes, even when the patch refills a truncated tail.
        Some(final_len == index_len)
    } else {
        None
    }
}

fuzz_target!(|input: (bool, bool, u8, u32, &[u8])| {
    let (raw_file, truncate, size, offset, data) = input;
    let mut plot = TempFile::new().unwrap();
    let expected_valid = if raw_file {
        plot.file.write_all(data).unwrap();
        None
    } else {
        // Full k28 builds decode four million entries, so select them less often.
        let k = match size {
            0..=127 => 18,
            128..=254 => 20,
            255 => 28,
        };
        write_index(&mut plot.file, k, offset, truncate, data)
    };

    let result = Prover::new(plot.path()).and_then(|prover| prover.build_sparse_index());
    if let Some(expected) = expected_valid {
        assert_eq!(result.is_ok(), expected, "{result:?}");
    }
});
