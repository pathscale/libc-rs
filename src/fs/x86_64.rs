//! x86-64 `struct stat` layout (144 bytes, `arch/x86/include/uapi/asm/stat.h`).

use core::mem::{align_of, offset_of, size_of};

/// 144-byte x86-64 file metadata structure (`struct stat`).
///
/// It differs from the AArch64 layout in field order and width: `st_nlink` comes before `st_mode`
/// and is 64 bits wide, `st_blksize` is 64 bits wide, and the tail is three reserved words.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub unused: [i64; 3],
}

const _: () = {
    assert!(size_of::<Stat>() == 144);
    assert!(align_of::<Stat>() == 8);
    assert!(offset_of!(Stat, st_dev) == 0);
    assert!(offset_of!(Stat, st_ino) == 8);
    assert!(offset_of!(Stat, st_nlink) == 16);
    assert!(offset_of!(Stat, st_mode) == 24);
    assert!(offset_of!(Stat, st_uid) == 28);
    assert!(offset_of!(Stat, st_gid) == 32);
    assert!(offset_of!(Stat, pad0) == 36);
    assert!(offset_of!(Stat, st_rdev) == 40);
    assert!(offset_of!(Stat, st_size) == 48);
    assert!(offset_of!(Stat, st_blksize) == 56);
    assert!(offset_of!(Stat, st_blocks) == 64);
    assert!(offset_of!(Stat, st_atime) == 72);
    assert!(offset_of!(Stat, st_atime_nsec) == 80);
    assert!(offset_of!(Stat, st_mtime) == 88);
    assert!(offset_of!(Stat, st_mtime_nsec) == 96);
    assert!(offset_of!(Stat, st_ctime) == 104);
    assert!(offset_of!(Stat, st_ctime_nsec) == 112);
    assert!(offset_of!(Stat, unused) == 120);
};
