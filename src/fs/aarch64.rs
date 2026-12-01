//! AArch64 `struct stat` layout (the asm-generic one, 128 bytes).

use core::mem::{offset_of, size_of};

/// 128-byte AArch64 file metadata structure (`struct stat`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub unused: [u32; 2],
}

const _: () = {
    assert!(size_of::<Stat>() == 128);
    assert!(offset_of!(Stat, st_dev) == 0);
    assert!(offset_of!(Stat, st_ino) == 8);
    assert!(offset_of!(Stat, st_mode) == 16);
    assert!(offset_of!(Stat, st_nlink) == 20);
    assert!(offset_of!(Stat, st_uid) == 24);
    assert!(offset_of!(Stat, st_gid) == 28);
    assert!(offset_of!(Stat, st_rdev) == 32);
    assert!(offset_of!(Stat, pad1) == 40);
    assert!(offset_of!(Stat, st_size) == 48);
    assert!(offset_of!(Stat, st_blksize) == 56);
    assert!(offset_of!(Stat, pad2) == 60);
    assert!(offset_of!(Stat, st_blocks) == 64);
    assert!(offset_of!(Stat, st_atime) == 72);
    assert!(offset_of!(Stat, st_atime_nsec) == 80);
    assert!(offset_of!(Stat, st_mtime) == 88);
    assert!(offset_of!(Stat, st_mtime_nsec) == 96);
    assert!(offset_of!(Stat, st_ctime) == 104);
    assert!(offset_of!(Stat, st_ctime_nsec) == 112);
    assert!(offset_of!(Stat, unused) == 120);
};
