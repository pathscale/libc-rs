//! x86-64 EFI applications have no Linux kernel syscall entry.
use crate::errno::{Errno, SysResult, ENOSYS};

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall0(_nr: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall1(_nr: usize, _a0: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall2(_nr: usize, _a0: usize, _a1: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall3(_nr: usize, _a0: usize, _a1: usize, _a2: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall4(_nr: usize, _a0: usize, _a1: usize, _a2: usize, _a3: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall5(_nr: usize, _a0: usize, _a1: usize, _a2: usize, _a3: usize, _a4: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

/// # Safety
/// Mirrors the raw syscall signature. Firmware arguments are never dereferenced.
#[inline]
pub unsafe fn syscall6(_nr: usize, _a0: usize, _a1: usize, _a2: usize, _a3: usize, _a4: usize, _a5: usize) -> SysResult<usize> {
    Err(Errno(ENOSYS))
}

pub fn read_thread_pointer() -> usize { 0 }

pub fn install_main_thread_pointer() -> SysResult<()> { Err(Errno(ENOSYS)) }

pub(crate) fn trap_abort() -> ! { loop {} }
