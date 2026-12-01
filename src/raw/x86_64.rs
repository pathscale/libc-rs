//! x86-64 Linux system call numbers and the x86-64-only assembly stubs.
//!
//! The stubs are compiled for `target_os = "none"` only: the Linux kernel with no C library. A
//! host unit-test build gets the table (`nr`) and nothing else from this file, because `mock`
//! answers its system calls.
//!
//! The source of truth for every number is `arch/x86/entry/syscalls/syscall_64.tbl` (the `common`
//! and `64` rows). The pin block after the table repeats each number in table order, so a changed
//! or mistyped number fails the build and names this file.

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::mem::{offset_of, size_of};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::errno::{ENOSYS, Errno, SysResult};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::raw::decode_raw;

/// x86-64 Linux system call numbers: the names of the AArch64 table, plus the three calls that
/// exist only here (`ARCH_PRCTL`, `EPOLL_PWAIT`, `SCHED_GETAFFINITY`).
pub mod nr {
    pub const GETCWD: usize = 79;
    pub const EVENTFD2: usize = 290;
    pub const EPOLL_CREATE1: usize = 291;
    pub const EPOLL_CTL: usize = 233;
    pub const DUP: usize = 32;
    pub const DUP3: usize = 292;
    pub const FCNTL: usize = 72;
    pub const IOCTL: usize = 16;
    pub const FLOCK: usize = 73;
    pub const MKDIRAT: usize = 258;
    pub const UNLINKAT: usize = 263;
    pub const LINKAT: usize = 265;
    pub const RENAMEAT: usize = 264;
    pub const UMOUNT2: usize = 166;
    pub const MOUNT: usize = 165;
    pub const FTRUNCATE: usize = 77;
    pub const FACCESSAT: usize = 269;
    pub const CHDIR: usize = 80;
    pub const CHROOT: usize = 161;
    pub const FCHMOD: usize = 91;
    pub const OPENAT: usize = 257;
    pub const CLOSE: usize = 3;
    pub const PIPE2: usize = 293;
    pub const GETDENTS64: usize = 217;
    pub const LSEEK: usize = 8;
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const WRITEV: usize = 20;
    pub const PREAD64: usize = 17;
    pub const PWRITE64: usize = 18;
    pub const PPOLL: usize = 271;
    pub const READLINKAT: usize = 267;
    pub const NEWFSTATAT: usize = 262;
    pub const FSTAT: usize = 5;
    pub const SYNC: usize = 162;
    pub const FSYNC: usize = 74;
    pub const EXIT: usize = 60;
    pub const EXIT_GROUP: usize = 231;
    pub const FUTEX: usize = 202;
    pub const CLOCK_SETTIME: usize = 227;
    pub const CLOCK_GETTIME: usize = 228;
    pub const CLOCK_NANOSLEEP: usize = 230;
    pub const SCHED_YIELD: usize = 24;
    pub const KILL: usize = 62;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGRETURN: usize = 15;
    pub const SETPGID: usize = 109;
    pub const SETSID: usize = 112;
    pub const GETRLIMIT: usize = 97;
    pub const SETRLIMIT: usize = 160;
    pub const GETRUSAGE: usize = 98;
    pub const UMASK: usize = 95;
    pub const PRCTL: usize = 157;
    pub const GETPID: usize = 39;
    pub const GETUID: usize = 102;
    pub const GETEUID: usize = 107;
    pub const GETGID: usize = 104;
    pub const GETEGID: usize = 108;
    pub const GETTID: usize = 186;
    pub const SOCKET: usize = 41;
    pub const SOCKETPAIR: usize = 53;
    pub const BIND: usize = 49;
    pub const LISTEN: usize = 50;
    pub const CONNECT: usize = 42;
    pub const GETSOCKNAME: usize = 51;
    pub const GETPEERNAME: usize = 52;
    pub const SENDTO: usize = 44;
    pub const RECVFROM: usize = 45;
    pub const SETSOCKOPT: usize = 54;
    pub const GETSOCKOPT: usize = 55;
    pub const SHUTDOWN: usize = 48;
    pub const MUNMAP: usize = 11;
    pub const CLONE: usize = 56;
    pub const EXECVE: usize = 59;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MINCORE: usize = 27;
    pub const MADVISE: usize = 28;
    pub const ACCEPT4: usize = 288;
    pub const WAIT4: usize = 61;
    pub const GETRANDOM: usize = 318;
    pub const EPOLL_PWAIT2: usize = 441;
    pub const ARCH_PRCTL: usize = 158;
    pub const EPOLL_PWAIT: usize = 281;
    pub const SCHED_GETAFFINITY: usize = 204;
}

// One pin per number, in syscall-number order so the list reads against `syscall_64.tbl` row by
// row. The table above is in the order of the AArch64 table; this list is a second transcription.
const _: () = {
    assert!(nr::READ == 0);
    assert!(nr::WRITE == 1);
    assert!(nr::CLOSE == 3);
    assert!(nr::FSTAT == 5);
    assert!(nr::LSEEK == 8);
    assert!(nr::MMAP == 9);
    assert!(nr::MPROTECT == 10);
    assert!(nr::MUNMAP == 11);
    assert!(nr::RT_SIGACTION == 13);
    assert!(nr::RT_SIGRETURN == 15);
    assert!(nr::IOCTL == 16);
    assert!(nr::PREAD64 == 17);
    assert!(nr::PWRITE64 == 18);
    assert!(nr::WRITEV == 20);
    assert!(nr::SCHED_YIELD == 24);
    assert!(nr::MINCORE == 27);
    assert!(nr::MADVISE == 28);
    assert!(nr::DUP == 32);
    assert!(nr::GETPID == 39);
    assert!(nr::SOCKET == 41);
    assert!(nr::CONNECT == 42);
    assert!(nr::SENDTO == 44);
    assert!(nr::RECVFROM == 45);
    assert!(nr::SHUTDOWN == 48);
    assert!(nr::BIND == 49);
    assert!(nr::LISTEN == 50);
    assert!(nr::GETSOCKNAME == 51);
    assert!(nr::GETPEERNAME == 52);
    assert!(nr::SOCKETPAIR == 53);
    assert!(nr::SETSOCKOPT == 54);
    assert!(nr::GETSOCKOPT == 55);
    assert!(nr::CLONE == 56);
    assert!(nr::EXECVE == 59);
    assert!(nr::EXIT == 60);
    assert!(nr::WAIT4 == 61);
    assert!(nr::KILL == 62);
    assert!(nr::FCNTL == 72);
    assert!(nr::FLOCK == 73);
    assert!(nr::FSYNC == 74);
    assert!(nr::FTRUNCATE == 77);
    assert!(nr::GETCWD == 79);
    assert!(nr::CHDIR == 80);
    assert!(nr::FCHMOD == 91);
    assert!(nr::UMASK == 95);
    assert!(nr::GETRLIMIT == 97);
    assert!(nr::GETRUSAGE == 98);
    assert!(nr::GETUID == 102);
    assert!(nr::GETGID == 104);
    assert!(nr::GETEUID == 107);
    assert!(nr::GETEGID == 108);
    assert!(nr::SETPGID == 109);
    assert!(nr::SETSID == 112);
    assert!(nr::PRCTL == 157);
    assert!(nr::ARCH_PRCTL == 158);
    assert!(nr::SETRLIMIT == 160);
    assert!(nr::CHROOT == 161);
    assert!(nr::SYNC == 162);
    assert!(nr::MOUNT == 165);
    assert!(nr::UMOUNT2 == 166);
    assert!(nr::GETTID == 186);
    assert!(nr::FUTEX == 202);
    assert!(nr::SCHED_GETAFFINITY == 204);
    assert!(nr::GETDENTS64 == 217);
    assert!(nr::CLOCK_SETTIME == 227);
    assert!(nr::CLOCK_GETTIME == 228);
    assert!(nr::CLOCK_NANOSLEEP == 230);
    assert!(nr::EXIT_GROUP == 231);
    assert!(nr::EPOLL_CTL == 233);
    assert!(nr::OPENAT == 257);
    assert!(nr::MKDIRAT == 258);
    assert!(nr::NEWFSTATAT == 262);
    assert!(nr::UNLINKAT == 263);
    assert!(nr::RENAMEAT == 264);
    assert!(nr::LINKAT == 265);
    assert!(nr::READLINKAT == 267);
    assert!(nr::FACCESSAT == 269);
    assert!(nr::PPOLL == 271);
    assert!(nr::EPOLL_PWAIT == 281);
    assert!(nr::ACCEPT4 == 288);
    assert!(nr::EVENTFD2 == 290);
    assert!(nr::EPOLL_CREATE1 == 291);
    assert!(nr::DUP3 == 292);
    assert!(nr::PIPE2 == 293);
    assert!(nr::GETRANDOM == 318);
    assert!(nr::EPOLL_PWAIT2 == 441);
};

/// `arch_prctl` code that sets the FS segment base (`ARCH_SET_FS` in `asm/prctl.h`).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const ARCH_SET_FS: usize = 0x1002;

/// `clone` flag that shares the address space (`CLONE_VM`, the same value on every architecture).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const CLONE_VM: usize = 0x0000_0100;

/// Invokes a 0-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall0(nr: usize) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 1-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall1(nr: usize, a0: usize) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 2-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall2(nr: usize, a0: usize, a1: usize) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 3-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall3(nr: usize, a0: usize, a1: usize, a2: usize) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 4-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall4(nr: usize, a0: usize, a1: usize, a2: usize, a3: usize) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 5-argument system call.
///
/// `clone` with `CLONE_VM` is refused with `ENOSYS`. `thread::spawn_thread` still reaches `clone`
/// through this function on every build that is not the aarch64 unikernel, with the AArch64
/// argument order and no child entry point; on x86-64 that would start a child at the instruction
/// after the system call, on the new stack, with the TLS and TID arguments swapped. The refusal
/// stays until `thread.rs` calls an x86-64 `clone_thread`. `fork` (`SIGCHLD` alone) is unaffected.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall5(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> SysResult<usize> {
    if nr == self::nr::CLONE && (a0 & CLONE_VM) != 0 {
        return Err(Errno(ENOSYS));
    }
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// Invokes a 6-argument system call.
///
/// # Safety
///
/// The caller must uphold the ABI and memory safety invariants required by syscall `nr`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub unsafe fn syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> SysResult<usize> {
    let ret: usize;
    // SAFETY: The caller upholds the syscall contract for `nr`; `syscall` clobbers `rcx` and `r11`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    decode_raw(ret)
}

/// What `%fs` points at on the main thread.
///
/// [`read_thread_pointer`] reports the word at `%fs:0`: the address of the calling thread's control
/// block, or `0` for the main thread, as `TPIDR_EL0` reads `0` on the aarch64 main thread and
/// `thread.rs` then falls back to its static main control block. A thread made by `clone` with
/// `CLONE_SETTLS` gets its own control block as FS base, and that block must start with its own
/// address (the x86-64 TLS variant II rule); that is the thread lane's job. The main thread's word
/// stays `0` until the main control block has such a self pointer, so native `#[thread_local]`
/// data is not usable on the main thread yet.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[allow(dead_code)]
#[repr(C, align(16))]
struct ThreadPointerBlock {
    tcb: usize,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static MAIN_THREAD_POINTER_BLOCK: ThreadPointerBlock = ThreadPointerBlock { tcb: 0 };

/// Points the calling thread's FS base at the main thread's pointer block (`arch_prctl`).
///
/// `process_entry!` calls this before any other Rust code reads the thread pointer. A program that
/// supplies its own `_start` must call it first thing: `read_thread_pointer` reads `%fs:0`, and the
/// FS base is `0` at process start, so that read faults until this has run.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn install_main_thread_pointer() -> SysResult<()> {
    let base = core::ptr::addr_of!(MAIN_THREAD_POINTER_BLOCK) as usize;
    // SAFETY: `arch_prctl(ARCH_SET_FS, base)` only changes the calling thread's FS base to the
    // address of a static block that is never written.
    unsafe { syscall2(nr::ARCH_PRCTL, ARCH_SET_FS, base) }?;
    Ok(())
}

/// Reads the calling thread's thread pointer: the word at `%fs:0`.
///
/// `0` on the main thread, the thread's control block address on a thread made by `clone`. Faults
/// if the FS base was never installed; see [`install_main_thread_pointer`].
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[must_use]
#[inline]
pub fn read_thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: `%fs:0` is readable once the FS base has been installed; the read has no side effect.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[0]",
            out(reg) tp,
            options(nostack, preserves_flags, readonly),
        );
    }
    tp
}

/// Triggers an immediate hardware trap (`ud2`) on x86-64.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) fn trap_abort() -> ! {
    // SAFETY: `ud2` raises an invalid-opcode fault without touching memory or the stack.
    unsafe {
        core::arch::asm!("ud2", options(noreturn, nostack, nomem));
    }
}

/// Restorer trampoline invoking `rt_sigreturn` (`nr::RT_SIGRETURN = 15`) for `SA_RESTORER`.
///
/// The x86-64 kernel requires `SA_RESTORER` and a restorer that is exactly `mov eax, 15; syscall`.
///
/// # Safety
///
/// Must only be invoked by the kernel signal-return path with a valid signal frame on the stack.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[allow(dead_code)]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn default_sigrestorer() -> ! {
    core::arch::naked_asm!("mov eax, 15", "syscall", "ud2",);
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const _: () = {
    assert!(nr::RT_SIGRETURN == 15);
    assert!(ARCH_SET_FS == 0x1002);
    assert!(CLONE_VM == 0x100);
    assert!(size_of::<ThreadPointerBlock>() == 16);
    assert!(offset_of!(ThreadPointerBlock, tcb) == 0);
};
