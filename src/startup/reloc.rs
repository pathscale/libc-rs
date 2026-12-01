//! x86-64 process start-up for a static-PIE with no dynamic loader: self-relocation
//! (`R_X86_64_RELATIVE` only), the main thread's thread pointer, and the initial stack parse.
//!
//! The Linux kernel maps an `ET_DYN` image that has no `PT_INTERP`, builds the initial stack and
//! jumps to the entry point; it applies no relocation. Until [`relocate_self`] has run, no absolute
//! address stored in the image is valid: no pointer in a static, no vtable, no function pointer
//! table. [`start_x86_64`] therefore runs [`relocate_self`] first, and [`relocate_self`] itself
//! reads nothing but the initial stack, the program headers and the dynamic section, all through
//! addresses computed from the instruction pointer.
//!
//! Every way this can go wrong ends the process with a stated exit code from [`refusal`]; nothing
//! is ignored and nothing is guessed. In particular a relocation that is not `R_X86_64_RELATIVE`
//! with symbol index 0 is a refusal. The relocation tables are applied by writing `bias + addend`,
//! so applying a table twice, as when `DT_RELA` and `DT_JMPREL` overlap, is harmless.

use core::mem::{offset_of, size_of};
use core::sync::atomic::Ordering;

use super::{AT_NULL, AT_PHDR, AT_PHENT, AT_PHNUM, INITIALIZED, init_from_stack};
use crate::raw::{install_main_thread_pointer, nr, syscall1, trap_abort};

/// Exit codes of a start-up refusal. They stay below 126 so that a shell cannot mistake one for
/// "not executable" (126), "not found" (127) or a death by signal (128 and up).
pub mod refusal {
    /// `AT_PHDR`, `AT_PHNUM` or `AT_PHENT` is missing from the auxiliary vector, or `AT_PHENT` is
    /// not the size of an ELF64 program header.
    pub const AUXV_PHDR: i32 = 90;
    /// The program headers have no `PT_DYNAMIC`, or the dynamic section has no `DT_NULL` end.
    pub const NO_DYNAMIC: i32 = 91;
    /// The load bias derived from `_DYNAMIC` disagrees with `AT_PHDR` and `PT_PHDR`.
    pub const BIAS_MISMATCH: i32 = 92;
    /// A relocation table has a bad size or entry size, or its address is missing.
    pub const RELA_LAYOUT: i32 = 93;
    /// A relocation is not `R_X86_64_RELATIVE` with symbol index 0.
    pub const RELOC_TYPE: i32 = 94;
    /// The image has a `DT_REL` or `DT_RELR` table, which this start-up does not apply.
    pub const REL_OR_RELR: i32 = 95;
    /// `DT_JMPREL` is present but `DT_PLTREL` is not `DT_RELA`.
    pub const PLT_KIND: i32 = 96;
    /// `arch_prctl(ARCH_SET_FS)` failed.
    pub const FS_BASE: i32 = 97;
    /// The initial stack could not be parsed within `MAX_STACK_WORDS` words.
    pub const STACK_PARSE: i32 = 98;
}

const PT_DYNAMIC: u32 = 2;
const PT_PHDR: u32 = 6;

const DT_NULL: i64 = 0;
const DT_PLTRELSZ: i64 = 2;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_RELRSZ: i64 = 35;
const DT_RELR: i64 = 36;

const R_X86_64_RELATIVE: u64 = 8;

/// ELF64 program header (`Elf64_Phdr`).
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

/// ELF64 dynamic section entry (`Elf64_Dyn`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

/// ELF64 relocation with addend (`Elf64_Rela`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

const _: () = {
    assert!(size_of::<Elf64Phdr>() == 56);
    assert!(offset_of!(Elf64Phdr, p_type) == 0);
    assert!(offset_of!(Elf64Phdr, p_vaddr) == 16);
    assert!(offset_of!(Elf64Phdr, p_memsz) == 40);
    assert!(size_of::<Elf64Dyn>() == 16);
    assert!(offset_of!(Elf64Dyn, d_tag) == 0);
    assert!(offset_of!(Elf64Dyn, d_val) == 8);
    assert!(size_of::<Elf64Rela>() == 24);
    assert!(offset_of!(Elf64Rela, r_offset) == 0);
    assert!(offset_of!(Elf64Rela, r_info) == 8);
    assert!(offset_of!(Elf64Rela, r_addend) == 16);
};

/// Ends the process with `code`; the one way every start-up refusal leaves.
#[cold]
fn refuse(code: i32) -> ! {
    // SAFETY: `exit_group` takes one scalar status and never returns.
    let _ = unsafe { syscall1(nr::EXIT_GROUP, code as usize) };
    trap_abort()
}

/// Runtime address of the dynamic section, taken as a program-counter-relative `lea` of the
/// linker-defined `_DYNAMIC` so that no relocation is needed to read it.
#[inline(always)]
fn dynamic_section_address() -> usize {
    let address: usize;
    // SAFETY: `lea` of a link-time symbol into a register touches no memory.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + _DYNAMIC]",
            out(reg) address,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    address
}

/// Returns `(AT_PHDR, AT_PHNUM, AT_PHENT)` from the auxiliary vector of the initial stack at `sp`,
/// each `0` when absent.
///
/// # Safety
///
/// `sp` must be the kernel's initial stack pointer: `argc`, `argv[argc]`, a null, the environment,
/// a null, then `(key, value)` pairs ending at `AT_NULL`.
unsafe fn auxv_program_headers(sp: *const u64) -> (u64, u64, u64) {
    // SAFETY: The caller guarantees the layout described above.
    unsafe {
        let argc = *sp as usize;
        let mut cursor = sp.wrapping_add(argc).wrapping_add(2);
        while *cursor != 0 {
            cursor = cursor.wrapping_add(1);
        }
        cursor = cursor.wrapping_add(1);
        let mut phdr = 0u64;
        let mut phnum = 0u64;
        let mut phent = 0u64;
        loop {
            let key = *cursor;
            let value = *cursor.wrapping_add(1);
            if key == AT_NULL {
                break;
            }
            if key == AT_PHDR {
                phdr = value;
            } else if key == AT_PHNUM {
                phnum = value;
            } else if key == AT_PHENT {
                phent = value;
            }
            cursor = cursor.wrapping_add(2);
        }
        (phdr, phnum, phent)
    }
}

/// Applies one `Elf64_Rela` table of `size` bytes at link-time address `table`, writing
/// `bias + addend` to `bias + r_offset` for every entry and refusing any entry that is not
/// `R_X86_64_RELATIVE` with symbol index 0.
///
/// # Safety
///
/// `bias + table` must address `size` readable bytes of relocations, and every `bias + r_offset`
/// must be writable.
unsafe fn apply_rela(bias: usize, table: u64, size: u64) {
    let first = bias.wrapping_add(table as usize) as *const Elf64Rela;
    let count = size / size_of::<Elf64Rela>() as u64;
    let mut index = 0u64;
    while index < count {
        let entry = first.wrapping_add(index as usize);
        // SAFETY: The caller guarantees the table is readable.
        let (offset, info, addend) =
            unsafe { ((*entry).r_offset, (*entry).r_info, (*entry).r_addend) };
        if info != R_X86_64_RELATIVE {
            refuse(refusal::RELOC_TYPE);
        }
        let target = bias.wrapping_add(offset as usize) as *mut u64;
        // SAFETY: The caller guarantees the relocated location is writable.
        unsafe { target.write_unaligned((bias as u64).wrapping_add(addend as u64)) };
        index += 1;
    }
}

/// Applies the `R_X86_64_RELATIVE` relocations of this static-PIE image to itself.
///
/// The load bias is the runtime address of `_DYNAMIC` minus the `p_vaddr` of `PT_DYNAMIC`. It is
/// checked against `AT_PHDR` and `PT_PHDR` when the image has a `PT_PHDR`. The relocation tables
/// are found through `DT_RELA` (`DT_RELASZ`, `DT_RELAENT`) and `DT_JMPREL` (`DT_PLTRELSZ`,
/// `DT_PLTREL`). Any other relocation kind, any `DT_REL` or `DT_RELR` table, and any inconsistency
/// ends the process with a code from [`refusal`].
///
/// # Safety
///
/// Must be called once, before any pointer stored in the image is read, with `sp` the kernel's
/// initial stack pointer, on an image whose writable segments cover every relocated location.
pub unsafe fn relocate_self(sp: *const u64) {
    // SAFETY: The caller guarantees `sp` is the kernel's initial stack pointer.
    let (phdr, phnum, phent) = unsafe { auxv_program_headers(sp) };
    if phdr == 0 || phnum == 0 || phent != size_of::<Elf64Phdr>() as u64 {
        refuse(refusal::AUXV_PHDR);
    }

    let mut dynamic_vaddr = 0u64;
    let mut dynamic_memsz = 0u64;
    let mut have_dynamic = false;
    let mut phdr_vaddr = 0u64;
    let mut have_phdr = false;
    let mut index = 0u64;
    while index < phnum {
        let header = (phdr as usize as *const Elf64Phdr).wrapping_add(index as usize);
        // SAFETY: `AT_PHDR` and `AT_PHNUM` describe the mapped program header table.
        let (kind, vaddr, memsz) =
            unsafe { ((*header).p_type, (*header).p_vaddr, (*header).p_memsz) };
        if kind == PT_DYNAMIC {
            dynamic_vaddr = vaddr;
            dynamic_memsz = memsz;
            have_dynamic = true;
        } else if kind == PT_PHDR {
            phdr_vaddr = vaddr;
            have_phdr = true;
        }
        index += 1;
    }
    if !have_dynamic {
        refuse(refusal::NO_DYNAMIC);
    }

    let dynamic = dynamic_section_address();
    let bias = dynamic.wrapping_sub(dynamic_vaddr as usize);
    if have_phdr && (phdr as usize) != bias.wrapping_add(phdr_vaddr as usize) {
        refuse(refusal::BIAS_MISMATCH);
    }

    let mut rela = 0u64;
    let mut relasz = 0u64;
    let mut relaent = 0u64;
    let mut jmprel = 0u64;
    let mut pltrelsz = 0u64;
    let mut pltrel = 0u64;
    let mut rel = 0u64;
    let mut relsz = 0u64;
    let mut relr = 0u64;
    let mut relrsz = 0u64;
    let mut terminated = false;
    let entries = dynamic_memsz / size_of::<Elf64Dyn>() as u64;
    let mut slot = 0u64;
    while slot < entries {
        let entry = (dynamic as *const Elf64Dyn).wrapping_add(slot as usize);
        // SAFETY: `PT_DYNAMIC` describes the mapped dynamic section, `slot` is inside it.
        let (tag, value) = unsafe { ((*entry).d_tag, (*entry).d_val) };
        if tag == DT_NULL {
            terminated = true;
            break;
        }
        match tag {
            DT_RELA => rela = value,
            DT_RELASZ => relasz = value,
            DT_RELAENT => relaent = value,
            DT_JMPREL => jmprel = value,
            DT_PLTRELSZ => pltrelsz = value,
            DT_PLTREL => pltrel = value,
            DT_REL => rel = value,
            DT_RELSZ => relsz = value,
            DT_RELR => relr = value,
            DT_RELRSZ => relrsz = value,
            _ => {}
        }
        slot += 1;
    }
    if !terminated {
        refuse(refusal::NO_DYNAMIC);
    }

    if rel != 0 || relsz != 0 || relr != 0 || relrsz != 0 {
        refuse(refusal::REL_OR_RELR);
    }
    if relasz != 0 {
        if rela == 0 || relaent != size_of::<Elf64Rela>() as u64 || relasz % relaent != 0 {
            refuse(refusal::RELA_LAYOUT);
        }
        // SAFETY: The table lies inside the mapped image and the caller guarantees the targets.
        unsafe { apply_rela(bias, rela, relasz) };
    }
    if jmprel != 0 || pltrelsz != 0 {
        if pltrel != DT_RELA as u64 {
            refuse(refusal::PLT_KIND);
        }
        if jmprel == 0 || pltrelsz % size_of::<Elf64Rela>() as u64 != 0 {
            refuse(refusal::RELA_LAYOUT);
        }
        // SAFETY: The table lies inside the mapped image and the caller guarantees the targets.
        unsafe { apply_rela(bias, jmprel, pltrelsz) };
    }
}

/// The whole x86-64 start-up, in the only order that is correct: relocate the image, install the
/// main thread's thread pointer, then parse the initial stack into the process state.
///
/// Ends the process with a code from [`refusal`] when the image cannot be relocated, the FS base
/// cannot be set, or the initial stack does not parse within `MAX_STACK_WORDS` words (an
/// unparsed stack would otherwise leave an empty argument and environment table without a word).
///
/// # Safety
///
/// Must be the first code run in the process, with `sp` the kernel's initial stack pointer.
pub unsafe fn start_x86_64(sp: *const u64) {
    // SAFETY: Forwarded from this function's contract.
    unsafe { relocate_self(sp) };
    if install_main_thread_pointer().is_err() {
        refuse(refusal::FS_BASE);
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe { init_from_stack(sp) };
    if !INITIALIZED.load(Ordering::Acquire) {
        refuse(refusal::STACK_PARSE);
    }
}
