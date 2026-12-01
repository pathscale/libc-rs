//! AArch64 `struct epoll_event` layout (16 bytes, not packed).

use core::mem::{offset_of, size_of};

/// AArch64 16-byte `struct epoll_event` layout (`events`, 4-byte pad, 64-bit `data`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpollEvent {
    pub events: u32,
    pub _pad: u32,
    pub data: u64,
}

const _: () = {
    assert!(size_of::<EpollEvent>() == 16);
    assert!(offset_of!(EpollEvent, events) == 0);
    assert!(offset_of!(EpollEvent, _pad) == 4);
    assert!(offset_of!(EpollEvent, data) == 8);
};
