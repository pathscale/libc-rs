//! x86-64 `struct epoll_event` layout (12 bytes, packed).

use core::mem::{align_of, offset_of, size_of};

/// x86-64 12-byte `struct epoll_event`: `events` and a 64-bit `data` with no padding between them
/// (`EPOLL_PACKED` in `include/uapi/linux/eventpoll.h`).
///
/// Copy `data` out by value; a reference to a field of a packed struct is not allowed.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

const _: () = {
    assert!(size_of::<EpollEvent>() == 12);
    assert!(align_of::<EpollEvent>() == 1);
    assert!(offset_of!(EpollEvent, events) == 0);
    assert!(offset_of!(EpollEvent, data) == 4);
};
