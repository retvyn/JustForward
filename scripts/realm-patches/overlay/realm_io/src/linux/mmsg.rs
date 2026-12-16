//! Mmsg impl.

use std::io::{ErrorKind, Result};
use std::os::unix::io::RawFd;
use std::task::{Context, Poll};

use crate::AsyncRawIO;

pub use store::SockAddrStore;
pub use store::{Const, MmsgHdrStore, Mutable};
pub use store::{MmsgMutRef, MmsgRef};
pub type MmsgHdr<'a, 'b, 'iov, 'ctrl> = MmsgHdrStore<'a, 'b, 'iov, 'ctrl, Const>;
pub type MmsgHdrMut<'a, 'b, 'iov, 'ctrl> = MmsgHdrStore<'a, 'b, 'iov, 'ctrl, Mutable>;

#[inline]
fn sendmpkts<M>(fd: RawFd, pkts: &mut [MmsgHdrStore<'_, '_, '_, '_, M>]) -> i32 {
    if pkts.is_empty() {
        return 0;
    }
    let vlen = pkts.len().min(i32::MAX as usize) as libc::c_uint;
    // SAFETY: `pkts` is uniquely borrowed as `&mut`, `MmsgHdrStore` is `#[repr(C)]` with `mmsghdr`
    // as its sole non-ZST field, and `vlen <= pkts.len()`. `sendmmsg` writes `msg_len` in-place.
    unsafe { libc::sendmmsg(fd, pkts.as_mut_ptr().cast(), vlen, 0) }
}

#[inline]
fn recvmpkts(fd: RawFd, pkts: &mut [MmsgHdrMut]) -> i32 {
    if pkts.is_empty() {
        return 0;
    }
    let vlen = pkts.len().min(i32::MAX as usize) as libc::c_uint;
    // SAFETY: `pkts` is uniquely borrowed as `&mut` with valid mutable target buffers and
    // `vlen <= pkts.len()`; timeout is NULL for non-blocking `recvmmsg`.
    unsafe { libc::recvmmsg(fd, pkts.as_mut_ptr().cast(), vlen, 0, std::ptr::null_mut()) }
}

fn poll_sendmpkts<S, M>(
    sock: &S,
    cx: &mut Context<'_>,
    pkts: &mut [MmsgHdrStore<'_, '_, '_, '_, M>],
) -> Poll<Result<usize>>
where
    S: AsyncRawIO + Unpin,
{
    if pkts.is_empty() {
        return Poll::Ready(Ok(0));
    }
    sock.poll_write_raw(cx, || sendmpkts(sock.as_raw_fd(), pkts) as isize)
}

fn poll_recvmpkts<S>(sock: &S, cx: &mut Context<'_>, pkts: &mut [MmsgHdrMut]) -> Poll<Result<usize>>
where
    S: AsyncRawIO + Unpin,
{
    if pkts.is_empty() {
        return Poll::Ready(Ok(0));
    }
    sock.poll_read_raw(cx, || recvmpkts(sock.as_raw_fd(), pkts) as isize)
}

/// Send multiple packets.
pub async fn send_mul_pkts<S, M>(sock: &S, pkts: &mut [MmsgHdrStore<'_, '_, '_, '_, M>]) -> Result<usize>
where
    S: AsyncRawIO + Unpin,
{
    if pkts.is_empty() {
        return Ok(0);
    }
    std::future::poll_fn(move |cx| poll_sendmpkts(sock, cx, pkts)).await
}

/// Recv multiple packets.
pub async fn recv_mul_pkts<S>(sock: &S, pkts: &mut [MmsgHdrMut<'_, '_, '_, '_>]) -> Result<usize>
where
    S: AsyncRawIO + Unpin,
{
    if pkts.is_empty() {
        return Ok(0);
    }
    std::future::poll_fn(move |cx| poll_recvmpkts(sock, cx, pkts)).await
}

/// Non-blocking receive of multiple packets; retries on `EINTR` and clears Tokio readiness on `WouldBlock`.
pub fn try_recv_mul_pkts<S>(sock: &S, pkts: &mut [MmsgHdrMut<'_, '_, '_, '_>]) -> Result<usize>
where
    S: AsyncRawIO,
{
    if pkts.is_empty() {
        return Ok(0);
    }
    loop {
        match sock.x_try_io(tokio::io::Interest::READABLE, || match recvmpkts(sock.as_raw_fd(), pkts) {
            x if x >= 0 => Ok(x as usize),
            _ => Err(S::check_wouldblock()),
        }) {
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}

mod store {
    use libc::{mmsghdr, msghdr};
    use socket2::{SockAddr, SockAddrStorage};
    use std::io::{IoSlice, IoSliceMut};
    use std::marker::PhantomData;
    use std::net::SocketAddr;
    use std::{mem, slice};

    /// Marker.
    #[derive(Debug, Clone, Copy)]
    pub struct Const {}

    /// Marker.
    #[derive(Debug, Clone, Copy)]
    pub struct Mutable {}

    // SAFETY: `mmsghdr` is POD and all referenced buffers (`SockAddrStore`, `IoSlice[Mut]`, `[u8]`) are `Send`.
    unsafe impl<'a, 'b, 'iov, 'ctrl, M> Send for MmsgHdrStore<'a, 'b, 'iov, 'ctrl, M> {}

    // SAFETY: Inner pointers come from references ruled by the borrow-checker; neither `Const` nor
    // `&Mutable` permits mutating pointees, and mutable access requires `&mut MmsgHdrStore<..., Mutable>`.
    unsafe impl<'a, 'b, 'iov, 'ctrl, M> Sync for MmsgHdrStore<'a, 'b, 'iov, 'ctrl, M> {}

    /// Represent [`libc::mmsghdr`].
    #[repr(C)]
    pub struct MmsgHdrStore<'a, 'b, 'iov, 'ctrl, M> {
        pub(crate) store: mmsghdr,
        _type: PhantomData<M>,
        _lifetime: PhantomData<(&'a (), &'b (), &'iov (), &'ctrl ())>,
    }

    /// Constant field accessor for [`MmsgHdrStore`].
    pub struct MmsgRef<'a, 'b, 'iov, 'ctrl, 'this> {
        addr: Option<&'a SockAddrStorage>,
        iovec: &'iov [IoSlice<'b>],
        control: &'ctrl [u8],
        flags: &'this i32,
        nbytes: u32,
        _lifetime: PhantomData<&'this ()>,
    }

    /// Mutable field accessor for [`MmsgHdrStore`].
    pub struct MmsgMutRef<'a, 'b, 'iov, 'ctrl, 'this> {
        addr: Option<&'a mut SockAddrStorage>,
        iovec: &'iov mut [IoSliceMut<'b>],
        control: &'ctrl mut [u8],
        flags: &'this mut i32,
        nbytes: u32,
        _lifetime: PhantomData<&'this ()>,
    }

    #[rustfmt::skip]
    macro_rules! access_fn {
        (!ref, $field: ident, $type: ty) => {
            pub fn $field(&self) -> $type { &self.$field }
        };
        (!mut, $field: ident, $type: ty) => {
            pub fn $field(&mut self) -> $type { &mut self.$field }
        };
        (!val, $field: ident, $type: ty) => {
            pub fn $field(&self) -> $type { self.$field }
        };
    }

    impl<'a, 'b, 'iov, 'ctrl, 'this> MmsgRef<'a, 'b, 'iov, 'ctrl, 'this> {
        access_fn!(!val, addr, Option<&'a SockAddrStorage>);
        access_fn!(!ref, iovec, &&'iov [IoSlice<'b>]);
        access_fn!(!ref, control, &&'ctrl [u8]);
        access_fn!(!ref, flags, &&'this i32);
        access_fn!(!val, nbytes, u32);
    }

    impl<'a, 'b, 'iov, 'ctrl, 'this> MmsgMutRef<'a, 'b, 'iov, 'ctrl, 'this> {
        pub fn addr(&mut self) -> Option<&mut SockAddrStorage> {
            self.addr.as_deref_mut()
        }
        access_fn!(!mut, iovec, &mut &'iov mut [IoSliceMut<'b>]);
        access_fn!(!mut, control, &mut &'ctrl mut [u8]);
        access_fn!(!mut, flags, &mut &'this mut i32);
        access_fn!(!val, nbytes, u32);
    }

    #[inline]
    const unsafe fn make_slice<'a, T>(ptr: *const T, n: usize) -> &'a [T] {
        if n == 0 || ptr.is_null() {
            return &[];
        }
        // SAFETY: Caller guarantees non-null `ptr` is aligned and valid for `n` initialized `T`s for `'a`.
        unsafe { slice::from_raw_parts(ptr, n) }
    }

    #[inline]
    unsafe fn make_slice_mut<'a, T>(ptr: *mut T, n: usize) -> &'a mut [T] {
        if n == 0 || ptr.is_null() {
            return &mut [];
        }
        // SAFETY: Caller guarantees non-null `ptr` is aligned and uniquely valid for `n` initialized `T`s for `'a`.
        unsafe { slice::from_raw_parts_mut(ptr, n) }
    }

    impl<'a, 'b, 'iov, 'ctrl, M> MmsgHdrStore<'a, 'b, 'iov, 'ctrl, M> {
        /// New zeroed storage.
        pub const fn new() -> Self {
            Self {
                // SAFETY: `libc::mmsghdr` is a plain C struct for which all-zero bytes is valid.
                store: unsafe { mem::zeroed::<mmsghdr>() },
                _type: PhantomData,
                _lifetime: PhantomData,
            }
        }

        /// Return byte count transferred for this message.
        #[inline]
        pub const fn nbytes(&self) -> u32 {
            self.store.msg_len
        }

        /// Get constant accessor.
        #[rustfmt::skip]
        pub fn get_ref<'this>(&'this self) -> MmsgRef<'a, 'b, 'iov, 'ctrl, 'this> {
            let msghdr {
                msg_name, msg_namelen: _,
                msg_iov, msg_iovlen,
                msg_control, msg_controllen, ..
            } = self.store.msg_hdr;
            let addr = if msg_name.is_null() {
                None
            } else {
                // SAFETY: Non-null `msg_name` was set by `with_addr` from a valid `SockAddrStorage` for `'a`.
                Some(unsafe { &*msg_name.cast::<SockAddrStorage>() })
            };
            let iov_len = usize::try_from(msg_iovlen).unwrap_or(0);
            let ctrl_len = usize::try_from(msg_controllen).unwrap_or(0);
            // SAFETY: Non-null `msg_iov` and `msg_control` were set by `with_iovec`/`with_control`
            // from valid slices for lifetimes `'iov`/`'b` and `'ctrl`.
            unsafe { MmsgRef {
                addr,
                iovec: make_slice(msg_iov.cast(), iov_len),
                control: make_slice(msg_control.cast(), ctrl_len),
                flags: &self.store.msg_hdr.msg_flags,
                nbytes: self.store.msg_len,
                _lifetime: PhantomData,
            }}
        }
    }

    impl<'a, 'b, 'iov, 'ctrl, M> Default for MmsgHdrStore<'a, 'b, 'iov, 'ctrl, M> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<'a, 'b, 'iov, 'ctrl> MmsgHdrStore<'a, 'b, 'iov, 'ctrl, Const> {
        /// Set target address.
        pub const fn with_addr(mut self, addr: &'a SockAddrStore) -> Self {
            self.store.msg_hdr.msg_name = addr.0.as_ptr() as *mut _;
            self.store.msg_hdr.msg_namelen = addr.0.len() as _;
            self
        }

        /// Set data to send.
        pub const fn with_iovec(mut self, iov: &'iov [IoSlice<'b>]) -> Self {
            let len = if iov.len() > i32::MAX as usize {
                i32::MAX as usize
            } else {
                iov.len()
            };
            self.store.msg_hdr.msg_iov = iov.as_ptr() as *mut _;
            self.store.msg_hdr.msg_iovlen = len as _;
            self
        }

        /// Set control message to send.
        pub const fn with_control(mut self, ctrl: &'ctrl [u8]) -> Self {
            let len = if ctrl.len() > i32::MAX as usize {
                i32::MAX as usize
            } else {
                ctrl.len()
            };
            self.store.msg_hdr.msg_control = ctrl.as_ptr() as *mut _;
            self.store.msg_hdr.msg_controllen = len as _;
            self
        }

        /// Set message flags to send.
        pub const fn with_flags(mut self, flags: i32) -> Self {
            self.store.msg_hdr.msg_flags = flags;
            self
        }
    }

    impl<'a, 'b, 'iov, 'ctrl> MmsgHdrStore<'a, 'b, 'iov, 'ctrl, Mutable> {
        /// Set storage to accommodate peer address.
        pub fn with_addr(mut self, addr: &'a mut SockAddrStore) -> Self {
            self.store.msg_hdr.msg_name = addr.0.as_mut_ptr().cast();
            self.store.msg_hdr.msg_namelen = mem::size_of::<SockAddrStorage>() as _;
            self
        }

        /// Set storage to receive data.
        pub fn with_iovec(mut self, iov: &'iov mut [IoSliceMut<'b>]) -> Self {
            self.store.msg_hdr.msg_iov = iov.as_mut_ptr().cast();
            self.store.msg_hdr.msg_iovlen = iov.len().min(i32::MAX as usize) as _;
            self
        }

        /// Set storage to receive control message.
        pub fn with_control(mut self, ctrl: &'ctrl mut [u8]) -> Self {
            self.store.msg_hdr.msg_control = ctrl.as_mut_ptr().cast();
            self.store.msg_hdr.msg_controllen = ctrl.len().min(i32::MAX as usize) as _;
            self
        }

        /// Get mutable accessor.
        #[rustfmt::skip]
        pub fn get_mut<'this>(&'this mut self) -> MmsgMutRef<'a, 'b, 'iov, 'ctrl, 'this> {
            let msghdr {
                msg_name, msg_namelen: _,
                msg_iov, msg_iovlen,
                msg_control, msg_controllen, ..
            } = self.store.msg_hdr;
            let addr = if msg_name.is_null() {
                None
            } else {
                // SAFETY: Non-null `msg_name` was set by `Mutable::with_addr` from a uniquely
                // borrowed `SockAddrStorage` for `'a`.
                Some(unsafe { &mut *msg_name.cast::<SockAddrStorage>() })
            };
            let iov_len = usize::try_from(msg_iovlen).unwrap_or(0);
            let ctrl_len = usize::try_from(msg_controllen).unwrap_or(0);
            // SAFETY: Non-null `msg_iov` and `msg_control` were set by `Mutable::with_iovec` /
            // `with_control` from uniquely borrowed slices for lifetimes `'iov`/`'b` and `'ctrl`.
            unsafe { MmsgMutRef {
                addr,
                iovec: make_slice_mut(msg_iov.cast(), iov_len),
                control: make_slice_mut(msg_control.cast(), ctrl_len),
                flags: &mut self.store.msg_hdr.msg_flags,
                nbytes: self.store.msg_len,
                _lifetime: PhantomData,
            }}
        }
    }

    /// Represent [`libc::sockaddr_storage`].
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    #[repr(C)]
    pub struct SockAddrStore(pub(crate) SockAddr);

    impl SockAddrStore {
        /// New zeroed storage.
        pub fn new() -> Self {
            let store = SockAddrStorage::zeroed();
            let sizeof = store.size_of();
            // SAFETY: `store` is zero-initialized with full `sockaddr_storage` capacity for recv syscalls.
            Self(unsafe { SockAddr::new(store, sizeof) })
        }
    }

    impl Default for SockAddrStore {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<T> From<T> for SockAddrStore
    where
        SockAddr: From<T>,
    {
        fn from(addr: T) -> Self {
            Self(addr.into())
        }
    }

    impl From<SockAddrStore> for SocketAddr {
        fn from(store: SockAddrStore) -> Self {
            store
                .0
                .as_socket()
                .unwrap_or_else(|| SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0)))
        }
    }
}
