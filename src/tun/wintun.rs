//! Wintun data plane for an adapter created by this engine. tun-rs owns the
//! adapter, address configuration and rollback. Adopted devices keep their
//! caller-provided session and never pass through this module.
//!
//! ABI: wintun.h, Wintun 0.14.1. Use only the DLL already loaded by absolute
//! path. Verify the adapter LUID before starting the sole packet session.
use libloading::os::windows::Library;
use std::{
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
};
use tokio::sync::Notify;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_OBJECT_0},
    NetworkManagement::{IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH},
    System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
};

struct Api {
    open: unsafe extern "system" fn(*const u16) -> HANDLE,
    close: unsafe extern "system" fn(HANDLE),
    luid: unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(HANDLE, u32) -> HANDLE,
    end: unsafe extern "system" fn(HANDLE),
    event: unsafe extern "system" fn(HANDLE) -> HANDLE,
    receive: unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(HANDLE, *const u8),
    allocate: unsafe extern "system" fn(HANDLE, u32) -> *mut u8,
    send: unsafe extern "system" fn(HANDLE, *const u8),
    _library: Library,
}

impl Api {
    fn open_loaded() -> io::Result<Self> {
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        let lib = Library::open_already_loaded(&path).map_err(io::Error::other)?;
        // SAFETY: all signatures use the Wintun ABI. The library reference
        // outlives every handle, wait and borrowed packet.
        unsafe {
            Ok(Self {
                open: *lib.get("WintunOpenAdapter").map_err(io::Error::other)?,
                close: *lib.get("WintunCloseAdapter").map_err(io::Error::other)?,
                luid: *lib.get("WintunGetAdapterLUID").map_err(io::Error::other)?,
                start: *lib.get("WintunStartSession").map_err(io::Error::other)?,
                end: *lib.get("WintunEndSession").map_err(io::Error::other)?,
                event: *lib
                    .get("WintunGetReadWaitEvent")
                    .map_err(io::Error::other)?,
                receive: *lib.get("WintunReceivePacket").map_err(io::Error::other)?,
                release: *lib
                    .get("WintunReleaseReceivePacket")
                    .map_err(io::Error::other)?,
                allocate: *lib
                    .get("WintunAllocateSendPacket")
                    .map_err(io::Error::other)?,
                send: *lib.get("WintunSendPacket").map_err(io::Error::other)?,
                _library: lib,
            })
        }
    }
}

struct PacketIo {
    api: Api,
    adapter: HANDLE,
    handle: HANDLE,
}

// SAFETY: Wintun documents concurrent send and receive. The handles are
// private, and closing them requires exclusive ownership after the last
// borrow of a receive slot and completion of the last send.
unsafe impl Send for PacketIo {}
unsafe impl Sync for PacketIo {}

impl Drop for PacketIo {
    fn drop(&mut self) {
        // SAFETY: construction records each successful acquisition. The
        // driver owns its read event and closes it with the session.
        unsafe {
            if !self.handle.is_null() {
                (self.api.end)(self.handle);
            }
            if !self.adapter.is_null() {
                (self.api.close)(self.adapter);
            }
        }
    }
}

/// A receive slot cannot escape the current iteration of the device loop.
/// The session remains borrowed until the packet is returned to the ring.
pub(super) struct Delivery<'a> {
    pub len: usize,
    slot: Option<(&'a PacketIo, &'a [u8])>,
}
impl Delivery<'_> {
    pub fn plain(len: usize) -> Self {
        Self { len, slot: None }
    }
    pub fn bytes<'a>(&'a self, buf: &'a [u8]) -> &'a [u8] {
        match self.slot {
            Some((_, packet)) => packet,
            None => &buf[..self.len],
        }
    }
}
impl Drop for Delivery<'_> {
    fn drop(&mut self) {
        if let Some((s, packet)) = self.slot.take() {
            // SAFETY: this is the exact pointer returned by WintunReceivePacket.
            // No slice can outlive this guard. The release API is thread-safe.
            unsafe {
                (s.api.release)(s.handle, packet.as_ptr());
            }
        }
    }
}

#[derive(Default)]
struct Signal {
    wake: Notify,
    failure: AtomicI32,
}

fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: no name or security attributes. Take ownership on success.
    unsafe {
        let handle = CreateEventW(ptr::null(), 0, 0, ptr::null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// One sleeping waiter per owned interface. It never receives packets or
/// calls back into user code. A permit can coalesce a whole burst because
/// the sole reader always checks the ring before waiting.
struct ReadWait {
    stop: OwnedHandle,
    worker: Option<std::thread::JoinHandle<()>>,
    signal: Arc<Signal>,
}

impl ReadWait {
    fn new(event: BorrowedHandle<'_>) -> io::Result<Self> {
        let stop = new_event()?;
        let signal = Arc::new(Signal::default());
        let done = stop.try_clone()?;
        let readable = event.try_clone_to_owned()?;
        let thread_signal = signal.clone();
        let worker = std::thread::Builder::new()
            .name("wintun-ready".to_owned())
            .stack_size(128 * 1024)
            .spawn(move || {
                // Both handles are owned by the worker. Stop takes priority
                // if both events become ready during shutdown.
                let events = [done.as_raw_handle(), readable.as_raw_handle()];
                loop {
                    // SAFETY: both owned handles outlive the wait.
                    let rc = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) };
                    if rc == WAIT_OBJECT_0 {
                        break;
                    }
                    if rc != WAIT_OBJECT_0 + 1 {
                        let code = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        thread_signal.failure.store(code.max(1), Ordering::Release);
                        thread_signal.wake.notify_one();
                        break;
                    }
                    thread_signal.wake.notify_one();
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
            signal,
        })
    }

    async fn readable(&self) -> io::Result<()> {
        self.signal.wake.notified().await;
        let code = self.signal.failure.load(Ordering::Acquire);
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code))
        }
    }
}

impl Drop for ReadWait {
    fn drop(&mut self) {
        // SAFETY: the stop handle is live and exclusively owned.
        unsafe {
            SetEvent(self.stop.as_raw_handle());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Drop the waiter before the packet session, and both before tun-rs closes
// the adapter. Neither the worker nor a received packet can outlive the I/O.
pub(super) struct Session {
    wait: ReadWait,
    io: PacketIo,
}

impl Session {
    pub fn start(device: &tun_rs::AsyncDevice, capacity: u32) -> io::Result<Self> {
        let mut expected = NET_LUID_LH::default();
        let index = device.if_index()?;
        // SAFETY: valid stack allocation for the result.
        let rc = unsafe { ConvertInterfaceIndexToLuid(index, &mut expected) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let mut name: Vec<u16> = std::ffi::OsStr::new(&device.name()?)
            .encode_wide()
            .collect();
        name.push(0);
        let mut s = PacketIo {
            api: Api::open_loaded()?,
            adapter: ptr::null_mut(),
            handle: ptr::null_mut(),
        };
        // SAFETY: WintunOpenAdapter receives a terminated string. Subsequent
        // calls only use acquired handles, never a borrowed user's device.
        unsafe {
            s.adapter = (s.api.open)(name.as_ptr());
            if s.adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut actual = NET_LUID_LH::default();
            (s.api.luid)(s.adapter, &mut actual);
            if actual.Value != expected.Value {
                return Err(io::Error::other("Wintun identity changed"));
            }
            s.handle = (s.api.start)(s.adapter, capacity);
            if s.handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = (s.api.event)(s.handle);
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            // Wintun owns the original. ReadWait duplicates it before
            // handing it to the worker, so no borrowed pointer escapes.
            let wait = ReadWait::new(BorrowedHandle::borrow_raw(event))?;
            Ok(Self { wait, io: s })
        }
    }

    pub fn try_recv(&self) -> io::Result<Delivery<'_>> {
        let mut size = 0;
        // SAFETY: size points to a valid DWORD, and the session is live.
        let data = unsafe { (self.io.api.receive)(self.io.handle, &mut size) };
        if data.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(e)
            };
        }
        if size > 65535 {
            // SAFETY: do not expose oversized packets even if the driver
            // reports an invalid size. The slot is still owed one release.
            unsafe {
                (self.io.api.release)(self.io.handle, data);
            }
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the API guarantees a non-null, initialized packet of size
        // bytes exclusively owned by this receiver until the matching release.
        let packet = unsafe { std::slice::from_raw_parts(data, size as usize) };
        Ok(Delivery {
            len: packet.len(),
            slot: Some((&self.io, packet)),
        })
    }

    pub async fn recv(&self) -> io::Result<Delivery<'_>> {
        loop {
            match self.try_recv() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait.readable().await?,
                r => return r,
            }
        }
    }

    fn try_send(&self, buf: &[u8]) -> io::Result<()> {
        self.try_parts(buf, &[], &[])
    }

    fn try_parts(&self, head: &[u8], left: &[u8], right: &[u8]) -> io::Result<()> {
        let n = head
            .len()
            .checked_add(left.len())
            .and_then(|n| n.checked_add(right.len()))
            .filter(|&n| n > 0 && n <= 65535)
            .ok_or(io::ErrorKind::InvalidInput)?;
        // SAFETY: all input slices come from the stack's ordinary buffers,
        // disjoint from the Wintun transmit ring. Once a slot is reserved,
        // no suspension, user code or fallible work occurs until publication.
        unsafe {
            let slot = (self.io.api.allocate)(self.io.handle, n as u32);
            if slot.is_null() {
                let e = io::Error::last_os_error();
                return if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    Err(e)
                };
            }
            ptr::copy_nonoverlapping(head.as_ptr(), slot, head.len());
            ptr::copy_nonoverlapping(left.as_ptr(), slot.add(head.len()), left.len());
            ptr::copy_nonoverlapping(
                right.as_ptr(),
                slot.add(head.len() + left.len()),
                right.len(),
            );
            (self.io.api.send)(self.io.handle, slot);
        }
        Ok(())
    }

    pub async fn send(&self, buf: &[u8]) -> io::Result<()> {
        match self.try_send(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            r => return r,
        }
        // There is no writable event. Driver bursts usually drain well
        // before a Windows timer tick. Give the other tasks a chance to
        // run first. Use a timer only for sustained backpressure.
        let start = std::time::Instant::now();
        loop {
            if start.elapsed() < std::time::Duration::from_micros(150) {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            match self.try_send(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if start.elapsed().as_secs() >= 5 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                r => return r,
            }
        }
    }
}

impl hopium_netstack::SegmentWriter for Session {
    fn try_write(&self, header: &[u8], left: &[u8], right: &[u8]) -> io::Result<()> {
        self.try_parts(header, left, right)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::windows::io::AsHandle, time::Duration};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    #[tokio::test]
    async fn cancelled_read_and_idle_shutdown_do_not_steal_a_driver_event() {
        let input = new_event().unwrap();
        let wait = ReadWait::new(input.as_handle()).unwrap();
        for _ in 0..64 {
            {
                let read = std::pin::pin!(wait.readable());
                assert!(futures_util::poll!(read).is_pending());
            }
            // SAFETY: the test owns the event for the whole loop.
            assert_ne!(unsafe { SetEvent(input.as_raw_handle()) }, 0);
            tokio::time::timeout(Duration::from_secs(3), wait.readable())
                .await
                .unwrap()
                .unwrap();
        }
        drop(wait);
        // SAFETY: the original event still belongs to this test. No waiter
        // may consume it after drop returns.
        unsafe {
            assert_ne!(SetEvent(input.as_raw_handle()), 0);
            assert_eq!(WaitForSingleObject(input.as_raw_handle(), 0), WAIT_OBJECT_0);
        }
    }
}
