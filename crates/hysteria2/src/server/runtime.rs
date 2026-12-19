//! Track the lifetime of the endpoint and connection drivers without
//! changing the runtime on which Quinn spawns them.
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime};
use std::{future::Future, io, net::UdpSocket, pin::Pin, sync::Arc, time::Instant};
use tokio_util::task::TaskTracker;

#[derive(Debug)]
pub(super) struct Tracked {
    pub runtime: Arc<dyn Runtime>,
    pub tasks: TaskTracker,
}

impl Runtime for Tracked {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        self.runtime.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.runtime
            .spawn(Box::pin(self.tasks.track_future(future)));
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.runtime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        self.runtime.now()
    }
}
