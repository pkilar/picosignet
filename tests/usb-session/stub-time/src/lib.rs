//! Virtual-clock stand-in for embassy-time.
use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::pin::pin;
use std::task::Poll;

thread_local!(pub static NOW_US: Cell<u64> = const { Cell::new(0) });
fn now() -> u64 { NOW_US.with(Cell::get) }

#[derive(Clone, Copy)]
pub struct Duration(pub u64);
impl Duration {
    pub const fn from_secs(s: u64) -> Self { Duration(s * 1_000_000) }
    pub const fn from_millis(ms: u64) -> Self { Duration(ms * 1_000) }
}
pub struct Timer;
impl Timer {
    pub fn after(d: Duration) -> impl Future<Output = ()> {
        let at = now() + d.0;
        poll_fn(move |_| if now() >= at { Poll::Ready(()) } else { Poll::Pending })
    }
    pub fn after_millis(ms: u64) -> impl Future<Output = ()> {
        Self::after(Duration::from_millis(ms))
    }
}
#[derive(Debug)]
pub struct TimeoutError;
pub async fn with_timeout<F: Future>(d: Duration, f: F) -> Result<F::Output, TimeoutError> {
    let at = now() + d.0;
    let mut f = pin!(f);
    poll_fn(|cx| {
        if let Poll::Ready(v) = f.as_mut().poll(cx) {
            return Poll::Ready(Ok(v));
        }
        if now() >= at { Poll::Ready(Err(TimeoutError)) } else { Poll::Pending }
    })
    .await
}
