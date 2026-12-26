//! Non-blocking poll/waker bridge helpers for `no_std` async executors.
//!
//! Designed for single-executor cooperative environments such as Embassy
//! or bare-metal `esp-hal` poll loops, with explicit cancellation safety.

use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use crate::error::{Error, Result};

/// Single-slot waker registration helper.
///
/// Storing a new waker replaces any previous registration. Clones are compared
/// via [`Waker::will_wake`] to avoid redundant cloning on repeated polls.
#[derive(Default)]
pub struct WakerSlot {
    waker: RefCell<Option<Waker>>,
}

impl WakerSlot {
    /// Creates an empty waker slot.
    #[inline]
    pub const fn new() -> Self {
        Self {
            waker: RefCell::new(None),
        }
    }

    /// Registers `waker`, replacing the stored waker if it differs.
    pub fn register(&self, waker: &Waker) {
        let mut slot = self.waker.borrow_mut();
        match slot.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }

    /// Takes and wakes the registered waker, if any.
    pub fn wake(&self) {
        if let Some(waker) = self.waker.borrow_mut().take() {
            waker.wake();
        }
    }

    /// Clears any stored waker without waking it.
    pub fn clear(&self) {
        let _ = self.waker.borrow_mut().take();
    }

    /// Returns `true` if a waker is currently registered.
    #[inline]
    pub fn has_waker(&self) -> bool {
        self.waker.borrow().is_some()
    }
}

/// Cancellation-safe single-flag async signal.
///
/// Multiple calls to [`Signal::set`] coalesce into a single wakeup. Dropping
/// [`SignalWait`] before it resolves clears its registered waker so stale
/// wakers are never retained.
pub struct Signal {
    signalled: RefCell<bool>,
    waker: WakerSlot,
}

impl Signal {
    /// Creates a new unsignalled [`Signal`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            signalled: RefCell::new(false),
            waker: WakerSlot::new(),
        }
    }

    /// Marks the signal as ready and wakes any waiting future.
    pub fn set(&self) {
        *self.signalled.borrow_mut() = true;
        self.waker.wake();
    }

    /// Returns `true` if the signal is currently set without consuming it.
    #[inline]
    pub fn is_set(&self) -> bool {
        *self.signalled.borrow()
    }

    /// Clears the signal flag.
    pub fn reset(&self) {
        *self.signalled.borrow_mut() = false;
    }

    /// Attempts to consume the signal without blocking.
    pub fn try_take(&self) -> bool {
        let mut flag = self.signalled.borrow_mut();
        if *flag {
            *flag = false;
            true
        } else {
            false
        }
    }

    /// Returns a cancellation-safe future that resolves when the signal is set.
    #[inline]
    pub fn wait(&self) -> SignalWait<'_> {
        SignalWait {
            signal: self,
            completed: false,
        }
    }
}

impl Default for Signal {
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`Signal::wait`].
pub struct SignalWait<'a> {
    signal: &'a Signal,
    completed: bool,
}

impl Future for SignalWait<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.signal.try_take() {
            self.completed = true;
            return Poll::Ready(());
        }
        self.signal.waker.register(cx.waker());
        // Re-check after registering to prevent lost wakeups.
        if self.signal.try_take() {
            self.signal.waker.clear();
            self.completed = true;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for SignalWait<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.signal.waker.clear();
        }
    }
}

struct RingInner<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingInner<T, N> {
    const fn new() -> Self {
        Self {
            buf: [const { None }; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, value: T) -> core::result::Result<(), T> {
        if N == 0 || self.len == N {
            return Err(value);
        }
        self.buf[self.tail] = Some(value);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let value = self.buf[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        value
    }
}

/// Bounded async SPSC ring buffer for events and frames.
///
/// Both [`EventQueue::send`] and [`EventQueue::recv`] are cancellation-safe:
/// dropping either future before completion leaves the queued items intact
/// and clears its registered waker.
///
/// **Single-waiter SPSC limit:** only one sender future and one receiver future
/// may be polled concurrently on a given queue; registering a second waiter
/// overwrites the previous waker slot.
pub struct EventQueue<T, const N: usize> {
    inner: RefCell<RingInner<T, N>>,
    rx_waker: WakerSlot,
    tx_waker: WakerSlot,
}

impl<T, const N: usize> EventQueue<T, N> {
    /// Creates an empty bounded queue of capacity `N`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: RefCell::new(RingInner::new()),
            rx_waker: WakerSlot::new(),
            tx_waker: WakerSlot::new(),
        }
    }

    /// Returns the number of items currently queued.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.borrow().len
    }

    /// Returns `true` if the queue contains no items.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if the queue is at capacity.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() == N
    }

    /// Enqueues `item` without waiting, returning `Err(Error::QueueFull)` if full.
    pub fn try_send(&self, item: T) -> Result<()> {
        let pushed = self.inner.borrow_mut().push(item);
        match pushed {
            Ok(()) => {
                self.rx_waker.wake();
                Ok(())
            }
            Err(_) => Err(Error::QueueFull),
        }
    }

    /// Dequeues the oldest item without waiting.
    pub fn try_recv(&self) -> Option<T> {
        let item = self.inner.borrow_mut().pop();
        if item.is_some() {
            self.tx_waker.wake();
        }
        item
    }

    /// Waits asynchronously until the item can be enqueued.
    ///
    /// If dropped before returning `Poll::Ready`, the pending item is NOT
    /// enqueued and the sender waker is cleared.
    #[inline]
    pub fn send(&self, item: T) -> QueueSend<'_, T, N> {
        QueueSend {
            queue: self,
            item: Some(item),
            completed: false,
        }
    }

    /// Waits asynchronously until an item is available.
    ///
    /// If dropped before returning `Poll::Ready`, no item is removed from the
    /// queue and the receiver waker is cleared.
    #[inline]
    pub fn recv(&self) -> QueueRecv<'_, T, N> {
        QueueRecv {
            queue: self,
            completed: false,
        }
    }
}

impl<T, const N: usize> Default for EventQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Cancellation-safe future returned by [`EventQueue::send`].
///
/// **Single-waiter SPSC limit:** only one `QueueSend` may wait on a queue at a time.
pub struct QueueSend<'a, T, const N: usize> {
    queue: &'a EventQueue<T, N>,
    item: Option<T>,
    completed: bool,
}

impl<T: Unpin, const N: usize> Future for QueueSend<'_, T, N> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.completed {
            return Poll::Ready(());
        }
        let Some(item) = this.item.take() else {
            this.completed = true;
            return Poll::Ready(());
        };
        let first_attempt = this.queue.inner.borrow_mut().push(item);
        match first_attempt {
            Ok(()) => {
                this.completed = true;
                this.queue.rx_waker.wake();
                Poll::Ready(())
            }
            Err(returned) => {
                this.queue.tx_waker.register(cx.waker());
                // Re-attempt after registration to avoid lost wakeups.
                let second_attempt = this.queue.inner.borrow_mut().push(returned);
                match second_attempt {
                    Ok(()) => {
                        this.completed = true;
                        this.queue.tx_waker.clear();
                        this.queue.rx_waker.wake();
                        Poll::Ready(())
                    }
                    Err(still_returned) => {
                        this.item = Some(still_returned);
                        Poll::Pending
                    }
                }
            }
        }
    }
}

impl<T, const N: usize> Drop for QueueSend<'_, T, N> {
    fn drop(&mut self) {
        if !self.completed {
            self.queue.tx_waker.clear();
        }
    }
}

/// Cancellation-safe future returned by [`EventQueue::recv`].
pub struct QueueRecv<'a, T, const N: usize> {
    queue: &'a EventQueue<T, N>,
    completed: bool,
}

impl<T, const N: usize> Future for QueueRecv<'_, T, N> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(item) = self.queue.try_recv() {
            self.completed = true;
            return Poll::Ready(item);
        }
        self.queue.rx_waker.register(cx.waker());
        if let Some(item) = self.queue.try_recv() {
            self.completed = true;
            self.queue.rx_waker.clear();
            Poll::Ready(item)
        } else {
            Poll::Pending
        }
    }
}

impl<T, const N: usize> Drop for QueueRecv<'_, T, N> {
    fn drop(&mut self) {
        if !self.completed {
            self.queue.rx_waker.clear();
        }
    }
}

/// Outcome of racing two futures with [`select2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Either<A, B> {
    /// First future resolved first.
    First(A),
    /// Second future resolved first.
    Second(B),
}

/// Races two futures concurrently without allocation.
///
/// The losing future is dropped when [`Select2`] finishes.
pub struct Select2<F1, F2> {
    first: F1,
    second: F2,
}

/// Constructs a [`Select2`] combinator racing `first` and `second`.
#[inline]
pub fn select2<F1, F2>(first: F1, second: F2) -> Select2<F1, F2> {
    Select2 { first, second }
}

impl<F1: Future, F2: Future> Future for Select2<F1, F2> {
    type Output = Either<F1::Output, F2::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: We never move `first` or `second` after pinning.
        let this = unsafe { self.get_unchecked_mut() };
        let first = unsafe { Pin::new_unchecked(&mut this.first) };
        if let Poll::Ready(val) = first.poll(cx) {
            return Poll::Ready(Either::First(val));
        }
        let second = unsafe { Pin::new_unchecked(&mut this.second) };
        if let Poll::Ready(val) = second.poll(cx) {
            return Poll::Ready(Either::Second(val));
        }
        Poll::Pending
    }
}

/// Polls an `Unpin` future once using the provided [`Context`], returning `Ok(val)` if ready
/// or `Err(Error::Timeout)` if still pending.
pub fn poll_once<F: Future + Unpin>(future: &mut F, cx: &mut Context<'_>) -> Result<F::Output> {
    match Pin::new(future).poll(cx) {
        Poll::Ready(val) => Ok(val),
        Poll::Pending => Err(Error::Timeout),
    }
}
