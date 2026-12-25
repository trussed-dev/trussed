#![allow(clippy::transmute_ptr_to_ptr)]
// Ignore lint caused by interchange! macro
#![allow(clippy::derive_partial_eq_without_eq)]

use core::{
    mem::ManuallyDrop,
    ops::{Deref, DerefMut},
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

use heapless::pool::boxed::{Box, BoxBlock};
use interchange::{Channel, Requester, Responder};
use trussed_core::{
    api::{Reply, Request},
    Error,
};
use zeroize::Zeroize;

use crate::backend::BackendId;
use crate::types::{Context, CoreContext};

// Keep the pool private
mod pool {
    use super::RequestOrReply;
    heapless::box_pool!(InterchangePool: RequestOrReply);
}

use pool::InterchangePool;

pub union RequestOrReply {
    request: ManuallyDrop<Request>,
    reply: ManuallyDrop<Reply>,
}

pub struct RequestBox(Box<InterchangePool>);
impl RequestBox {
    pub fn alloc(request: Request) -> Option<Self> {
        InterchangePool
            .alloc(RequestOrReply {
                request: ManuallyDrop::new(request),
            })
            .map(Self)
            .ok()
    }
}
impl Deref for RequestBox {
    type Target = Request;
    fn deref(&self) -> &Request {
        // SAFETY: RequestBox is only created with `request`
        unsafe { &self.0.request }
    }
}
impl DerefMut for RequestBox {
    fn deref_mut(&mut self) -> &mut Request {
        // SAFETY: RequestBox is only created with `request`
        unsafe { &mut self.0.request }
    }
}

impl Drop for RequestBox {
    fn drop(&mut self) {
        // SAFETY: RequestBox is only created with `request`
        unsafe {
            self.0.request.zeroize();
            ManuallyDrop::drop(&mut self.0.request);
        }
    }
}

pub struct ReplyBox(Box<InterchangePool>);
impl ReplyBox {
    pub fn alloc(reply: Reply) -> Option<Self> {
        InterchangePool
            .alloc(RequestOrReply {
                reply: ManuallyDrop::new(reply),
            })
            .map(Self)
            .ok()
    }
}
impl Deref for ReplyBox {
    type Target = Reply;
    fn deref(&self) -> &Reply {
        // SAFETY: RequestBox is only created with `reply`
        unsafe { &self.0.reply }
    }
}
impl DerefMut for ReplyBox {
    fn deref_mut(&mut self) -> &mut Reply {
        // SAFETY: RequestBox is only created with `reply`
        unsafe { &mut self.0.reply }
    }
}

impl Drop for ReplyBox {
    fn drop(&mut self) {
        // SAFETY: RequestBox is only created with `reply`
        unsafe {
            self.0.reply.zeroize();
            ManuallyDrop::drop(&mut self.0.reply);
        }
    }
}

/// # SAFETY
/// Must only be called once in a program.
#[doc(hidden)]
pub fn initialize_boxes() {
    static ONCE: AtomicBool = AtomicBool::new(false);
    static mut INTERCHANGE_BLOCKS: [BoxBlock<RequestOrReply>; 2] = [const { BoxBlock::new() }; 2];
    if ONCE.swap(true, Relaxed) {
        return;
    }
    let interchange_blocks = unsafe { &mut *addr_of_mut!(INTERCHANGE_BLOCKS) };
    for block in interchange_blocks {
        InterchangePool.manage(block);
    }
}

pub type TrussedChannel = Channel<RequestBox, Result<ReplyBox, Error>>;
pub type TrussedResponder<'a> = Responder<'a, RequestBox, Result<ReplyBox, Error>>;
pub type TrussedRequester<'a> = Requester<'a, RequestBox, Result<ReplyBox, Error>>;

// pub use interchange::TrussedInterchange;

// TODO: The request pipe should block if there is an unhandled
// previous request/reply. As a side effect, the service should always
// be able to assume that the reply pipe is "ready".

// PRIOR ART:
// https://xenomai.org/documentation/xenomai-2.4/html/api/group__native__queue.html
// https://doc.micrium.com/display/osiiidoc/Using+Message+Queues

pub struct ServiceEndpoint<'a, I: 'static, C> {
    pub(crate) interchange: TrussedResponder<'a>,
    // service (trusted) has this, not client (untrusted)
    // used among other things to namespace cryptographic material
    pub(crate) ctx: Context<C>,
    pub(crate) backends: &'static [BackendId<I>],
}

impl<'a, I: 'static, C: Default> ServiceEndpoint<'a, I, C> {
    pub fn new(
        interchange: TrussedResponder<'a>,
        context: CoreContext,
        backends: &'static [BackendId<I>],
    ) -> Self {
        Self {
            interchange,
            ctx: context.into(),
            backends,
        }
    }
}

// pub type ClientEndpoint = Requester<TrussedInterchange>;

#[cfg(test)]
mod tests {
    use super::TrussedChannel;
    use core::mem;
    use trussed_core::api::{Reply, Request};

    // The following checks are used to ensure that we don’t accidentally increase the interchange
    // size.  Bumping the size is not a breaking change but should only be done if really
    // necessary.

    const MAX_SIZE: usize = 2416
        + if cfg!(feature = "test-increased-interchange-size") {
            // our largest request has a Message and a Signature field and the mldsa44 feature bumps
            // those by 1024 and 1408 bytes
            1024 + 1408
        } else {
            0
        };

    #[test]
    fn test_sizes() {
        super::initialize_boxes();
        let request_size = mem::size_of::<Request>();
        let reply_size = mem::size_of::<Reply>();
        let channel_size = mem::size_of::<TrussedChannel>();

        assert!(request_size <= MAX_SIZE, "request_size = {request_size}");
        assert!(reply_size <= MAX_SIZE, "reply_size = {request_size}");

        // Allow some overhead for the channel metadata
        assert!(channel_size <= 128, "channel_size = {channel_size}");
    }
}
