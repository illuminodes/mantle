use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use mantle::network::Network;
use mantle::primitives::{BlockHeader, BlockHeight};
use quetzalcoatl::spsc;

use crate::feed_item::{FedBlock, FeedItem};
use crate::feed_request::{BlockStaging, BlocksRequest, FeedRequest, HeaderRequest, SurveyRequest};
use crate::{Fetcher, HeaderAdmission, MemoryBlocks, RecvBuffers};

/// Where a [`crate::BlockFeed`]'s fetcher connects and caches.
#[derive(Debug, Clone)]
pub struct FeedSpec {
    pub network: Network,
    pub peers: Vec<SocketAddrV4>,
    pub cache_dir: PathBuf,
    /// Blocks the hand-over ring holds; one window lets the next window
    /// download while the caller works on this one.
    pub buffered: usize,
    /// The fetcher's receive-buffer pool.
    pub recv_buffers: RecvBuffers,
}

pub(crate) enum FeedStop {
    ReceiverGone,
    Failed(String),
}

/// The thread side: owns the [`Fetcher`], whose `io_uring` cannot cross
/// threads, and answers requests one at a time.
pub(crate) struct FeedWorker<A> {
    pub(crate) spec: FeedSpec,
    pub(crate) requests: spsc::Consumer<FeedRequest<A>>,
    pub(crate) items: spsc::Producer<FeedItem<A>>,
    pub(crate) cancel: Arc<AtomicBool>,
}

impl<A: HeaderAdmission> FeedWorker<A> {
    pub(crate) const FETCH_ATTEMPTS: u32 = 5;

    pub(crate) fn run(mut self) {
        let spec = &self.spec;
        let mut fetcher = match Fetcher::with_buffers(spec.network, spec.peers.clone(), &spec.cache_dir, spec.recv_buffers) {
            Ok(fetcher) => fetcher,
            Err(error) => {
                let _ = self.items.push_block(FeedItem::Failed(format!("fetcher init: {error}")));
                return;
            }
        };
        while let Some(request) = self.requests.pop_block() {
            let outcome = match request {
                FeedRequest::Headers(request) => self.headers(&mut fetcher, request),
                FeedRequest::Survey(request) => self.survey(&mut fetcher, &request),
                FeedRequest::Blocks(request) => self.blocks(&mut fetcher, &request),
                FeedRequest::Discard => self.discard(&mut fetcher),
            };
            match outcome {
                Ok(()) => {}
                Err(FeedStop::ReceiverGone) => return,
                Err(FeedStop::Failed(message)) => {
                    if self.send(FeedItem::Failed(message)).is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn send(&self, item: FeedItem<A>) -> Result<(), FeedStop> {
        self.items.push_block(item).map_err(|_| FeedStop::ReceiverGone)
    }

    fn headers(&self, fetcher: &mut Fetcher, request: HeaderRequest<A>) -> Result<(), FeedStop> {
        let HeaderRequest {
            start,
            stop,
            locator,
            mut admission,
        } = request;
        let headers = fetcher
            .sync_headers_admitted(start, stop, locator, &mut admission)
            .map_err(|error| FeedStop::Failed(format!("sync headers: {error}")))?;
        self.send(FeedItem::Headers(headers, admission))
    }

    fn survey(&self, fetcher: &mut Fetcher, request: &SurveyRequest) -> Result<(), FeedStop> {
        let pages = fetcher
            .survey_headers(request.start, request.base, &request.held)
            .map_err(|error| FeedStop::Failed(format!("survey headers: {error}")))?;
        self.send(FeedItem::Survey(pages))
    }

    fn discard(&self, fetcher: &mut Fetcher) -> Result<(), FeedStop> {
        fetcher
            .discard_cached_blocks()
            .map_err(|error| FeedStop::Failed(format!("discard blocks: {error}")))?;
        self.send(FeedItem::Done)
    }

    fn blocks(&self, fetcher: &mut Fetcher, request: &BlocksRequest) -> Result<(), FeedStop> {
        for window in request.wanted.chunks(request.window.max(1)) {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            let started = Instant::now();
            if request.staging == BlockStaging::Memory {
                self.deliver_from_memory(fetcher, window)?;
                self.send(Self::window_done(window, started))?;
                continue;
            }
            Self::fetch_window(fetcher, window)?;
            if request.deliver {
                for (height, header) in window {
                    let bytes = fetcher.read_block_bytes(*height).map_err(|error| {
                        FeedStop::Failed(format!("read block {}: {error}", height.to_u32()))
                    })?;
                    self.send(FeedItem::Block(FedBlock {
                        height: *height,
                        hash: header.hash(),
                        bytes,
                    }))?;
                }
            }
            if request.discard_each_window {
                fetcher
                    .discard_cached_blocks()
                    .map_err(|error| FeedStop::Failed(format!("discard blocks: {error}")))?;
            }
            self.send(Self::window_done(window, started))?;
        }
        self.send(FeedItem::Done)
    }

    fn window_done(window: &[(BlockHeight, BlockHeader)], started: Instant) -> FeedItem<A> {
        FeedItem::WindowDone {
            first: window[0].0,
            last: window[window.len() - 1].0,
            elapsed: started.elapsed(),
        }
    }

    fn deliver_from_memory(&self, fetcher: &mut Fetcher, window: &[(BlockHeight, BlockHeader)]) -> Result<(), FeedStop> {
        let mut held = MemoryBlocks::default();
        let mut attempt = 1;
        while let Err(error) = fetcher.fetch_blocks_in_memory(window, &mut held) {
            if attempt >= Self::FETCH_ATTEMPTS {
                return Err(FeedStop::Failed(format!("fetch blocks: {error} after {attempt} attempts")));
            }
            eprintln!(
                "  fetch retry {attempt}/{} for {}..={}: {error}",
                Self::FETCH_ATTEMPTS,
                window[0].0.to_u32(),
                window[window.len() - 1].0.to_u32()
            );
            attempt += 1;
        }
        for (height, header) in window {
            let bytes = held
                .take(*height)
                .ok_or_else(|| FeedStop::Failed(format!("block {} missing after download", height.to_u32())))?;
            self.send(FeedItem::Block(FedBlock {
                height: *height,
                hash: header.hash(),
                bytes,
            }))?;
        }
        Ok(())
    }

    fn fetch_window(fetcher: &mut Fetcher, window: &[(BlockHeight, BlockHeader)]) -> Result<(), FeedStop> {
        let mut attempt = 1;
        while let Err(error) = fetcher.fetch_blocks(window) {
            if attempt >= Self::FETCH_ATTEMPTS {
                return Err(FeedStop::Failed(format!(
                    "fetch blocks: {error} after {attempt} attempts"
                )));
            }
            eprintln!(
                "  fetch retry {attempt}/{} for {}..={}: {error}",
                Self::FETCH_ATTEMPTS,
                window[0].0.to_u32(),
                window[window.len() - 1].0.to_u32()
            );
            attempt += 1;
        }
        Ok(())
    }
}
