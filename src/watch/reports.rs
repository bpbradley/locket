//! What the filesystem monitor reports, on its way to the event loop.

use crate::events::FsEvent;
use notify::{
    Event, EventKindMask, Result as NotifyResult,
    event::{AccessKind, AccessMode, EventKind, ModifyKind},
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::mpsc;
use tracing::warn;

/// How many reports wait for the loop before further ones count as lost.
pub(super) const ROOM: usize = 1024;

/// What the monitor is asked to report. Opens and reads are not included.
pub(super) const REPORTED: EventKindMask = EventKindMask::CREATE
    .union(EventKindMask::REMOVE)
    .union(EventKindMask::MODIFY_NAME)
    .union(EventKindMask::MODIFY_DATA)
    .union(EventKindMask::ACCESS_CLOSE);

/// Shared state on lost and failed reports. This is kept beside
/// the queue, so it gets through when the queue is full.
#[derive(Default)]
struct Gaps {
    lost: AtomicBool,
    failure: Mutex<Option<notify::Error>>,
}

impl Gaps {
    fn mark_lost(&self) {
        self.lost.store(true, Ordering::SeqCst);
    }

    fn take_lost(&self) -> bool {
        self.lost.swap(false, Ordering::SeqCst)
    }

    fn mark_failed(&self, error: notify::Error) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
    }

    fn take_failure(&self) -> Option<notify::Error> {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// Where the monitor's thread leaves its reports. That thread also answers
/// every request to watch a path, so it must never wait for room here. A
/// report that does not fit is dropped and remembered as lost.
pub(super) struct Inbox {
    queue: mpsc::Sender<FsEvent>,
    gaps: Arc<Gaps>,
}

/// The loop's end of an [`Inbox`].
pub(super) struct Reports {
    queue: mpsc::Receiver<FsEvent>,
    gaps: Arc<Gaps>,
}

pub(super) fn channel(room: usize) -> (Inbox, Reports) {
    let (tx, rx) = mpsc::channel(room);
    let gaps = Arc::new(Gaps::default());
    let inbox = Inbox {
        queue: tx,
        gaps: Arc::clone(&gaps),
    };
    (inbox, Reports { queue: rx, gaps })
}

impl Inbox {
    /// Only what is said about content, at a path that `concerns` someone,
    /// takes up room and wakes the loop.
    pub(super) fn leave(&self, report: NotifyResult<Event>, concerns: impl Fn(&Path) -> bool) {
        match report {
            Ok(event) => {
                for event in fs_events(&event, concerns) {
                    if self.queue.try_send(event).is_err() {
                        self.lose();
                    }
                }
            }
            Err(error) => {
                warn!(%error, "the filesystem monitor could not watch everything");
                self.gaps.mark_failed(error);
            }
        }
    }

    /// Report is lost. The loop may have emptied the queue since it
    /// was found full and be waiting on it, where the mark alone would go
    /// unseen until the next report. Whatever the queue holds once the mark
    /// is set wakes the loop, which then finds the mark.
    fn lose(&self) {
        self.gaps.mark_lost();
        let _ = self.queue.try_send(FsEvent::Overflow);
    }
}

impl Reports {
    /// The next report, or `None` once the monitor is gone. Reports that
    /// were dropped come out as one [`FsEvent::Overflow`].
    pub(super) async fn next(&mut self) -> Option<FsEvent> {
        if self.gaps.take_lost() {
            return Some(FsEvent::Overflow);
        }
        self.queue.recv().await
    }

    /// What the monitor could not do beneath a directory it watches, since
    /// this was last asked. What goes wrong while it takes a request to
    /// watch one is known by the time the request is answered.
    pub(super) fn failure(&self) -> Option<notify::Error> {
        self.gaps.take_failure()
    }
}

/// Translates one report of the monitor. Reports about metadata and reads
/// say nothing about content and are dropped.
///
/// A file closed after being open for writing counts as changed: content
/// written through a memory map is reported in no other way.
fn fs_events(event: &Event, concerns: impl Fn(&Path) -> bool) -> Vec<FsEvent> {
    if event.need_rescan() {
        return vec![FsEvent::Overflow];
    }

    let changed = || {
        event
            .paths
            .iter()
            .filter(|path| concerns(path))
            .map(|path| FsEvent::Changed(path.into()))
            .collect()
    };
    match &event.kind {
        EventKind::Any
        | EventKind::Create(_)
        | EventKind::Remove(_)
        | EventKind::Modify(ModifyKind::Any | ModifyKind::Data(_) | ModifyKind::Name(_))
        | EventKind::Access(AccessKind::Close(AccessMode::Write)) => changed(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::AbsolutePath;
    use notify::event::{CreateKind, Flag, MetadataKind, RenameMode};
    use std::time::Duration;
    use tokio::time;

    fn report(kind: EventKind, paths: &[&str]) -> Event {
        paths
            .iter()
            .fold(Event::new(kind), |event, path| event.add_path(path.into()))
    }

    #[tokio::test]
    async fn a_report_that_finds_no_room_is_dropped_and_counted_as_lost() {
        let (inbox, mut reports) = channel(1);
        let created = |path| Ok(report(EventKind::Create(CreateKind::File), &[path]));
        let opened = Ok(report(EventKind::Access(AccessKind::Any), &["/a"]));

        inbox.leave(opened, |_| true);
        inbox.leave(created("/ignored"), |path| path != "/ignored");
        inbox.leave(created("/a"), |_| true);
        inbox.leave(created("/b"), |_| true);

        assert_eq!(reports.next().await, Some(FsEvent::Overflow));
        assert_eq!(
            reports.next().await,
            Some(FsEvent::Changed(AbsolutePath::new("/a")))
        );
    }

    #[tokio::test]
    async fn a_mark_left_while_the_loop_waits_wakes_it() {
        let (inbox, mut reports) = channel(1);
        let waiting = tokio::spawn(async move { reports.next().await });
        tokio::task::yield_now().await;

        inbox.lose();

        let woken = time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the loop does not wait for another report");
        assert_eq!(woken.expect("the loop ran"), Some(FsEvent::Overflow));
    }

    #[test]
    fn reports_name_the_paths_to_look_at() {
        let path = AbsolutePath::new;
        let fs_events = |event| fs_events(&event, |_| true);

        assert_eq!(
            fs_events(report(EventKind::Create(CreateKind::File), &["/a"])),
            [FsEvent::Changed(path("/a"))]
        );
        assert_eq!(
            fs_events(report(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &["/a", "/b"]
            )),
            [FsEvent::Changed(path("/a")), FsEvent::Changed(path("/b"))]
        );
        assert_eq!(
            fs_events(Event::new(EventKind::Other).set_flag(Flag::Rescan)),
            [FsEvent::Overflow]
        );
        assert_eq!(
            fs_events(report(
                EventKind::Access(AccessKind::Close(AccessMode::Write)),
                &["/a"]
            )),
            [FsEvent::Changed(path("/a"))]
        );
        for unrelated_to_content in [
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Permissions)),
            EventKind::Access(AccessKind::Close(AccessMode::Read)),
            EventKind::Access(AccessKind::Open(AccessMode::Any)),
        ] {
            assert_eq!(fs_events(report(unrelated_to_content, &["/a"])), []);
        }
    }
}
