//! Coalesces one dependency warning while polling a single peer's timers.
//!
//! The first warning and unrelated events keep the caller's subscriber and metadata.
//! A fresh handshake ends the outage and re-arms the warning.

use std::{
    cell::RefCell,
    fmt,
    sync::OnceLock,
    time::{Duration, Instant},
};

use tracing::{
    Dispatch, Event, Level, Metadata, Subscriber, dispatcher,
    field::{Field, Visit},
    span,
    subscriber::{Interest, NoSubscriber},
};

const TARGET: &str = "boringtun::noise::timers";
const TIMEOUT: &str = "HANDSHAKE(REKEY_TIMEOUT)";

#[derive(Default)]
pub(super) struct RekeyLog {
    outage_started: Option<Instant>,
}

impl RekeyLog {
    pub(super) fn poll_timers<T>(&mut self, poll: impl FnOnce() -> T) -> T {
        static ADAPTER: OnceLock<Dispatch> = OnceLock::new();
        let downstream = dispatcher::get_default(Clone::clone);
        if downstream.is::<NoSubscriber>() {
            return poll();
        }
        let downstream = if downstream.is::<TimerSubscriber>() {
            TimerSubscriber::downstream()
        } else {
            downstream
        };
        let _scope = RestoreScope(SCOPE.replace(Some(Scope {
            downstream,
            outage_started: self.outage_started,
        })));

        // The override ends before the actor can await or process another peer.
        let result =
            dispatcher::with_default(ADAPTER.get_or_init(|| Dispatch::new(TimerSubscriber)), poll);
        self.outage_started =
            SCOPE.with_borrow(|scope| scope.as_ref().and_then(|scope| scope.outage_started));
        result
    }

    pub(super) fn in_outage(&self) -> bool {
        self.outage_started.is_some()
    }

    pub(super) fn observe_handshake(&mut self, before: Option<Duration>, after: Option<Duration>) {
        // Compare ages from the dependency's own clock: it may include system suspend.
        if let Some(start) = self.outage_started
            && after.is_some_and(|age| before.is_none_or(|old| age < old))
        {
            self.outage_started = None;
            tracing::info!(
                outage_ms = start.elapsed().as_millis(),
                "WireGuard peer handshake recovered"
            );
        }
    }
}

thread_local! {
    static SCOPE: RefCell<Option<Scope>> = const { RefCell::new(None) };
}

struct Scope {
    downstream: Dispatch,
    outage_started: Option<Instant>,
}

impl Scope {
    fn record_timeout(&mut self) -> bool {
        let repeated = self.outage_started.is_some();
        self.outage_started.get_or_insert_with(Instant::now);
        repeated
    }
}

struct RestoreScope(Option<Scope>);

impl Drop for RestoreScope {
    fn drop(&mut self) {
        SCOPE.replace(self.0.take());
    }
}

struct TimerSubscriber;

impl TimerSubscriber {
    fn downstream() -> Dispatch {
        SCOPE.with_borrow(|scope| {
            scope
                .as_ref()
                .map_or_else(Dispatch::none, |scope| scope.downstream.clone())
        })
    }
}

impl Subscriber for TimerSubscriber {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        // Callsite registration is shared; only enabled() knows this poll's subscriber.
        Interest::sometimes()
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        Self::downstream().enabled(metadata)
    }

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if metadata.target() == TARGET && *metadata.level() == Level::WARN {
            let mut message = TimeoutMessage::default();
            event.record(&mut message);
            if message.0
                && SCOPE.with_borrow_mut(|scope| scope.as_mut().is_some_and(Scope::record_timeout))
            {
                return;
            }
        }
        Self::downstream().event(event);
    }

    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        Self::downstream().new_span(attributes)
    }

    fn record(&self, span: &span::Id, values: &span::Record<'_>) {
        Self::downstream().record(span, values);
    }

    fn record_follows_from(&self, span: &span::Id, follows: &span::Id) {
        Self::downstream().record_follows_from(span, follows);
    }

    fn enter(&self, span: &span::Id) {
        Self::downstream().enter(span);
    }

    fn exit(&self, span: &span::Id) {
        Self::downstream().exit(span);
    }

    fn clone_span(&self, span: &span::Id) -> span::Id {
        Self::downstream().clone_span(span)
    }

    fn try_close(&self, span: span::Id) -> bool {
        Self::downstream().try_close(span)
    }
}

#[derive(Default)]
struct TimeoutMessage(bool);

impl Visit for TimeoutMessage {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}") == TIMEOUT;
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = value == TIMEOUT;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::{debug, error, info, warn};

    #[test]
    fn coalesces_exact_warning_per_peer_and_rearms_after_recovery() {
        let recorder = Recorder::default();
        let outer = Dispatch::new(recorder.clone());
        dispatcher::with_default(&outer, || {
            let mut first = RekeyLog::default();
            let mut second = RekeyLog::default();

            assert_eq!(
                first.poll_timers(|| {
                    timeout();
                    17
                }),
                17
            );
            first.poll_timers(|| {
                timeout();
                warn!(target: TARGET, "HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)");
                warn!(target: "other", "HANDSHAKE(REKEY_TIMEOUT)");
                debug!(target: TARGET, "HANDSHAKE(REKEY_TIMEOUT)");
                error!(target: TARGET, "CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)");
                info!(target: "disabled", "not enabled by the caller");
            });
            second.poll_timers(timeout);

            let before = Some(Duration::from_secs(20));
            first.observe_handshake(before, Some(Duration::from_secs(21)));
            first.observe_handshake(before, None);
            first.poll_timers(timeout);
            first.observe_handshake(before, Some(Duration::ZERO));
            first.observe_handshake(before, Some(Duration::ZERO));
            second.poll_timers(timeout);
            first.poll_timers(timeout);
            timeout();
        });

        let events = recorder.0.lock().unwrap();
        let actual = events
            .iter()
            .map(|(level, target, message)| (*level, target.as_str(), message.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            actual,
            [
                (Level::WARN, TARGET, TIMEOUT),
                (Level::WARN, TARGET, "HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)"),
                (Level::WARN, "other", TIMEOUT),
                (Level::DEBUG, TARGET, TIMEOUT),
                (
                    Level::ERROR,
                    TARGET,
                    "CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)"
                ),
                (Level::WARN, TARGET, TIMEOUT),
                (
                    Level::INFO,
                    module_path!().strip_suffix("::tests").unwrap(),
                    "WireGuard peer handshake recovered"
                ),
                (Level::WARN, TARGET, TIMEOUT),
                (Level::WARN, TARGET, TIMEOUT),
            ]
        );
    }

    fn timeout() {
        warn!(target: TARGET, "HANDSHAKE(REKEY_TIMEOUT)");
    }

    type Record = (Level, String, String);

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Record>>>);

    impl Subscriber for Recorder {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.target() != "disabled"
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            #[derive(Default)]
            struct Message(String);
            impl Visit for Message {
                fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }

            let mut message = Message::default();
            event.record(&mut message);
            let metadata = event.metadata();
            self.0
                .lock()
                .unwrap()
                .push((*metadata.level(), metadata.target().into(), message.0));
        }
    }
}
