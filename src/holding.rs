//! Who a Windows session's holder answers to.
//!
//! On Unix a running master becomes a newer version by exec: the process, and
//! with it the terminal, stays. Windows has no such thing, and a pseudo
//! console dies with the process that made it. So a Windows session is two
//! processes: a holder, which has the pseudo console and the shell and does
//! nothing else, and a front, which is everything the user sees of the agent
//! and can be replaced while the shell runs on.
//!
//! These are the rules of that replacement, free of any system call so their
//! tests run on every host. `windows/holder.rs` carries out the [`Step`]s.

use std::time::{Duration, Instant};

/// How long a newer front may take from asking for the session to having it.
pub(crate) const HANDOVER_PATIENCE: Duration = Duration::from_secs(10);

/// How long the first front, which starts the holder, may take to arrive.
const FIRST_FRONT_PATIENCE: Duration = Duration::from_secs(15);

/// How long after a front is gone another is started.
const RESTART_AFTER: Duration = Duration::from_secs(1);

/// How long a started front may take before the next one is tried.
const RESTART_PATIENCE: Duration = Duration::from_secs(4);

/// Fronts started in a row, none of which lasted, before the session is
/// given up on.
const MAX_RESTARTS: u32 = 5;

/// How many of those run the installed binary.
const INSTALLED_RESTARTS: u32 = 2;

/// A front that lasted this long was working, whatever ended it.
const SETTLED_AFTER: Duration = Duration::from_secs(60);

/// Something to do for one of the connected fronts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Tell it the session is its own.
    Yours(u64),
    /// Tell it another front wants the session.
    Successor(u64),
    /// Tell it that it has been sent all the output there is for now.
    Paused(u64),
    /// Tell it that its successor has the session.
    Gone(u64),
    /// Tell it to carry on: its successor did not make it.
    Resume(u64),
    /// Close its connection: it does not get the session.
    Refuse(u64),
}

/// What to do about a session no front answers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Restart {
    Wait,
    /// Start the installed binary.
    Start,
    /// Start the holder's own binary, which ran a front before: the installed
    /// one has been tried and does not get one running.
    StartOwn,
    GiveUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// One front, and nobody after its place that it has agreed to.
    Serving,
    /// The front was told of a successor and has not answered.
    Asked,
    /// The front let go of the output and is writing the handover.
    Paused,
    /// The successor was told to take over and has not confirmed.
    Yielded,
}

/// The front a holder answers to, and the one about to replace it.
#[derive(Debug)]
pub(crate) struct Fronts {
    front: Option<u64>,
    successor: Option<u64>,
    phase: Phase,
    asked_at: Instant,
    front_since: Instant,
    restart_at: Instant,
    restarts: u32,
}

impl Fronts {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            front: None,
            successor: None,
            phase: Phase::Serving,
            asked_at: now,
            front_since: now,
            restart_at: now + FIRST_FRONT_PATIENCE,
            restarts: 0,
        }
    }

    /// The front whose input counts.
    pub(crate) fn front(&self) -> Option<u64> {
        self.front
    }

    /// Where output goes: nowhere while the session changes hands, or what
    /// came after the handover was written would be lost with the old front.
    pub(crate) fn output_goes_to(&self) -> Option<u64> {
        match self.phase {
            Phase::Serving | Phase::Asked => self.front,
            Phase::Paused | Phase::Yielded => None,
        }
    }

    pub(crate) fn arrived(&mut self, id: u64, now: Instant) -> Vec<Step> {
        let Some(front) = self.front else {
            self.serve(id, now);
            return vec![Step::Yours(id)];
        };
        if self.successor.is_some() {
            return vec![Step::Refuse(id)];
        }
        self.successor = Some(id);
        self.phase = Phase::Asked;
        self.asked_at = now;
        vec![Step::Successor(front)]
    }

    /// The front stops taking output so it can write the handover.
    pub(crate) fn paused(&mut self, id: u64) -> Vec<Step> {
        if self.front != Some(id) || self.phase != Phase::Asked {
            return Vec::new();
        }
        self.phase = Phase::Paused;
        vec![Step::Paused(id)]
    }

    /// The front has written the handover.
    pub(crate) fn yielded(&mut self, id: u64) -> Vec<Step> {
        match self.successor {
            Some(successor) if self.front == Some(id) && self.phase == Phase::Paused => {
                self.phase = Phase::Yielded;
                vec![Step::Yours(successor)]
            }
            _ => Vec::new(),
        }
    }

    /// The front keeps the session.
    pub(crate) fn declined(&mut self, id: u64) -> Vec<Step> {
        if self.front != Some(id) {
            return Vec::new();
        }
        self.phase = Phase::Serving;
        self.successor
            .take()
            .map(Step::Refuse)
            .into_iter()
            .collect()
    }

    /// The successor is running the session.
    pub(crate) fn accepted(&mut self, id: u64, now: Instant) -> Vec<Step> {
        if self.successor != Some(id) || self.phase != Phase::Yielded {
            return Vec::new();
        }
        let old = self.front;
        self.successor = None;
        self.serve(id, now);
        old.map(Step::Gone).into_iter().collect()
    }

    /// A connection ended.
    pub(crate) fn left(&mut self, id: u64, now: Instant) -> Vec<Step> {
        if self.successor == Some(id) {
            return self.successor_failed();
        }
        if self.front != Some(id) {
            return Vec::new();
        }
        if now.duration_since(self.front_since) >= SETTLED_AFTER {
            self.restarts = 0;
        }
        self.front = None;
        let told = self.phase == Phase::Yielded;
        self.phase = Phase::Serving;
        match self.successor.take() {
            Some(successor) => {
                self.serve(successor, now);
                if told {
                    Vec::new()
                } else {
                    vec![Step::Yours(successor)]
                }
            }
            None => {
                self.restart_at = now + RESTART_AFTER;
                Vec::new()
            }
        }
    }

    /// Gives the session back to the front when its successor takes too long.
    pub(crate) fn overdue(&mut self, now: Instant) -> Vec<Step> {
        let Some(successor) = self.successor else {
            return Vec::new();
        };
        if now.duration_since(self.asked_at) < HANDOVER_PATIENCE {
            return Vec::new();
        }
        let mut steps = vec![Step::Refuse(successor)];
        steps.extend(self.successor_failed());
        steps
    }

    /// Whether a front has to be started, because the last one is gone.
    pub(crate) fn restart(&mut self, now: Instant) -> Restart {
        if self.front.is_some() || now < self.restart_at {
            return Restart::Wait;
        }
        if self.restarts >= MAX_RESTARTS {
            return Restart::GiveUp;
        }
        self.restarts += 1;
        self.restart_at = now + RESTART_PATIENCE;
        if self.restarts <= INSTALLED_RESTARTS {
            Restart::Start
        } else {
            Restart::StartOwn
        }
    }

    fn serve(&mut self, id: u64, now: Instant) {
        self.front = Some(id);
        self.front_since = now;
        self.phase = Phase::Serving;
    }

    fn successor_failed(&mut self) -> Vec<Step> {
        self.successor = None;
        self.phase = Phase::Serving;
        self.front.map(Step::Resume).into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serving() -> (Fronts, Instant) {
        let now = Instant::now();
        let mut fronts = Fronts::new(now);
        assert_eq!(fronts.arrived(1, now), [Step::Yours(1)]);
        (fronts, now)
    }

    #[test]
    fn a_newer_front_takes_over_once_it_says_it_runs() {
        let (mut fronts, now) = serving();
        assert_eq!(fronts.arrived(2, now), [Step::Successor(1)]);
        assert_eq!(fronts.output_goes_to(), Some(1));
        assert_eq!(fronts.paused(1), [Step::Paused(1)]);
        assert_eq!(fronts.output_goes_to(), None);
        assert_eq!(fronts.yielded(1), [Step::Yours(2)]);
        assert_eq!(fronts.output_goes_to(), None);
        assert_eq!(fronts.front(), Some(1));
        assert_eq!(fronts.accepted(2, now), [Step::Gone(1)]);
        assert_eq!(fronts.output_goes_to(), Some(2));
        assert!(fronts.left(1, now).is_empty());
        assert_eq!(fronts.front(), Some(2));
    }

    #[test]
    fn a_front_in_use_keeps_the_session() {
        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        assert_eq!(fronts.declined(1), [Step::Refuse(2)]);
        assert_eq!(fronts.output_goes_to(), Some(1));
        assert_eq!(fronts.arrived(3, now), [Step::Successor(1)]);
    }

    #[test]
    fn a_successor_that_dies_at_any_point_gives_the_session_back() {
        for reached in 0..3 {
            let (mut fronts, now) = serving();
            fronts.arrived(2, now);
            if reached > 0 {
                fronts.paused(1);
            }
            if reached > 1 {
                fronts.yielded(1);
            }
            assert_eq!(fronts.left(2, now), [Step::Resume(1)]);
            assert_eq!(fronts.output_goes_to(), Some(1));
        }
    }

    #[test]
    fn a_successor_that_hangs_is_cut_off_and_cannot_come_back() {
        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        fronts.paused(1);
        fronts.yielded(1);
        assert!(fronts.overdue(now + HANDOVER_PATIENCE / 2).is_empty());
        let late = now + HANDOVER_PATIENCE;
        assert_eq!(fronts.overdue(late), [Step::Refuse(2), Step::Resume(1)]);
        assert!(fronts.accepted(2, late).is_empty());
        assert_eq!(fronts.output_goes_to(), Some(1));
    }

    #[test]
    fn a_front_that_dies_while_handing_over_leaves_the_session_to_its_successor() {
        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        assert_eq!(fronts.left(1, now), [Step::Yours(2)]);
        assert_eq!(fronts.output_goes_to(), Some(2));

        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        fronts.paused(1);
        fronts.yielded(1);
        assert!(fronts.left(1, now).is_empty());
        assert_eq!(fronts.output_goes_to(), Some(2));
    }

    #[test]
    fn only_one_front_at_a_time_waits_for_the_session() {
        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        assert_eq!(fronts.arrived(3, now), [Step::Refuse(3)]);
        assert!(fronts.left(3, now).is_empty());
        assert_eq!(fronts.paused(1), [Step::Paused(1)]);
    }

    #[test]
    fn nobody_but_the_front_decides_about_the_session() {
        let (mut fronts, now) = serving();
        fronts.arrived(2, now);
        assert!(fronts.paused(2).is_empty());
        assert!(fronts.yielded(2).is_empty());
        assert!(fronts.declined(2).is_empty());
        assert!(fronts.accepted(2, now).is_empty());
        assert_eq!(fronts.output_goes_to(), Some(1));
    }

    #[test]
    fn a_front_that_crashed_is_started_again_a_few_times() {
        let (mut fronts, now) = serving();
        assert_eq!(fronts.restart(now), Restart::Wait);
        fronts.left(1, now);
        assert_eq!(fronts.restart(now), Restart::Wait);
        let mut at = now + RESTART_AFTER;
        for started in 0..MAX_RESTARTS {
            let start = if started < INSTALLED_RESTARTS {
                Restart::Start
            } else {
                Restart::StartOwn
            };
            assert_eq!(fronts.restart(at), start);
            assert_eq!(fronts.restart(at), Restart::Wait);
            at += RESTART_PATIENCE;
        }
        assert_eq!(fronts.restart(at), Restart::GiveUp);
    }

    #[test]
    fn a_front_that_worked_for_a_while_gets_every_restart_again() {
        let (mut fronts, mut at) = serving();
        for id in 2..20 {
            at += SETTLED_AFTER;
            fronts.left(id - 1, at);
            at += RESTART_AFTER;
            assert_eq!(fronts.restart(at), Restart::Start);
            fronts.arrived(id, at);
        }
    }

    #[test]
    fn a_holder_whose_first_front_never_came_starts_one() {
        let now = Instant::now();
        let mut fronts = Fronts::new(now);
        assert_eq!(fronts.restart(now + RESTART_AFTER), Restart::Wait);
        assert_eq!(fronts.restart(now + FIRST_FRONT_PATIENCE), Restart::Start);
    }
}
