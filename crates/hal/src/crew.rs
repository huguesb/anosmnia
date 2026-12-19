//! A queue of jobs that one core starts and finishes in order, while any core
//! may do the work in between.
//!
//! # Who owns a job
//!
//! The [`Owner`] exists once. Any number of [`Worker`]s exist, one of them often
//! on the owner's core. A job goes through these states, always in this order:
//!
//! | State | Condition | Who may touch the job, and all it contains |
//! |---|---|---|
//! | free | index >= `added` | the owner |
//! | waiting | `claimed` <= index < `added` | nobody |
//! | at work | index < `claimed`, not `done` | the worker that moved `claimed` past it |
//! | done | `done` | the owner |
//!
//! Each step hands over the job together with everything written to it before:
//!
//! 1. free to waiting: the owner stores `added` with Release. A worker reads it
//!    with Acquire before it claims.
//! 2. waiting to at work: a compare-and-swap moves `claimed` from n to n + 1.
//!    It succeeds once for each n, so a job has one worker. It is AcqRel, and
//!    workers read `claimed` with Acquire: whoever sees n + 1 there also sees
//!    an `added` above n. So `claimed` never appears to be ahead of `added`,
//!    which would look like nearly 2^32 waiting jobs.
//! 3. at work to done: the worker stores `done` with Release, the owner reads it
//!    with Acquire.
//! 4. done to free: only the owner looks at a place in both states. It clears
//!    `done` before it hands out the place again, and step 1 publishes that.
//!
//! The indices count jobs since the start and wrap. A worker would have to stop
//! between its read and its swap while exactly 2^32 others go by to be misled.
//!
//! `tools/check` runs the tests at the end with loom as well, which tries all
//! orders in which these steps can happen and be seen.

use crate::sync::{AtomicBool, AtomicU32, Ordering, UnsafeCell};

/// One place, on cache lines of its own: the neighbours belong to other cores.
#[repr(align(64))]
struct Place<T> {
    job: UnsafeCell<Option<T>>,
    done: AtomicBool,
}

#[repr(align(64))]
struct Index(AtomicU32);

/// Storage for up to `N` jobs, a power of two. Use it through [`Crew::split`].
pub struct Crew<T, const N: usize> {
    places: [Place<T>; N],
    added: Index,
    claimed: Index,
}

// SAFETY: `job` is only accessed by the core that owns it in the state it is in,
// see above, and moves between cores, for which T is Send.
unsafe impl<T: Send, const N: usize> Sync for Crew<T, N> {}

impl<T, const N: usize> Crew<T, N> {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            places: [const {
                Place {
                    job: UnsafeCell::new(None),
                    done: AtomicBool::new(false),
                }
            }; N],
            added: Index(AtomicU32::new(0)),
            claimed: Index(AtomicU32::new(0)),
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            places: core::array::from_fn(|_| Place {
                job: UnsafeCell::new(None),
                done: AtomicBool::new(false),
            }),
            added: Index(AtomicU32::new(0)),
            claimed: Index(AtomicU32::new(0)),
        }
    }

    /// The exclusive borrow ensures that there is one owner. Jobs that an earlier
    /// one left behind are dropped.
    pub fn split(&mut self) -> (Owner<'_, T, N>, Worker<'_, T, N>) {
        for place in &mut self.places {
            // SAFETY: nobody else uses the crew.
            place.job.with_mut(|p| unsafe { *p = None });
            place.done.store(false, Ordering::Relaxed);
        }
        self.added.0.store(0, Ordering::Relaxed);
        self.claimed.0.store(0, Ordering::Relaxed);
        let owner = Owner {
            crew: self,
            added: 0,
            finished: 0,
        };
        (owner, Worker(self))
    }

    fn place(&self, index: u32) -> &Place<T> {
        &self.places[index as usize % N]
    }
}

#[cfg(not(loom))]
impl<T, const N: usize> Default for Crew<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Adds jobs and takes them back in the same order.
pub struct Owner<'a, T, const N: usize> {
    crew: &'a Crew<T, N>,
    added: u32,
    finished: u32,
}

impl<T, const N: usize> Owner<'_, T, N> {
    /// Jobs added and not yet taken back.
    pub fn len(&self) -> usize {
        self.added.wrapping_sub(self.finished) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hands the job back if there is no place for it.
    pub fn add(&mut self, job: T) -> Result<(), T> {
        if self.len() == N {
            return Err(job);
        }
        let place = self.crew.place(self.added);
        // SAFETY: free. The place was never used, or `finish` emptied it.
        place.job.with_mut(|p| unsafe { *p = Some(job) });
        self.added = self.added.wrapping_add(1);
        self.crew.added.0.store(self.added, Ordering::Release);
        Ok(())
    }

    /// The oldest job, if the work on it is done.
    pub fn finish(&mut self) -> Option<T> {
        if self.is_empty() {
            return None;
        }
        let place = self.crew.place(self.finished);
        if !place.done.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: done, so the worker has let go of it for good.
        let job = place.job.with_mut(|p| unsafe { (*p).take() });
        place.done.store(false, Ordering::Relaxed);
        self.finished = self.finished.wrapping_add(1);
        job
    }
}

/// Does the work.
pub struct Worker<'a, T, const N: usize>(&'a Crew<T, N>);

impl<T, const N: usize> Clone for Worker<'_, T, N> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T, const N: usize> Copy for Worker<'_, T, N> {}

impl<'a, T, const N: usize> Worker<'a, T, N> {
    /// How many jobs nobody works on yet.
    pub fn waiting(&self) -> u32 {
        // In this order, for the reason given in step 2.
        let claimed = self.0.claimed.0.load(Ordering::Acquire);
        self.0.added.0.load(Ordering::Acquire).wrapping_sub(claimed)
    }

    /// The oldest job that nobody works on yet. It is done when dropped.
    pub fn claim(&self) -> Option<Claimed<'a, T>> {
        let claimed = &self.0.claimed.0;
        let mut index = claimed.load(Ordering::Acquire);
        loop {
            if index == self.0.added.0.load(Ordering::Acquire) {
                return None;
            }
            let next = index.wrapping_add(1);
            match claimed.compare_exchange(index, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Claimed(self.0.place(index))),
                Err(now) => index = now,
            }
        }
    }
}

/// A job at work.
pub struct Claimed<'a, T>(&'a Place<T>);

impl<T> Claimed<'_, T> {
    /// Do the work on the job.
    pub fn work<R>(&mut self, work: impl FnOnce(&mut T) -> R) -> Option<R> {
        // SAFETY: at work, and this is the one worker that claimed it.
        self.0.job.with_mut(|p| unsafe { (*p).as_mut() }.map(work))
    }
}

impl<T> Drop for Claimed<'_, T> {
    fn drop(&mut self) {
        self.0.done.store(true, Ordering::Release);
    }
}

#[cfg(all(test, loom))]
mod model {
    use super::*;
    use loom::thread;

    /// The owner adds `jobs` numbers to a crew of `N` places and helps with the
    /// work, while `workers` threads each look for work a few times. Every number
    /// must come back once, in order, and worked on once.
    fn check<const N: usize>(jobs: u32, workers: usize) {
        let mut model = loom::model::Builder::new();
        // More threads have too many orders to try them all.
        model.preemption_bound = (workers > 1).then_some(3);
        model.check(move || {
            let crew: &'static mut Crew<Box<u32>, N> = Box::leak(Box::new(Crew::new()));
            let (mut owner, worker) = crew.split();
            let work = move || match worker.claim() {
                Some(mut job) => job.work(|n| **n += 100).is_some(),
                None => false,
            };
            let threads: Vec<_> = (0..workers)
                .map(|_| {
                    thread::spawn(move || {
                        for _ in 0..jobs {
                            if !work() {
                                thread::yield_now();
                            }
                        }
                    })
                })
                .collect();
            let (mut added, mut finished) = (0, 0);
            while finished < jobs {
                if added < jobs && owner.add(Box::new(added)).is_ok() {
                    added += 1;
                }
                let busy = work();
                match owner.finish() {
                    Some(n) => {
                        assert_eq!(*n, finished + 100);
                        finished += 1;
                    }
                    None if !busy => thread::yield_now(),
                    None => {}
                }
            }
            assert!(owner.is_empty() && worker.waiting() == 0);
            threads.into_iter().for_each(|t| t.join().unwrap());
        });
    }

    #[test]
    fn owner_and_one_worker() {
        check::<2>(3, 1);
    }

    #[test]
    fn owner_and_two_workers() {
        check::<2>(3, 2);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn many_jobs_on_three_threads() {
        const JOBS: u32 = if cfg!(miri) { 500 } else { 300_000 };
        let mut crew = Crew::<(u32, Vec<u8>), 64>::new();
        let (mut owner, worker) = crew.split();
        let work = |job: &mut (u32, Vec<u8>)| job.1.iter_mut().for_each(|b| *b ^= job.0 as u8);
        let stop = core::sync::atomic::AtomicBool::new(false);
        let helped = std::thread::scope(|s| {
            let others: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| {
                        let mut count = 0;
                        while !stop.load(Ordering::Relaxed) {
                            match worker.claim() {
                                Some(mut job) => {
                                    job.work(work);
                                    count += 1;
                                }
                                None => std::hint::spin_loop(),
                            }
                        }
                        count
                    })
                })
                .collect();
            let (mut added, mut finished) = (0, 0);
            while finished < JOBS {
                while added < JOBS && owner.add((added, vec![7; 40])).is_ok() {
                    added += 1;
                }
                if let Some(mut job) = worker.claim() {
                    job.work(work);
                }
                while let Some((n, bytes)) = owner.finish() {
                    assert_eq!(n, finished);
                    assert!(bytes.iter().all(|b| *b == 7 ^ n as u8), "job {n}");
                    finished += 1;
                }
            }
            stop.store(true, Ordering::Relaxed);
            others.into_iter().map(|t| t.join().unwrap()).sum::<u32>()
        });
        assert!(helped > 0 && owner.is_empty() && worker.waiting() == 0);
    }

    #[test]
    fn waits_for_the_oldest_and_refuses_when_full() {
        let mut crew = Crew::<u32, 2>::new();
        let (mut owner, worker) = crew.split();
        assert!(worker.claim().is_none() && owner.finish().is_none());
        assert_eq!(
            (owner.add(1), owner.add(2), owner.add(3)),
            (Ok(()), Ok(()), Err(3))
        );
        let first = worker.claim().unwrap();
        drop(worker.claim().unwrap());
        assert!(worker.claim().is_none());
        // The second is done, but the first is not.
        assert_eq!((owner.finish(), owner.add(3)), (None, Err(3)));
        drop(first);
        assert_eq!(
            (owner.finish(), owner.add(3), owner.len()),
            (Some(1), Ok(()), 2)
        );
        assert_eq!((owner.finish(), owner.finish()), (Some(2), None));
    }

    #[test]
    fn a_new_owner_starts_empty() {
        let item = Arc::new(());
        let mut crew = Crew::<Arc<()>, 2>::new();
        let (mut owner, worker) = crew.split();
        owner.add(item.clone()).unwrap();
        drop(worker.claim());
        owner.add(item.clone()).unwrap();
        let (mut owner, worker) = crew.split();
        assert_eq!(Arc::strong_count(&item), 1);
        assert!(worker.claim().is_none() && owner.finish().is_none());
        owner.add(item.clone()).unwrap();
        assert!(worker.claim().is_some());
        assert!(owner.finish().is_some());
    }
}
