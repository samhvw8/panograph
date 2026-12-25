//! Ordered parallel `filter_map` over a slice, on scoped threads of the standard library.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Items that a worker takes at a time. A slice that fits in one block stays on this thread.
const BLOCK: usize = 16;

/// `items.iter().filter_map(f)` on all cores, with the results in the order of `items`.
pub(crate) fn filter_map<T: Sync, R: Send>(
    items: &[T],
    f: impl Fn(&T) -> Option<R> + Sync,
) -> Vec<R> {
    let cores = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let workers = cores.min(items.len().div_ceil(BLOCK));
    if workers <= 1 {
        return items.iter().filter_map(f).collect();
    }
    // Workers take the next free block, because the cost of an item varies a lot.
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(block) = items.chunks(BLOCK).nth(at) else {
                return done;
            };
            done.push((at, block.iter().filter_map(&f).collect::<Vec<R>>()));
        }
    };
    let mut blocks = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a worker thread panicked"))
            .collect::<Vec<_>>()
    });
    blocks.sort_unstable_by_key(|&(at, _)| at);
    blocks.into_iter().flat_map(|(_, out)| out).collect()
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, filter_map};

    #[test]
    fn keeps_the_order_and_content_of_a_sequential_filter_map() {
        let odd_square = |n: &usize| (n % 2 == 1).then(|| n * n);
        for len in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 5 * BLOCK + 3, 4096] {
            let items: Vec<usize> = (0..len).collect();
            let expected: Vec<usize> = items.iter().filter_map(odd_square).collect();
            assert_eq!(filter_map(&items, odd_square), expected, "{len} items");
        }
    }

    #[test]
    #[should_panic(expected = "worker thread panicked")]
    fn a_panic_in_a_worker_reaches_the_caller() {
        let items: Vec<usize> = (0..4 * BLOCK).collect();
        filter_map(&items, |&n| {
            assert!(n != 40, "stop");
            Some(n)
        });
    }
}
