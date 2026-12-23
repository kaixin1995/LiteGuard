//! Low-footprint Linux glibc allocator tuning shared by LiteGuard Agent and Panel.
//!
//! By default on 64-bit Linux, glibc malloc creates up to `8 * nproc` per-thread arenas
//! and dynamically escalates `M_MMAP_THRESHOLD` up to 32 MiB after the first large free
//! (for example, Argon2id's 19 MiB KDF buffer or a large SQLite scan). Once escalated,
//! subsequent large temporary allocations land inside per-thread arenas that glibc never
//! returns to the OS, inflating idle RSS to 100+ MiB even when live working memory is <15 MiB.
//!
//! Calling [`configure_low_memory_allocator`] at process start (before worker threads spawn)
//! caps arena count and fixes the mmap/trim thresholds at 128 KiB so large temporary buffers
//! are immediately unmapped back to the kernel when dropped.

/// Tune the Linux glibc allocator for small steady-state RSS.
/// Must be called as early as possible in `main()` before spawning worker threads.
pub fn configure_low_memory_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        // Standard glibc <malloc.h> mallopt parameter constants.
        const M_TRIM_THRESHOLD: std::ffi::c_int = -1;
        const M_MMAP_THRESHOLD: std::ffi::c_int = -3;
        const M_ARENA_MAX: std::ffi::c_int = -8;

        extern "C" {
            fn mallopt(param: std::ffi::c_int, value: std::ffi::c_int) -> std::ffi::c_int;
        }

        // Cap per-thread arenas so tokio workers + blocking threads share at most 2 arenas.
        let _ = mallopt(M_ARENA_MAX, 2);
        // Keep allocations >= 128 KiB on direct mmap so dropping them releases RSS immediately
        // instead of escalating glibc's dynamic threshold up to 32 MiB.
        let _ = mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        // Trim top-of-heap aggressively once >= 128 KiB is free.
        let _ = mallopt(M_TRIM_THRESHOLD, 128 * 1024);
    }
}

/// Ask glibc malloc to release free arena pages back to the Linux kernel via `malloc_trim(0)`.
/// Safe to call periodically after memory-intensive operations (Argon2 KDF, scans, pruning).
pub fn trim_heap_to_os() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        let _ = malloc_trim(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_helpers_are_safe_to_call() {
        configure_low_memory_allocator();
        let scratch = vec![42_u8; 256 * 1024];
        assert_eq!(scratch.len(), 256 * 1024);
        drop(scratch);
        trim_heap_to_os();
    }
}
