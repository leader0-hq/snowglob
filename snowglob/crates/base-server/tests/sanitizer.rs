#![cfg(feature = "hostile")]

mod tests {
    use std::sync::{Arc, Barrier};

    static mut RACE: u64 = 0;

    #[test]
    #[ignore = "a control run only by scripts/sanitizers.py"]
    fn address_sanitizer_finds_a_use_after_free() {
        if snowglob_flake::switch("PK_SANITIZER_UAF").is_err() {
            return;
        }
        unsafe {
            let pointer = Box::into_raw(Box::new(41u64));
            drop(Box::from_raw(pointer));
            std::ptr::write_volatile(pointer, 42);
        }
    }

    #[test]
    #[ignore = "a control run only by scripts/sanitizers.py"]
    fn thread_sanitizer_finds_a_data_race() {
        if snowglob_flake::switch("PK_SANITIZER_RACE").is_err() {
            return;
        }
        let barrier = Arc::new(Barrier::new(2));
        let threads: Vec<_> = (0..2)
            .map(|id| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for i in 0..10_000u64 {
                        unsafe { std::ptr::write_volatile(&raw mut RACE, id as u64 + i) };
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
