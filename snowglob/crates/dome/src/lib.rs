//! Everything that confines a process of snowglob, and nothing else: what each of our processes may still do once its walls are up, in
//! which order they go up, and what it gives up. [CONTRACT.md](../CONTRACT.md) says what is promised and to whom; a change here
//! needs the filter checks (verify/filters) and an attack on the walls, and a change elsewhere doesn't.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(test)]
#[path = "../../after_fork.rs"]
mod after_fork;
pub mod broker;
pub mod foreign;
#[cfg(test)]
#[path = "../../not_run.rs"]
mod not_run;
#[cfg(test)]
mod others;
pub mod sandbox;
#[cfg(feature = "native")]
pub mod stub;
#[cfg(test)]
mod testwait;
pub mod walls;
#[cfg(feature = "native")]
pub mod zygote;

#[cfg(test)]
mod tests {
    #[test]
    fn release_overflow_checks_are_enabled() {
        if cfg!(debug_assertions) {
            return;
        }
        let result = std::panic::catch_unwind(|| {
            let mut n = std::hint::black_box(u8::MAX);
            n += 1;
            n
        });
        assert!(result.is_err(), "release arithmetic wrapped instead of stopping");
    }
}
