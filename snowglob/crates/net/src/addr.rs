//! Which addresses the host may connect to on behalf of a guest. The decision is snowglob-seal's (`snowglob_seal::addr`), which
//! mold's pulls use as well; what the kernel says of this host's own addresses is asked here.
pub use snowglob_flake::{is_own, own_addresses};
pub use snowglob_seal::addr::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_addresses_are_asked() {
        assert!(own_addresses().unwrap().contains(&"127.0.0.1".parse().unwrap()));
    }
}
