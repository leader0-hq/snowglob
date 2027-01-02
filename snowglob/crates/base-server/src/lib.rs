//! Sessions, durability, wake-on-TCP and the HTTP API around `snowglob_crystal::Machine`.
#[cfg(test)]
#[path = "../../after_fork.rs"]
mod after_fork;
pub mod api;
pub mod auth;
pub mod bench;
pub mod check;
pub use snowglob_base_edge::door;
pub mod elsewhere;
pub use snowglob_dome::foreign;
pub mod front;
pub use snowglob_base_edge::http;
pub mod hub;
pub mod image;
pub mod keep;
pub use snowglob_base_edge::keys;
pub mod net;
#[cfg(test)]
#[path = "../../noise.rs"]
mod noise;
#[cfg(test)]
#[path = "../../not_run.rs"]
mod not_run;
pub mod outbound;
pub mod parts;
pub mod pause;
pub mod pull;
pub mod registry;
/// Memory: how much there is for guests and who may have more (crates/base-sched), and whose pages a machine takes.
pub mod room {
    pub use crate::whose::{share_pages, Seen, Shared, Whose};
    pub use snowglob_base_sched::room::*;
}
pub mod run;
pub use snowglob_dome::sandbox;
pub mod sched;
pub mod serve;
pub mod session;
pub mod share;
pub mod stored;
pub mod tmpl;
pub mod util;
pub mod vm;
/// `obj!{"a" => 1}`: a JSON object (crates/base-edge).
pub use snowglob_base_edge::obj;
pub use snowglob_storage::wal;
mod whose;
