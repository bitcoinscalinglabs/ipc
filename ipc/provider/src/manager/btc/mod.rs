mod manager;

#[cfg(test)]
pub(crate) use manager::tests;
pub use manager::{BtcSubnetManager, NeedsConfirmation};
