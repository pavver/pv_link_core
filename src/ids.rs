//! Request identifier allocation and ownership by parity.
//!
//! With requests going both ways over one connection, answers and upload bodies share the same
//! chunk kinds (`StreamItem`, `StreamEnd`). Parity partitions the id space so every id names who
//! started the request:
//!
//! - [`Role::Dialer`] (the side that opened the connection) uses odd ids: `1, 3, 5, ...`
//! - [`Role::Acceptor`] (the side that accepted it) uses even ids: `2, 4, 6, ...`
//! - `0` is reserved for messages without a request (events).

/// Which side of the connection owns a request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Side that initiated the connection; allocates odd request ids.
    Dialer,
    /// Side that accepted the connection; allocates even request ids.
    Acceptor,
}

impl Role {
    /// The opposite side of the connection.
    pub const fn peer(self) -> Self {
        match self {
            Self::Dialer => Self::Acceptor,
            Self::Acceptor => Self::Dialer,
        }
    }
}

/// Which side owns request `id`, or `None` for `0` (no request).
pub const fn owner(id: u32) -> Option<Role> {
    if id == 0 {
        None
    } else if id & 1 == 1 {
        Some(Role::Dialer)
    } else {
        Some(Role::Acceptor)
    }
}

/// Allocator of request ids within one [`Role`]'s parity, never returning `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestIds {
    next: u32,
}

impl RequestIds {
    /// Start an id sequence for `role`.
    pub const fn new(role: Role) -> Self {
        let start = match role {
            Role::Dialer => 1,
            Role::Acceptor => 2,
        };
        Self { next: start }
    }

    /// Return the next id of this role's parity, wrapping without ever yielding `0`.
    pub fn next_id(&mut self) -> u32 {
        let id = self.next;
        let step = id.wrapping_add(2);
        self.next = if step == 0 { 2 } else { step };
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialer_allocates_odd_ids_starting_at_one() {
        let mut ids = RequestIds::new(Role::Dialer);
        assert_eq!(ids.next_id(), 1);
        assert_eq!(ids.next_id(), 3);
        assert_eq!(ids.next_id(), 5);
    }

    #[test]
    fn acceptor_allocates_even_ids_starting_at_two() {
        let mut ids = RequestIds::new(Role::Acceptor);
        assert_eq!(ids.next_id(), 2);
        assert_eq!(ids.next_id(), 4);
        assert_eq!(ids.next_id(), 6);
    }

    #[test]
    fn dialer_wraps_from_max_to_one_without_zero() {
        let mut ids = RequestIds { next: u32::MAX - 2 };
        assert_eq!(ids.next_id(), u32::MAX - 2);
        assert_eq!(ids.next_id(), u32::MAX);
        assert_eq!(ids.next_id(), 1);
        assert_eq!(ids.next_id(), 3);
    }

    #[test]
    fn acceptor_wraps_past_zero_to_two() {
        let mut ids = RequestIds { next: u32::MAX - 3 };
        assert_eq!(ids.next_id(), u32::MAX - 3);
        assert_eq!(ids.next_id(), u32::MAX - 1);
        assert_eq!(ids.next_id(), 2);
        assert_eq!(ids.next_id(), 4);
    }

    #[test]
    fn owner_identifies_zero_odd_and_even() {
        assert_eq!(owner(0), None);
        assert_eq!(owner(1), Some(Role::Dialer));
        assert_eq!(owner(2), Some(Role::Acceptor));
        assert_eq!(owner(u32::MAX), Some(Role::Dialer));
        assert_eq!(owner(u32::MAX - 1), Some(Role::Acceptor));
        assert_eq!(Role::Dialer.peer(), Role::Acceptor);
        assert_eq!(Role::Acceptor.peer(), Role::Dialer);
    }
}
