//! ABI personality registry and syscall routing.
//!
//! Every task carries an [`AbiId`](kavrion_abi::AbiId). Kavrion Native ABI 1
//! (KNA-1) is the default personality and is always compiled. The optional
//! Linux personality lives in the external `abi-linux` crate and is linked
//! only when the kernel `abi-linux` feature is enabled (Arch-compat profile);
//! a native-only build contains no Linux ABI code or symbols.
//!
//! The registry is a static table of adapters (no allocation, no locks).
//! Routing is a single load plus match on the task's personality.

use abi_native::NativePersonality;
use kavrion_abi::{AbiId, AbiPersonality, KvError, syscall::KnaVersion, syscall::nr};

#[cfg(feature = "abi-linux")]
use abi_linux::LinuxPersonality;

/// Native KNA-1 personality bound to the kernel dispatcher.
pub const NATIVE_PERSONALITY: NativePersonality = NativePersonality::new(native_dispatch);

/// Optional Linux compatibility personality bound to the `abi-linux` adapter.
#[cfg(feature = "abi-linux")]
pub const LINUX_PERSONALITY: LinuxPersonality =
    LinuxPersonality::new(abi_linux::dispatch::dispatch);

/// Look up the registered personality for `id`.
pub fn personality(id: AbiId) -> Option<&'static dyn AbiPersonality> {
    match id {
        AbiId::NATIVE => Some(&NATIVE_PERSONALITY),
        #[cfg(feature = "abi-linux")]
        AbiId::LINUX => Some(&LINUX_PERSONALITY),
        _ => None,
    }
}

/// Dispatch a syscall for an explicit personality.
///
/// Unknown personalities and unknown syscalls return a KNA-1 neutral status
/// code; Linux errors are only produced by the Linux adapter when compiled.
pub fn dispatch_for(id: AbiId, number: u64, args: [u64; 6]) -> i64 {
    let Some(adapter) = personality(id) else {
        return KvError::NotSupported.as_status();
    };
    if !adapter.matches(id) {
        return KvError::NotSupported.as_status();
    }
    adapter.dispatch(number, args)
}

/// Encode a neutral blocked-syscall result for `abi_id`.
///
/// Neutral negative statuses are mapped to the Linux negative `errno` only for
/// the Linux personality compiled into the kernel; every other personality and
/// every success value keeps the neutral value unchanged.
pub fn encode_result(abi_id: AbiId, neutral: i64) -> i64 {
    #[cfg(feature = "abi-linux")]
    {
        if abi_id == AbiId::LINUX
            && neutral < 0
            && let Some(error) = KvError::from_status(neutral)
        {
            return LinuxPersonality::error_value(error);
        }
    }
    #[cfg(not(feature = "abi-linux"))]
    let _ = abi_id;
    neutral
}

/// Syscall entry used by the kernel hardware entry: route by the current
/// task's personality.
pub fn dispatch_current(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    match kernel_services::process::current_abi_id() {
        AbiId::NATIVE => native_dispatch(number, a1, a2, a3, a4, a5, a6),
        #[cfg(feature = "abi-linux")]
        AbiId::LINUX => abi_linux::dispatch::dispatch(number, a1, a2, a3, a4, a5, a6),
        _ => KvError::NotSupported.as_status(),
    }
}

/// Native KNA-1 dispatcher.
///
/// Implemented calls: `VERSION`, `TASK_SELF`, `YIELD`, `EXIT`. Every other
/// syscall returns [`KvError::NotSupported`] until its neutral service is
/// wired; it never falls back to Linux numbering.
fn native_dispatch(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    let _ = (a2, a3, a4, a5, a6);
    match number {
        nr::VERSION => {
            if a1 == 0 {
                return KvError::Fault.as_status();
            }
            match kernel_services::user_mem::write_user(a1, KnaVersion::CURRENT) {
                Ok(()) => 0,
                Err(error) => error.as_status(),
            }
        }
        nr::TASK_SELF => kernel_services::process::current_pid() as i64,
        nr::YIELD => {
            kernel_services::process::yield_current();
            0
        }
        nr::EXIT => {
            kernel_services::process::exit(a1 as i32);
            0
        }
        _ => KvError::NotSupported.as_status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavrion_abi::ABI_CAP_NATIVE;

    #[test]
    fn registry_routes_known_personalities() {
        let native = personality(AbiId::NATIVE).expect("native");
        assert_eq!(native.descriptor().id, AbiId::NATIVE);
        assert!(native.descriptor().has_capability(ABI_CAP_NATIVE));
        #[cfg(feature = "abi-linux")]
        {
            let linux = personality(AbiId::LINUX).expect("linux");
            assert_eq!(linux.descriptor().id, AbiId::LINUX);
        }
        #[cfg(not(feature = "abi-linux"))]
        {
            assert!(personality(AbiId::LINUX).is_none());
        }
        assert!(personality(AbiId::UNKNOWN).is_none());
        assert!(personality(AbiId::new(99)).is_none());
    }

    #[test]
    fn unknown_personality_and_syscall_return_neutral_errors() {
        assert_eq!(
            dispatch_for(AbiId::UNKNOWN, 0, [0; 6]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, 9999, [0; 6]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VERSION, [0; 6]),
            KvError::Fault.as_status()
        );
    }

    #[test]
    fn result_encoder_keeps_native_neutral_and_maps_linux_errors() {
        let error = KvError::NotFound;
        assert_eq!(
            encode_result(AbiId::NATIVE, error.as_status()),
            error.as_status()
        );
        assert_eq!(encode_result(AbiId::NATIVE, 42), 42);
        #[cfg(feature = "abi-linux")]
        assert_eq!(encode_result(AbiId::LINUX, error.as_status()), -2);
        #[cfg(not(feature = "abi-linux"))]
        assert_eq!(
            encode_result(AbiId::LINUX, error.as_status()),
            error.as_status()
        );
    }

    #[test]
    fn native_matches_kna_numbers_and_status_range() {
        let native = personality(AbiId::NATIVE).expect("native");
        assert!(native.matches(AbiId::NATIVE));
        assert!(!native.matches(AbiId::LINUX));
        assert_eq!(
            native.error_value(KvError::NotFound),
            KvError::NotFound.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TASK_SELF, [0; 6]),
            kernel_services::process::current_pid() as i64
        );
    }
}
