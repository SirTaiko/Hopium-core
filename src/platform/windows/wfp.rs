//! Strict-mode filters are ephemeral objects in one dynamic WFP session.
//! The transaction prevents a partially installed family or policy on failure.
use super::{Inbound, NET_LUID_LH, check};
use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::{RPC_C_AUTHN_WINNT, RPC_S_UUID_LOCAL_ONLY, UuidCreate},
    },
    core::GUID,
};

pub(super) struct Session(HANDLE);
// WFP engine sessions are RPC handles. After install there are no concurrent
// calls; the only remaining operation is close, which may run on another worker.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) {
        let mut p = self.0.cast();
        unsafe { FwpmFreeMemory0(&mut p) }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        // Closing also rolls back outstanding transactions and releases filters
        // on process exit; it cannot remove another session's objects.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn condition(
    key: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}
fn protocol(number: u8) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_UINT8,
        FWP_CONDITION_VALUE0_0 { uint8: number },
    )
}
fn port(key: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
    condition(key, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: value })
}

struct Policy {
    engine: HANDLE,
    key: GUID,
    display: FWPM_DISPLAY_DATA0,
}

impl Policy {
    fn add(
        &self,
        layer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u8,
        terms: &mut [FWPM_FILTER_CONDITION0],
    ) -> io::Result<()> {
        let rule = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: self.key,
            displayData: self.display,
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: terms.len() as u32,
            filterCondition: if terms.is_empty() {
                ptr::null_mut()
            } else {
                terms.as_mut_ptr()
            },
            ..Default::default()
        };
        // Add copies all conditions and their referenced values synchronously.
        check(unsafe { FwpmFilterAdd0(self.engine, &rule, ptr::null_mut(), ptr::null_mut()) })
    }
}

impl Session {
    fn open(
        label: *const u16,
        weight: u16,
        configure: impl FnOnce(&Policy, &AppId) -> io::Result<()>,
    ) -> io::Result<Self> {
        let display = FWPM_DISPLAY_DATA0 {
            name: label.cast_mut(),
            description: ptr::null_mut(),
        };
        let metadata = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 5000,
            displayData: display,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &metadata,
                &mut handle,
            )
        })?;
        let owner = Self(handle);
        let mut key = GUID::from_u128(0);
        let status = unsafe { UuidCreate(&mut key) };
        if status != 0 && status != RPC_S_UUID_LOCAL_ONLY {
            return Err(io::Error::from_raw_os_error(status));
        }
        let path: Vec<_> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut app = ptr::null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app) })?;
        let app = AppId(app);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: display,
            weight,
            ..Default::default()
        };
        let policy = Policy {
            engine: handle,
            key,
            display,
        };
        check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
        let result = check(unsafe { FwpmSubLayerAdd0(handle, &sublayer, ptr::null_mut()) })
            .and_then(|_| configure(&policy, &app))
            .and_then(|_| check(unsafe { FwpmTransactionCommit0(handle) }));
        if let Err(error) = result {
            unsafe { FwpmTransactionAbort0(handle) };
            return Err(error);
        }
        Ok(owner)
    }

    pub(super) fn install(cfg: &Inbound, luid: NET_LUID_LH) -> io::Result<Self> {
        Self::open(
            windows_sys::w!("Hopium-core strict route"),
            0x8000,
            |policy, app| {
                let mut luid_value = unsafe { luid.Value };
                for (v6, family) in [
                    (false, FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    (true, FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                ] {
                    policy.add(
                        family,
                        FWP_ACTION_PERMIT,
                        13,
                        &mut [condition(
                            FWPM_CONDITION_ALE_APP_ID,
                            FWP_BYTE_BLOB_TYPE,
                            FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
                        )],
                    )?;
                    if cfg.address.iter().any(|a| a.addr().is_ipv6() == v6) {
                        policy.add(
                            family,
                            FWP_ACTION_PERMIT,
                            12,
                            &mut [condition(
                                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                                FWP_UINT64,
                                FWP_CONDITION_VALUE0_0 {
                                    uint64: &mut luid_value,
                                },
                            )],
                        )?;
                    } else if v6 {
                        // Keep IPv6 neighbor discovery and router solicitation usable on
                        // physical links while blocking other application IPv6 traffic.
                        let mut routers = FWP_BYTE_ARRAY16 {
                            byteArray16: [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                        };
                        for icmp_type in [133, 135, 136] {
                            let mut terms = vec![
                                protocol(58),
                                port(FWPM_CONDITION_IP_LOCAL_PORT, icmp_type),
                                port(FWPM_CONDITION_IP_REMOTE_PORT, 0),
                            ];
                            if icmp_type == 133 {
                                terms.push(condition(
                                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    FWP_BYTE_ARRAY16_TYPE,
                                    FWP_CONDITION_VALUE0_0 {
                                        byteArray16: &mut routers,
                                    },
                                ));
                            }
                            policy.add(family, FWP_ACTION_PERMIT, 11, &mut terms)?;
                        }
                        policy.add(family, FWP_ACTION_BLOCK, 6, &mut [])?;
                    }
                    if cfg.dns_mode == crate::options::TunDns::Hijack {
                        for proto in [6, 17] {
                            policy.add(
                                family,
                                FWP_ACTION_BLOCK,
                                4,
                                &mut [protocol(proto), port(FWPM_CONDITION_IP_REMOTE_PORT, 53)],
                            )?;
                        }
                    }
                }
                Ok(())
            },
        )
    }
}
