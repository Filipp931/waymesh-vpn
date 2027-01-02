//! Temporary block rules attached to a dynamic WFP session.
use crate::{
    Error,
    plan::{BLOCK_PROTOCOLS, Plan},
};
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

pub(super) struct Filters(usize);

// A single dynamic sublayer also rejects two workers racing to activate.
const GUARD: GUID = GUID::from_u128(0x058c_b8d6_2c3c_4a5b_8727_66b7_bb21_4522);

impl Filters {
    pub fn install(mut tun: u64, plan: &Plan) -> Result<Self, Error> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 3000,
            ..Default::default()
        };
        let mut handle = null_mut();
        // SAFETY: the session and result storage are live for the call.
        check(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        let filters = Self(handle as usize);
        // SAFETY: we own the engine handle. Closing the dynamic session also
        // aborts any uncommitted transaction after a failed rule insertion.
        check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
        let mut name: Vec<_> = "Waymesh\0".encode_utf16().collect();
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: GUARD,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            weight: 0xff00,
            ..Default::default()
        };
        // SAFETY: layer and its UTF-16 title are live throughout insertion.
        check(unsafe { FwpmSubLayerAdd0(handle, &layer, null_mut()) })?;
        let outside = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_NOT_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut tun },
            },
        };
        // Block public IPv4 egress on other interfaces, including flows
        // bound to an existing NIC before the split defaults were installed.
        for (start, end) in plan.protected_ranges() {
            let value = |x| FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: x },
            };
            filters.block_range(
                outside,
                None,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                value(start),
                value(end),
            )?;
        }
        // Only TCP and UDP to each host's own port set via the original NIC.
        // Block the complement instead of adding any permit that could win
        // arbitration against a DNS block or another firewall's policy.
        let mut uplink = plan.uplink.luid;
        let mut other_interface = outside;
        other_interface.conditionValue.Anonymous.uint64 = &mut uplink;
        for (&ip, ports) in &plan.relays {
            let host = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: u32::from(ip),
                    },
                },
            };
            filters.block(
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                &mut [host, other_interface],
            )?;
            for (low, high) in BLOCK_PROTOCOLS {
                let protocol = |uint8| FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8 },
                };
                filters.block_range(
                    host,
                    None,
                    FWPM_CONDITION_IP_PROTOCOL,
                    protocol(low),
                    protocol(high),
                )?;
            }
            for (protocol, low, high) in ports.blocked() {
                let protocol = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
                    },
                };
                let port = |uint16| FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16 },
                };
                filters.block_range(
                    host,
                    Some(protocol),
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    port(low),
                    port(high),
                )?;
            }
        }
        // DNS client fallback can query a LAN resolver in parallel.
        let dns = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
            },
        };
        filters.block(FWPM_LAYER_OUTBOUND_TRANSPORT_V4, &mut [outside, dns])?;
        filters.block(FWPM_LAYER_OUTBOUND_TRANSPORT_V6, &mut [dns])?;

        // Keep IPv6 loopback, ULA, link-local and multicast. The relay is
        // IPv4 only. Also block NAT64 and future global unicast prefixes.
        let remote = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        };
        for (prefix, bits) in [
            (0u16, 1),
            (0x8000, 2),
            (0xc000, 3),
            (0xe000, 4),
            (0xf000, 5),
            (0xf800, 6),
            (0xfe00, 9),
            (0xfec0, 10),
        ] {
            let mut mask = FWP_V6_ADDR_AND_MASK {
                addr: [0; 16],
                prefixLength: bits,
            };
            mask.addr[..2].copy_from_slice(&prefix.to_be_bytes());
            let addresses = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut mask,
                    },
                },
            };
            filters.block(FWPM_LAYER_OUTBOUND_TRANSPORT_V6, &mut [remote, addresses])?;
        }
        // SAFETY: transaction belongs to this live session.
        check(unsafe { FwpmTransactionCommit0(handle) })?;
        Ok(filters)
    }

    fn block_range(
        &self,
        scope: FWPM_FILTER_CONDITION0,
        protocol: Option<FWPM_FILTER_CONDITION0>,
        field: GUID,
        low: FWP_VALUE0,
        high: FWP_VALUE0,
    ) -> Result<(), Error> {
        let mut range = FWP_RANGE0 {
            valueLow: low,
            valueHigh: high,
        };
        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_RANGE,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_RANGE_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    rangeValue: &mut range,
                },
            },
        };
        match protocol {
            Some(protocol) => self.block(
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                &mut [scope, protocol, condition],
            ),
            None => self.block(FWPM_LAYER_OUTBOUND_TRANSPORT_V4, &mut [scope, condition]),
        }
    }

    fn block(&self, layer: GUID, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<(), Error> {
        let mut title: Vec<_> = "Waymesh tunnel guard\0".encode_utf16().collect();
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: title.as_mut_ptr(),
                description: null_mut(),
            },
            layerKey: layer,
            subLayerKey: GUARD,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: only install() constructs the condition values. Their
        // backing storage, title and filter stay live until WFP copies them.
        check(unsafe { FwpmFilterAdd0(self.0 as HANDLE, &filter, null_mut(), null_mut()) })
    }

    pub fn verify(&self) -> Result<(), Error> {
        let mut layer = null_mut();
        // SAFETY: the engine owns its allocation until the matching free.
        unsafe {
            check(FwpmSubLayerGetByKey0(self.0 as HANDLE, &GUARD, &mut layer))?;
            FwpmFreeMemory0(&mut layer.cast());
        }
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), Error> {
        if self.0 != 0 {
            // SAFETY: this is our unique session and no calls are in flight.
            check(unsafe { FwpmEngineClose0(self.0 as HANDLE) })?;
            self.0 = 0;
        }
        Ok(())
    }
}

impl Drop for Filters {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn check(status: u32) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Filtering)
    }
}
