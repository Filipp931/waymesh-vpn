use super::filters::Filters;
use crate::{
    Error,
    plan::{DNS, LEASE, Network, Plan, Route, TUN_IP},
};
use std::{
    net::Ipv4Addr,
    ptr::{null, null_mut},
};
use uuid::Uuid;
use waymesh_engine::ChannelEndpoint;
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND,
    NetworkManagement::{
        IpHelper::*,
        Ndis::{IfOperStatusUp, NET_LUID_LH, TUNNEL_TYPE_NONE},
    },
    Networking::WinSock::*,
};

pub(super) struct System {
    filters: Option<Filters>,
    metric: u32,
}

impl System {
    pub fn new() -> Self {
        // Per-session marker in addition to the complete route key. Prefix
        // length takes precedence over this offset.
        Self {
            filters: None,
            metric: 100 + (Uuid::new_v4().as_u128() % 9900) as u32,
        }
    }

    fn owned(&self, route: Route) -> Result<Option<MIB_IPFORWARD_ROW2>, Error> {
        let mut row = self.row(route, LEASE);
        // SAFETY: this initialized row contains a complete IPv4 route key.
        match unsafe { GetIpForwardEntry2(&mut row) } {
            ERROR_NOT_FOUND => Ok(None),
            0 if decode(&row)? == route
                && row.Metric == self.metric
                && row.Protocol == MIB_IPPROTO_NETMGMT
                && row.Immortal == 0
                && row.ValidLifetime <= LEASE =>
            {
                Ok(Some(row))
            }
            _ => Err(Error::Conflict),
        }
    }

    fn row(&self, route: Route, seconds: u32) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: the OS writes defaults into our allocated route.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH { Value: route.luid };
        row.DestinationPrefix.Prefix = address(route.network);
        row.DestinationPrefix.PrefixLength = route.bits;
        row.SitePrefixLength = route.bits;
        row.NextHop = address(route.via);
        row.ValidLifetime = seconds;
        row.PreferredLifetime = seconds;
        row.Immortal = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = self.metric;
        row
    }
}

fn address(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut addr = SOCKADDR_IN {
        sin_family: AF_INET,
        ..Default::default()
    };
    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    SOCKADDR_INET { Ipv4: addr }
}

fn decode(row: &MIB_IPFORWARD_ROW2) -> Result<Route, Error> {
    // SAFETY: SOCKADDR_INET uses a common family tag. Read only IPv4 rows.
    // NET_LUID is always represented by a 64-bit Value.
    unsafe {
        if row.DestinationPrefix.Prefix.si_family != AF_INET || row.NextHop.si_family != AF_INET {
            return Err(Error::Routing);
        }
        let ip = |addr: SOCKADDR_INET| Ipv4Addr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
        Ok(Route {
            network: ip(row.DestinationPrefix.Prefix),
            bits: row.DestinationPrefix.PrefixLength,
            luid: row.InterfaceLuid.Value,
            via: ip(row.NextHop),
        })
    }
}

fn best(ip: Ipv4Addr) -> Result<Route, Error> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let dest = address(ip);
    let mut index = 0;
    // SAFETY: a SOCKADDR_INET with AF_INET has the required SOCKADDR prefix.
    // Look up the preferred interface first, then its actual next hop.
    unsafe {
        check(GetBestInterfaceEx(
            std::ptr::from_ref(&dest).cast(),
            &mut index,
        ))?;
        check(GetBestRoute2(
            null(),
            index,
            null(),
            &dest,
            0,
            &mut row,
            &mut source,
        ))?;
    }
    decode(&row)
}

fn hardware(luid: u64) -> Result<bool, Error> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    // SAFETY: initialized LUID selects the NIC. Bit 0 is HardwareInterface.
    check(unsafe { GetIfEntry2(&mut row) })?;
    Ok(row.OperStatus == IfOperStatusUp
        && row.TunnelType == TUNNEL_TYPE_NONE
        && row.InterfaceAndOperStatusFlags._bitfield & 1 == 1
        && matches!(row.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211))
}

fn snapshot() -> Result<Vec<Route>, Error> {
    let mut table = null_mut();
    // SAFETY: GetIpForwardTable2 returns NumEntries contiguous route rows at
    // Table, including its variable-length tail. Copy before FreeMibTable.
    unsafe {
        check(GetIpForwardTable2(AF_INET, &mut table))?;
        if table.is_null() {
            return Err(Error::Routing);
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let result = rows.iter().map(decode).collect();
        FreeMibTable(table.cast());
        result
    }
}

pub(super) fn survey(endpoints: &[ChannelEndpoint]) -> Result<Plan, Error> {
    let std::net::SocketAddr::V4(first) = endpoints.first().ok_or(Error::Conflict)?.address()
    else {
        return Err(Error::Conflict);
    };
    let uplink = best(*first.ip())?;
    let table = snapshot()?;
    let plan = Plan::survey(endpoints, &table, hardware(uplink.luid)?)?;
    if uplink != plan.uplink {
        return Err(Error::Conflict);
    }
    for &host in plan.relays.keys() {
        if best(host)? != uplink {
            return Err(Error::Conflict);
        }
    }
    Ok(plan)
}

pub(super) fn find(name: &str) -> Option<u64> {
    let alias = wide(name);
    let mut luid = NET_LUID_LH::default();
    // SAFETY: alias is NUL-terminated, result is valid on success.
    unsafe { (ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) == 0).then_some(luid.Value) }
}

pub(super) fn preferred(tun: u64) -> bool {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        InterfaceLuid: NET_LUID_LH { Value: tun },
        Address: address(TUN_IP),
        ..Default::default()
    };
    // SAFETY: lookup uses only our initialized unicast address and LUID.
    unsafe { GetUnicastIpAddressEntry(&mut row) == 0 && row.DadState == IpDadStatePreferred }
}

impl Network for System {
    fn protect(&mut self, tun: u64, plan: &Plan) -> Result<(), Error> {
        self.filters = Some(Filters::install(tun, plan)?);
        Ok(())
    }

    fn configure_adapter(&mut self, tun: u64, dns: Ipv4Addr) -> Result<(), Error> {
        let mut row = MIB_IPINTERFACE_ROW {
            InterfaceLuid: NET_LUID_LH { Value: tun },
            Family: AF_INET,
            ..Default::default()
        };
        let mut guid = windows_sys::core::GUID::default();
        let mut text = wide(&dns.to_string());
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER),
            NameServer: text.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: all buffers and the NUL-terminated nameserver stay live.
        // Only the fresh Wintun adapter is writable through this method.
        unsafe {
            check(GetIpInterfaceEntry(&mut row))?;
            row.UseAutomaticMetric = 0;
            row.Metric = 1;
            row.SitePrefixLength = 0;
            row.NlMtu = crate::packets::MTU.into();
            check(SetIpInterfaceEntry(&mut row))?;
            check(ConvertInterfaceLuidToGuid(&row.InterfaceLuid, &mut guid))?;
            check(SetInterfaceDnsSettings(guid, &settings))
        }
    }

    fn insert(&mut self, route: Route, seconds: u32) -> Result<(), Error> {
        // SAFETY: Create never replaces an existing route. No persistent store.
        check(unsafe { CreateIpForwardEntry2(&self.row(route, seconds)) })
    }

    fn verify(&mut self, routes: &[Route]) -> Result<(), Error> {
        self.filters.as_ref().ok_or(Error::Filtering)?.verify()?;
        let [relays @ .., lower, upper] = routes else {
            return Err(Error::Routing);
        };
        let first = relays.first().ok_or(Error::Routing)?;
        let mut table = snapshot()?;
        table.retain(|route| route.luid != lower.luid && !relays.contains(route));
        let current = Plan::default_route(&table, hardware(first.luid)?)?;
        for relay in relays {
            if current.luid != relay.luid
                || current.via != relay.via
                || best(relay.network)? != *relay
            {
                return Err(Error::Routing);
            }
        }
        let upper_sample = Ipv4Addr::new(192, 0, 2, 1);
        if best(DNS)? != *lower || best(upper_sample)? != *upper || !preferred(lower.luid) {
            return Err(Error::Routing);
        }
        Ok(())
    }

    fn refresh_owned(&mut self, route: Route, seconds: u32) -> Result<(), Error> {
        let mut row = self.owned(route)?.ok_or(Error::Routing)?;
        row.ValidLifetime = seconds;
        row.PreferredLifetime = seconds;
        // SAFETY: refresh the verified existing row, never create a new key.
        check(unsafe { SetIpForwardEntry2(&row) })
    }

    fn remove_owned(&mut self, route: Route) -> Result<(), Error> {
        if let Some(row) = self.owned(route)? {
            // SAFETY: delete only a row matching our full key and marker.
            check(unsafe { DeleteIpForwardEntry2(&row) })?;
        }
        Ok(())
    }

    fn unprotect(&mut self) -> Result<(), Error> {
        if let Some(mut filters) = self.filters.take() {
            filters.close()?;
        }
        Ok(())
    }
}

fn check(status: u32) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Routing)
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
