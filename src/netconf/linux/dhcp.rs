// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use mozim::{
    DhcpError, DhcpV4ClasslessRoute, DhcpV4Client,
    DhcpV4Config as MozimDhcp4Config, DhcpV4Lease, DhcpV4State,
    ErrorKind as MozimErrorKind,
};
use zyri::{
    Dhcp4Config, Dhcp4Route, DhcpLease4, Error, ErrorCode, Interface, IpPrefix,
    Retryability, parse_mac_address,
};

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Complete input for one acquire or renew exchange.
#[derive(Debug, Clone, Copy)]
pub struct Dhcp4ExchangeRequest<'a> {
    pub profile: &'a str,
    pub link: &'a Interface,
    pub config: &'a Dhcp4Config,
    /// Resolved base metric for routes learned from this lease.
    pub route_metric: u32,
    pub network_key: &'a str,
    pub profile_generation: u64,
    pub previous: Option<&'a DhcpLease4>,
}

/// Owned input for one long-lived DHCPv4 session.
#[derive(Debug, Clone)]
pub struct Dhcp4SessionConfig {
    pub profile: String,
    pub link: Interface,
    pub config: Dhcp4Config,
    /// Resolved base metric for routes learned from this session's leases.
    pub route_metric: u32,
    pub network_key: String,
    pub profile_generation: u64,
    pub previous: Option<DhcpLease4>,
    pub timeout_sec: u32,
}

/// One long-lived DHCPv4 client session.
pub struct Dhcp4Session {
    client: DhcpV4Client,
    config: Dhcp4SessionConfig,
    last_lease: Option<DhcpV4Lease>,
}

impl Dhcp4Session {
    pub async fn start(config: Dhcp4SessionConfig) -> Result<Self, Error> {
        let mut mozim = mozim_config(&config.link, &config.config)?;
        mozim.set_timeout_sec(config.timeout_sec);
        let previous = config
            .previous
            .as_ref()
            .map(mozim_lease_from_saved)
            .transpose()?;
        let client = DhcpV4Client::init(mozim, previous)
            .await
            .map_err(|error| mozim_error("start DHCPv4 session", error))?;
        Ok(Self {
            client,
            config,
            last_lease: None,
        })
    }

    /// Waits for the next acquired, renewed or rebound lease.
    pub async fn next(&mut self) -> Result<DhcpLease4, Error> {
        loop {
            if let DhcpV4State::Done(lease) = self
                .client
                .run()
                .await
                .map_err(|error| mozim_error("run DHCPv4 session", error))?
            {
                self.last_lease = Some(lease.as_ref().clone());
                return lease_from_mozim(
                    &self.request_view(),
                    &lease,
                    unix_time_ms(),
                );
            }
        }
    }

    pub async fn release(&mut self) -> Result<(), Error> {
        let Some(lease) = self.last_lease.as_ref() else {
            return Ok(());
        };
        self.client
            .release(lease)
            .await
            .map_err(|error| mozim_error("release DHCPv4 lease", error))
    }

    fn request_view(&self) -> Dhcp4ExchangeRequest<'_> {
        Dhcp4ExchangeRequest {
            profile: &self.config.profile,
            link: &self.config.link,
            config: &self.config.config,
            route_metric: self.config.route_metric,
            network_key: &self.config.network_key,
            profile_generation: self.config.profile_generation,
            previous: self.config.previous.as_ref(),
        }
    }
}

/// DHCPv4 client backed by mozim.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcp4Client;

impl Dhcp4Client {
    /// Creates a stateless DHCPv4 client.
    pub const fn new() -> Self {
        Self
    }

    /// Acquires a lease or verifies the supplied lease before the deadline.
    ///
    /// The client reports only protocol facts. It never configures addresses,
    /// routes, MTUs, or resolver state.
    pub fn exchange<F>(
        &self,
        request: Dhcp4ExchangeRequest<'_>,
        deadline: Instant,
        cancelled: F,
    ) -> Result<DhcpLease4, Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv4 exchange"));
        }
        check_cancelled(&cancelled)?;
        let config = mozim_config(request.link, request.config)?;
        let now_unix_ms = unix_time_ms();
        let previous = request
            .previous
            .filter(|lease| {
                !lease.is_expired_at(now_unix_ms)
                    && lease.profile == request.profile
                    && lease.profile_generation == request.profile_generation
                    && lease.network_key == request.network_key
            })
            .map(mozim_lease_from_saved)
            .transpose()?;

        block_on_dhcp("DHCPv4 exchange", deadline, &cancelled, async move {
            let mut client = DhcpV4Client::init(config, previous)
                .await
                .map_err(|error| mozim_error("start DHCPv4 client", error))?;
            loop {
                if let DhcpV4State::Done(lease) = client
                    .run()
                    .await
                    .map_err(|error| mozim_error("run DHCPv4 client", error))?
                {
                    return lease_from_mozim(&request, &lease, unix_time_ms());
                }
            }
        })
    }

    /// Sends DHCPRELEASE for an active lease.
    pub fn release<F>(
        &self,
        link: &Interface,
        lease: &DhcpLease4,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv4 release"));
        }
        check_cancelled(&cancelled)?;
        let config = mozim_config(link, &Dhcp4Config::default())?;
        let lease = mozim_lease_from_saved(lease)?;
        block_on_dhcp("DHCPv4 release", deadline, &cancelled, async move {
            let mut client = DhcpV4Client::init(config, Some(lease.clone()))
                .await
                .map_err(|error| mozim_error("start DHCPv4 client", error))?;
            client
                .release(&lease)
                .await
                .map_err(|error| mozim_error("release DHCPv4 lease", error))
        })
    }
}

fn mozim_config(
    link: &Interface,
    config: &Dhcp4Config,
) -> Result<MozimDhcp4Config, Error> {
    if link.base().ifindex == 0 {
        return Err(invalid_request(
            "DHCPv4 cannot use an interface with index zero",
        ));
    }
    let hardware_address =
        link.base().mac_address.as_deref().ok_or_else(|| {
            invalid_request("DHCPv4 link has no hardware address")
        })?;
    let mac = parse_mac_address(hardware_address)?;
    let mut mozim = MozimDhcp4Config::new(link.name());
    mozim
        .set_iface_index(link.base().ifindex)
        .set_iface_mac_raw(&mac)
        .map_err(|error| mozim_error("configure DHCPv4 client", error))?;
    if let Some(client_identifier) = config.client_identifier.as_deref() {
        let bytes = client_identifier.as_bytes();
        let Some((kind, value)) = bytes.split_first() else {
            return Err(invalid_request(
                "DHCPv4 client identifier must not be empty",
            ));
        };
        if bytes.len() > 255 {
            return Err(invalid_request(
                "DHCPv4 client identifier must not exceed 255 bytes",
            ));
        }
        // zyri exposes the complete option-61 payload while mozim's public
        // API takes the type octet separately. Split the first byte to keep
        // the bytes on the wire unchanged.
        mozim.set_client_id(*kind, value);
    } else {
        mozim.use_mac_as_client_id();
    }
    if let Some(hostname) = config.hostname.as_deref() {
        mozim.set_host_name(hostname);
    }
    Ok(mozim)
}

fn lease_from_mozim(
    request: &Dhcp4ExchangeRequest<'_>,
    lease: &DhcpV4Lease,
    now_unix_ms: u64,
) -> Result<DhcpLease4, Error> {
    let prefix_len = if lease.subnet_mask.is_unspecified() {
        classful_prefix(lease.yiaddr)
    } else {
        prefix_from_mask(lease.subnet_mask)?
    };
    let duration = lease.lease_time_sec;
    if duration == 0 {
        return Err(protocol_error("DHCPACK has no valid lease time"));
    }
    let renew = lease.t1_sec.clamp(1, duration);
    let rebind = lease.t2_sec.clamp(renew, duration);
    let mut routes = match lease.classless_routes.as_ref() {
        Some(routes) => routes
            .iter()
            .map(route_from_mozim)
            .collect::<Result<Vec<_>, _>>()?,
        None => lease
            .gateways
            .as_ref()
            .map(|gateways| {
                gateways
                    .iter()
                    .copied()
                    .filter(|gateway| !gateway.is_unspecified())
                    .map(|gateway| Dhcp4Route {
                        destination: None,
                        gateway: Some(gateway),
                        metric: 0,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
    };
    let mut route_offsets: BTreeMap<Option<(IpAddr, u8)>, u32> =
        BTreeMap::new();
    for route in &mut routes {
        let key = route
            .destination
            .map(|prefix| (prefix.address, prefix.prefix_len));
        let offset = route_offsets.entry(key).or_insert(0);
        route.metric =
            request.route_metric.checked_add(*offset).ok_or_else(|| {
                invalid_request("DHCPv4 route metric exceeds 32-bit range")
            })?;
        *offset = offset.checked_add(1).ok_or_else(|| {
            invalid_request("DHCPv4 route metric offset overflow")
        })?;
    }
    let search_domains = lease.domain_search.clone().unwrap_or_else(|| {
        lease.domain_name.iter().cloned().collect::<Vec<_>>()
    });
    let mtu = lease.mtu.map(u32::from);
    let original_mtu = if mtu.is_some() {
        request
            .previous
            .and_then(|lease| lease.original_mtu)
            .or(request
                .link
                .base()
                .mtu
                .and_then(|value| u32::try_from(value).ok()))
    } else {
        None
    };
    let lease = DhcpLease4 {
        profile: request.profile.to_owned(),
        link: request.link.link_id(),
        network_key: request.network_key.to_owned(),
        profile_generation: request.profile_generation,
        address: IpPrefix::new(IpAddr::V4(lease.yiaddr), prefix_len)?,
        server: lease.srv_id,
        routes,
        dns_servers: lease.dns_srvs.clone().unwrap_or_default(),
        search_domains,
        mtu,
        original_mtu,
        route_metric: request.route_metric,
        lease_duration_seconds: duration,
        renewed_at_unix_ms: now_unix_ms,
        renew_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(renew).saturating_mul(1000)),
        rebind_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(rebind).saturating_mul(1000)),
        expires_at_unix_ms: now_unix_ms
            .saturating_add(u64::from(duration).saturating_mul(1000)),
    };
    lease.validate()?;
    Ok(lease)
}

fn mozim_lease_from_saved(lease: &DhcpLease4) -> Result<DhcpV4Lease, Error> {
    lease.validate()?;
    let mut saved = DhcpV4Lease::default();
    saved.yiaddr = ipv4(lease.address.address)?;
    saved.siaddr = Ipv4Addr::UNSPECIFIED;
    saved.t1_sec = u32::try_from(
        lease
            .renew_at_unix_ms
            .saturating_sub(lease.renewed_at_unix_ms)
            / 1000,
    )
    .unwrap_or(u32::MAX)
    .max(1);
    saved.t2_sec = u32::try_from(
        lease
            .rebind_at_unix_ms
            .saturating_sub(lease.renewed_at_unix_ms)
            / 1000,
    )
    .unwrap_or(u32::MAX)
    .max(saved.t1_sec.saturating_add(1));
    saved.lease_time_sec = lease
        .lease_duration_seconds
        .max(saved.t2_sec.saturating_add(1));
    saved.srv_id = lease.server;
    saved.subnet_mask = mask_from_prefix(lease.address.prefix_len);
    saved.broadcast_addr =
        broadcast_address(saved.yiaddr, lease.address.prefix_len);
    saved.dns_srvs = Some(lease.dns_servers.clone());
    saved.gateways = lease
        .routes
        .iter()
        .find(|route| route.destination.is_none())
        .and_then(|route| route.gateway)
        .map(|gateway| vec![gateway]);
    saved.mtu = lease.mtu.and_then(|mtu| u16::try_from(mtu).ok());
    saved.domain_name = lease.search_domains.first().cloned();
    saved.domain_search = if lease.search_domains.is_empty() {
        None
    } else {
        Some(lease.search_domains.clone())
    };
    saved.classless_routes = if lease.routes.is_empty() {
        None
    } else {
        Some(
            lease
                .routes
                .iter()
                .map(mozim_route_from_saved)
                .collect::<Result<Vec<_>, _>>()?,
        )
    };
    Ok(saved)
}

fn route_from_mozim(route: &DhcpV4ClasslessRoute) -> Result<Dhcp4Route, Error> {
    let destination = if route.prefix_length == 0 {
        None
    } else {
        Some(IpPrefix::new(
            IpAddr::V4(route.destination),
            route.prefix_length,
        )?)
    };
    Ok(Dhcp4Route {
        destination,
        gateway: (!route.router.is_unspecified()).then_some(route.router),
        metric: 0,
    })
}

fn mozim_route_from_saved(
    route: &Dhcp4Route,
) -> Result<DhcpV4ClasslessRoute, Error> {
    let destination = route
        .destination
        .map(|prefix| ipv4(prefix.address))
        .transpose()?
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let prefix_length = route.destination.map_or(0, |prefix| prefix.prefix_len);
    Ok(DhcpV4ClasslessRoute {
        destination,
        prefix_length,
        router: route.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED),
    })
}

fn block_on_dhcp<F, T>(
    operation: &str,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
    future: F,
) -> Result<T, Error>
where
    F: Future<Output = Result<T, Error>>,
{
    if Instant::now() >= deadline {
        return Err(timeout(operation));
    }
    check_cancelled(cancelled)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout(operation));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            Error::from_io("create DHCPv4 asynchronous runtime", &error)
        })?;
    runtime.block_on(async {
        tokio::select! {
            result = future => result,
            _ = tokio::time::sleep(remaining) => Err(timeout(operation)),
            _ = wait_for_cancel(cancelled) => Err(cancelled_error()),
        }
    })
}

async fn wait_for_cancel(cancelled: &dyn Fn() -> bool) {
    loop {
        tokio::time::sleep(CANCEL_POLL_INTERVAL).await;
        if cancelled() {
            return;
        }
    }
}

fn prefix_from_mask(mask: Ipv4Addr) -> Result<u8, Error> {
    let mask = u32::from(mask);
    let prefix = mask.leading_ones();
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    if mask != expected {
        return Err(protocol_error("DHCPv4 subnet mask is not contiguous"));
    }
    u8::try_from(prefix)
        .map_err(|_| protocol_error("DHCPv4 subnet prefix exceeds 32"))
}

fn mask_from_prefix(prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(mask)
}

fn broadcast_address(address: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    (prefix_len <= 32).then(|| {
        Ipv4Addr::from(
            u32::from(address) | !u32::from(mask_from_prefix(prefix_len)),
        )
    })
}

fn classful_prefix(address: Ipv4Addr) -> u8 {
    let first = address.octets()[0];
    if first < 128 {
        8
    } else if first < 192 {
        16
    } else {
        24
    }
}

fn ipv4(address: IpAddr) -> Result<Ipv4Addr, Error> {
    match address {
        IpAddr::V4(address) => Ok(address),
        IpAddr::V6(_) => Err(protocol_error(
            "DHCPv4 lease unexpectedly contains an IPv6 address",
        )),
    }
}

fn mozim_error(operation: &str, error: DhcpError) -> Error {
    let message = error.msg();
    let permission_denied =
        matches!(error.kind(), MozimErrorKind::Bug | MozimErrorKind::IoError)
            && (message.contains("EPERM")
                || message.contains("Operation not permitted")
                || message.contains("Permission denied"));
    let (code, retryability) = if permission_denied {
        (ErrorCode::PermissionDenied, Retryability::Never)
    } else {
        match error.kind() {
            MozimErrorKind::Timeout => {
                (ErrorCode::Timeout, Retryability::AfterDelay)
            }
            MozimErrorKind::InvalidArgument | MozimErrorKind::NotSupported => {
                (ErrorCode::InvalidRequest, Retryability::Never)
            }
            MozimErrorKind::InvalidDhcpMessage => {
                (ErrorCode::Protocol, Retryability::AfterDelay)
            }
            MozimErrorKind::IoError => {
                (ErrorCode::Io, Retryability::AfterDelay)
            }
            MozimErrorKind::NoLease
            | MozimErrorKind::LeaseExpired
            | MozimErrorKind::Bug => {
                (ErrorCode::DependencyUnavailable, Retryability::AfterDelay)
            }
        }
    };
    Error::new(code, format!("{operation} failed: {error}"), retryability)
        .with_cause(
            zyri::ErrorCause::new(message)
                .with_code(format!("mozim.{:?}", error.kind())),
        )
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn check_cancelled(cancelled: &dyn Fn() -> bool) -> Result<(), Error> {
    if cancelled() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

fn cancelled_error() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        "DHCPv4 worker was cancelled",
        Retryability::Never,
    )
}

fn timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} exceeded its deadline"),
        Retryability::AfterDelay,
    )
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Protocol, message, Retryability::AfterDelay)
}

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "../unit_tests/linux/dhcp.rs"]
mod tests;
