//! implement the kernel-rust control-plane service.

use std::{io, rc::Rc};

use kernel_rust_protocol::{
    self as rpc, Kernel, context::Context, notification::Notification,
};

use super::{
    convert, network,
    state::{Shared, State},
};

#[derive(Clone)]
pub struct Service {
    shared: Shared,
    owner: Rc<Notification>,
}

impl Service {
    pub fn new(shared: Shared, owner: Rc<Notification>) -> Self {
        Self { shared, owner }
    }

    pub fn connected(&self) -> bool {
        self.shared.borrow().check(&self.owner).is_ok()
    }

    pub fn disconnected(&self) {
        let mut state = self.shared.borrow_mut();
        // a clean close already released ownership, as did any previous failed session.
        if state.check(&self.owner).is_ok() {
            state.fail(io::Error::other(
                "kernel-rust session disconnected without closing",
            ));
        }
    }

    fn request<T>(&self, f: impl FnOnce(&mut State) -> rpc::Result<T>) -> rpc::Result<T> {
        let mut state = self.shared.borrow_mut();
        state.check(&self.owner)?;
        f(&mut state)
    }

    fn usable(&self, name: &str) -> rpc::Result<bool> {
        self.request(|state| {
            let session = state.check(&self.owner)?;
            let own_tunnel = name
                .strip_prefix(&state.settings.prefix)
                .filter(|suffix| suffix.len() == 8)
                .and_then(|suffix| u32::from_str_radix(suffix, 16).ok())
                .is_some_and(|id| state.tunnels.contains_key(&id));
            Ok(session.config.usable(name) && !own_tunnel)
        })
    }

    fn addresses(&self) -> rpc::Result<Vec<network::Address>> {
        self.request(|_| Ok(network::addresses()?))
    }
}

impl Kernel for Service {
    async fn open_session(
        self,
        _: Context,
        config: rpc::SessionConfig,
    ) -> rpc::Result<rpc::SessionInfo> {
        self.shared.borrow_mut().open(self.owner, config)?;
        Ok(rpc::SessionInfo {
            features: rpc::KernelFeatures::ESP_V3_TFC
                | rpc::KernelFeatures::REQUIRE_UDP_ENCAPSULATION
                | rpc::KernelFeatures::POLICY_SPI
                | rpc::KernelFeatures::SA_USE_TIME,
        })
    }

    async fn close_session(self, _: Context) -> rpc::Result<()> {
        self.shared.borrow_mut().close(&self.owner)
    }

    async fn next_events(self, _: Context) -> rpc::Result<Vec<rpc::Event>> {
        self.shared.borrow_mut().events(&self.owner)
    }

    async fn allocate_spi(
        self,
        _: Context,
        src: rpc::Endpoint,
        dst: rpc::Endpoint,
        protocol: u8,
        minimum: u32,
        maximum: u32,
    ) -> rpc::Result<u32> {
        self.request(|state| state.allocate(src, dst, protocol, minimum, maximum))
    }

    async fn allocate_cpi(
        self,
        _: Context,
        _: rpc::Endpoint,
        _: rpc::Endpoint,
    ) -> rpc::Result<u16> {
        self.request(|_| convert::unsupported())
    }

    async fn install_sa(
        self,
        _: Context,
        id: rpc::SaId,
        config: rpc::SaConfig,
    ) -> rpc::Result<()> {
        self.request(|state| state.install_sa(&self.shared, id, config))
    }

    async fn update_sa(
        self,
        _: Context,
        _: rpc::SaId,
        _: rpc::SaUpdate,
    ) -> rpc::Result<()> {
        self.request(|_| convert::unsupported())
    }

    async fn query_sa(
        self,
        _: Context,
        id: rpc::SaId,
        cpi: u16,
    ) -> rpc::Result<rpc::SaUsage> {
        self.request(|state| state.query_sa(&id, cpi))
    }

    async fn remove_sa(self, _: Context, id: rpc::SaId, cpi: u16) -> rpc::Result<()> {
        self.request(|state| state.remove_sa(id, cpi))
    }

    async fn flush_sas(self, _: Context) -> rpc::Result<()> {
        self.request(|state| {
            state.flush_sas();
            Ok(())
        })
    }

    async fn install_policy(
        self,
        _: Context,
        id: rpc::PolicyId,
        config: rpc::PolicyConfig,
    ) -> rpc::Result<()> {
        self.request(|state| state.install_policy(&self.shared, id, config))
    }

    async fn query_policy(self, _: Context, id: rpc::PolicyId) -> rpc::Result<u64> {
        self.request(|state| state.query_policy(&id))
    }

    async fn remove_policy(
        self,
        _: Context,
        id: rpc::PolicyId,
        config: rpc::PolicyConfig,
    ) -> rpc::Result<()> {
        self.request(|state| state.remove_policy(id, config))
    }

    async fn flush_policies(self, _: Context) -> rpc::Result<()> {
        self.request(|state| {
            state.flush_policies();
            Ok(())
        })
    }

    async fn bypass_port(self, _: Context, family: u16, port: u16) -> rpc::Result<()> {
        self.request(|_| {
            // charon's UDP socket remains in the kernel. only configured ESP SPIs enter the engine.
            if !matches!(i32::from(family), libc::AF_INET | libc::AF_INET6) || port < 1024
            {
                return Err(convert::invalid());
            }
            Ok(())
        })
    }

    async fn get_source_address(
        self,
        _: Context,
        destination: rpc::Endpoint,
        source: Option<rpc::Endpoint>,
    ) -> rpc::Result<rpc::Endpoint> {
        self.request(|_| Ok(()))?;
        let route = network::route(destination, source).await?;
        // charon must pick a source on an interface allowed by its network configuration.
        if !self.usable(&route.interface)? {
            return Err(convert::missing());
        }
        route.source.ok_or_else(convert::missing)
    }

    async fn get_next_hop(
        self,
        _: Context,
        destination: rpc::Endpoint,
        source: Option<rpc::Endpoint>,
        prefix: Option<i32>,
    ) -> rpc::Result<rpc::NextHop> {
        self.request(|_| Ok(()))?;
        let width = if destination.address.is_ipv4() { 32 } else { 128 };
        // this lookup supports hosts, while subnet routing is owned by the operator.
        if prefix.is_some_and(|prefix| prefix >= 0 && prefix != width) {
            return convert::unsupported();
        }
        let route = network::route(destination, source).await?;
        if !self.usable(&route.interface)? {
            return Err(convert::missing());
        }
        Ok(rpc::NextHop {
            gateway: network::endpoint(route.gateway.unwrap_or_else(|| {
                if destination.address.is_ipv4() {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                }
            })),
            interface: route.interface,
        })
    }

    async fn get_interface(
        self,
        _: Context,
        address: rpc::Endpoint,
    ) -> rpc::Result<String> {
        for entry in self.addresses()? {
            if entry.up
                && entry.endpoint.address == address.address
                && self.usable(&entry.name)?
            {
                return Ok(entry.name);
            }
        }
        Err(convert::missing())
    }

    async fn list_addresses(
        self,
        _: Context,
        which: rpc::AddressTypes,
    ) -> rpc::Result<Vec<rpc::Endpoint>> {
        let mut addresses = Vec::new();
        for address in self.addresses()? {
            let usable = self.usable(&address.name)?;
            if (usable || which.contains(rpc::AddressTypes::IGNORED))
                && (address.up || which.contains(rpc::AddressTypes::DOWN))
                && which.contains(rpc::AddressTypes::REGULAR)
            {
                addresses.push(address.endpoint);
            }
        }
        Ok(addresses)
    }

    async fn list_subnets(self, _: Context) -> rpc::Result<Vec<rpc::Subnet>> {
        let mut subnets = Vec::new();
        for address in self.addresses()? {
            if address.up && self.usable(&address.name)? {
                subnets.push(rpc::Subnet {
                    address: network::network_address(address.endpoint, address.prefix),
                    prefix: address.prefix,
                    interface: address.name,
                });
            }
        }
        Ok(subnets)
    }
}
