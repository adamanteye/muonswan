//! translate the strongSwan control plane into protocol-engine settings.

use std::net::IpAddr;

use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

mod policy;
mod sa;

pub use policy::{acquire, policy};
pub use sa::sa;

pub fn unsupported<T>() -> rpc::Result<T> {
    Err(rpc::Error::Kernel(libc::EOPNOTSUPP))
}

pub fn invalid() -> rpc::Error {
    rpc::Error::Kernel(libc::EINVAL)
}

pub fn missing() -> rpc::Error {
    rpc::Error::Kernel(libc::ENOENT)
}

pub fn endpoints(
    src: rpc::Endpoint,
    dst: rpc::Endpoint,
) -> rpc::Result<proto::Endpoints> {
    // raw tunnel routing requires an unambiguous pair of outer addresses.
    if src.scope_id != 0 || dst.scope_id != 0 {
        return unsupported();
    }
    match (src.address, dst.address) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => Ok(proto::Endpoints::V4(src, dst)),
        (IpAddr::V6(src), IpAddr::V6(dst)) => Ok(proto::Endpoints::V6(src, dst)),
        _ => Err(invalid()),
    }
}
