// Copyright (c) 2020 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::net::IpAddr;
use std::path::Path;
use std::result;

use log::warn;
use thiserror::Error;

use super::MacAddr;
use super::Tap;
use super::TapError;
use super::vnet_hdr_len;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Creating a new tap device failed")]
    TapCreate(#[source] TapError),
    #[error("Opening tap device {if_name} failed")]
    TapOpen {
        if_name: String,
        #[source]
        source: TapError,
    },
    #[error("Setting IP address {ip} on tap {if_name} failed")]
    TapSetIpNetmask {
        if_name: String,
        ip: IpAddr,
        #[source]
        source: TapError,
    },
    #[error("Setting MAC address {mac} on tap {if_name} failed")]
    TapSetMac {
        if_name: String,
        mac: MacAddr,
        #[source]
        source: TapError,
    },
    #[error("Setting vnet header size on tap {if_name} failed")]
    TapSetVnetHdrSize {
        if_name: String,
        #[source]
        source: TapError,
    },
    #[error("Setting MTU {mtu} on tap {if_name} failed")]
    TapSetMtu {
        if_name: String,
        mtu: u16,
        #[source]
        source: TapError,
    },
    #[error("Enabling tap {if_name} failed")]
    TapEnable {
        if_name: String,
        #[source]
        source: TapError,
    },
}

type Result<T> = result::Result<T, Error>;

/// Opens a Tap device and configures it.
///
/// Afterward, further RX queues can be opened with a common config.
fn open_tap_rx_q_0(
    if_name: Option<&str>,
    ip_addr: Option<IpAddr>,
    netmask: Option<IpAddr>,
    host_mac: Option<MacAddr>,
    mtu: Option<u16>,
    num_rx_q: usize,
    flags: Option<i32>,
) -> Result<Tap> {
    // Check if the given interface exists before we create it.
    let tap_exists = if_name
        .is_some_and(|n| Path::new(&format!("/sys/class/net/{n}")).exists());

    let tap = match if_name {
        Some(name) => Tap::open_named(name, num_rx_q, flags).map_err(|e| {
            Error::TapOpen {
                if_name: name.to_owned(),
                source: e,
            }
        })?,
        // Create a new Tap device in Linux, if none was specified.
        None => Tap::new(num_rx_q).map_err(Error::TapCreate)?,
    };
    let tap_name = tap.if_name_as_str();
    // Don't overwrite ip configuration of existing interfaces:
    if tap_exists && ip_addr.is_some() {
        warn!(
            "Tap {} already exists. IP configuration will not be overwritten.",
            if_name.unwrap_or_default()
        );
    } else if let Some(ip) = ip_addr {
        tap.set_ip_addr(ip, netmask)
            .map_err(|e| Error::TapSetIpNetmask {
                if_name: tap_name.to_owned(),
                ip,
                source: e,
            })?;
    }
    if let Some(mac) = host_mac {
        tap.set_mac_addr(mac).map_err(|e| Error::TapSetMac {
            if_name: tap_name.to_owned(),
            mac,
            source: e,
        })?;
    }
    if let Some(mtu) = mtu {
        tap.set_mtu(mtu as i32).map_err(|e| Error::TapSetMtu {
            if_name: tap_name.to_owned(),
            mtu,
            source: e,
        })?;
    }
    tap.enable().map_err(|e| Error::TapEnable {
        if_name: tap_name.to_owned(),
        source: e,
    })?;

    tap.set_vnet_hdr_size(vnet_hdr_len() as i32).map_err(|e| {
        Error::TapSetVnetHdrSize {
            if_name: tap_name.to_owned(),
            source: e,
        }
    })?;

    Ok(tap)
}

/// Create a new virtio network device with the given IP address and
/// netmask.
pub fn open_tap(
    if_name: Option<&str>,
    ip_addr: Option<IpAddr>,
    netmask: Option<IpAddr>,
    host_mac: Option<MacAddr>,
    mtu: Option<u16>,
    num_rx_q: usize,
    flags: Option<i32>,
) -> Result<Vec<Tap>> {
    let mut taps: Vec<Tap> = Vec::new();
    let mut ifname: String = String::new();

    for i in 0..num_rx_q {
        let tap: Tap;
        if i == 0 {
            // Special handling is required for the first RX queue, such as
            // configuring the device. Subsequent iterations will then use the
            // same device.
            tap = open_tap_rx_q_0(
                if_name, ip_addr, netmask, host_mac, mtu, num_rx_q, flags,
            )?;
            // Set the name of the tap device we open in subsequent iterations.
            ifname = tap.if_name_as_str().to_string();
        } else {
            tap = Tap::open_named(ifname.as_str(), num_rx_q, flags).map_err(
                |e| Error::TapOpen {
                    if_name: ifname.clone(),
                    source: e,
                },
            )?;

            tap.set_vnet_hdr_size(vnet_hdr_len() as i32).map_err(|e| {
                Error::TapSetVnetHdrSize {
                    if_name: ifname.clone(),
                    source: e,
                }
            })?;
        }
        taps.push(tap);
    }
    Ok(taps)
}

#[cfg(all(test, devcli_testenv))]
mod tests {
    use super::*;

    #[test]
    fn test_open_multiqueue_tap_with_single_queue_pair() {
        let tap = Tap::new(2).unwrap();
        let if_name = tap.if_name_as_str().to_string();

        let taps =
            open_tap(Some(&if_name), None, None, None, None, 1, None).unwrap();

        assert_eq!(taps.len(), 1);
        assert_eq!(taps[0].if_name_as_str(), if_name);
    }
}
