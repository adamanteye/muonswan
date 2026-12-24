//! render grouped Prometheus text families from a single synchronous snapshot.

use std::fmt::Write;

use super::{FAMILIES, Series, State};

#[derive(Default)]
struct Text {
    sas: String,
    packets: String,
    bytes: String,
    drops: String,
}

impl Text {
    fn append(&mut self, labels: &str, direction: &str, series: &Series, known: bool) {
        let count = series.sas.take();
        let totals = &series.totals;
        let labels = format!("{labels},direction=\"{direction}\"");
        // emit both directions for known peers, but no fictitious tunnels for trap drops.
        if known || count != 0 || totals.packets.get() != 0 {
            writeln!(self.sas, "muonswan_tunnel_sas{{{labels}}} {count}").unwrap();
            writeln!(
                self.packets,
                "muonswan_tunnel_packets_total{{{labels}}} {}",
                totals.packets.get()
            )
            .unwrap();
            writeln!(
                self.bytes,
                "muonswan_tunnel_bytes_total{{{labels}}} {}",
                totals.bytes.get()
            )
            .unwrap();
        }
        for (reason, value) in totals.drops.borrow().iter() {
            writeln!(
                self.drops,
                "muonswan_packet_drops_total{{{labels},reason=\"{reason}\"}} {value}"
            )
            .unwrap();
        }
    }
}

pub fn render(state: &State) -> String {
    let mut text = Text::default();
    for link in state.tunnels.values() {
        for account in link.sas.iter().filter_map(|sa| sa.account.as_ref()) {
            account.flush().sas.update(|count| count + 1);
        }
    }
    if let Some(registry) = &state.metrics {
        for (labels, [inbound, outbound]) in &registry.peers {
            text.append(labels, "inbound", inbound, true);
            text.append(labels, "outbound", outbound, true);
        }
        for (family, [inbound, outbound]) in FAMILIES.iter().zip(&registry.unknown) {
            let labels = format!("org=\"unknown\",peer=\"unknown\",family=\"{family}\"");
            text.append(&labels, "inbound", inbound, false);
            text.append(&labels, "outbound", outbound, false);
        }
    }
    format!(
        "# HELP muonswan_session_connected Whether charon owns a kernel-rust session.\n\
         # TYPE muonswan_session_connected gauge\n\
         muonswan_session_connected {}\n\
         # HELP muonswan_tunnel_sas Currently installed ESP security associations.\n\
         # TYPE muonswan_tunnel_sas gauge\n{}\
         # HELP muonswan_tunnel_packets_total Successfully delivered inner IP packets.\n\
         # TYPE muonswan_tunnel_packets_total counter\n{}\
         # HELP muonswan_tunnel_bytes_total Successfully delivered inner IP bytes.\n\
         # TYPE muonswan_tunnel_bytes_total counter\n{}\
         # HELP muonswan_packet_drops_total Packets discarded by the tunnel data plane.\n\
         # TYPE muonswan_packet_drops_total counter\n{}",
        u8::from(state.connected()),
        text.sas,
        text.packets,
        text.bytes,
        text.drops
    )
}
