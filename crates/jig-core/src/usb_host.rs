/* SPDX-License-Identifier: MIT */
//! Controller-agnostic USB 2.0 device protocol and host enumeration helpers.
//!
//! Register-level transports (such as Synopsys DWC2 OTG in `usb_otg.rs`,
//! STM32 USB FS PMA in `usb_fs.rs`, or future USB controllers) share these
//! standard USB 2.0 SETUP builders, descriptor parsers, and CDC ACM payloads
//! instead of duplicating protocol logic per controller.

pub const REQ_GET_DESCRIPTOR: u8 = 6;
pub const REQ_SET_ADDRESS: u8 = 5;
pub const REQ_SET_CONFIGURATION: u8 = 9;
pub const REQ_SET_LINE_CODING: u8 = 0x20;
pub const REQ_SET_CONTROL_LINE_STATE: u8 = 0x22;

pub const DESC_DEVICE: u16 = 0x0100;
pub const DESC_CONFIGURATION: u16 = 0x0200;
pub const DESC_STRING: u16 = 0x0300;

/// Standard 8-byte USB 2.0 SETUP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl SetupPacket {
    pub const fn new(
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        w_length: u16,
    ) -> Self {
        Self {
            bm_request_type,
            b_request,
            w_value,
            w_index,
            w_length,
        }
    }

    pub fn to_bytes(self) -> [u8; 8] {
        let mut raw = [0u8; 8];
        raw[0] = self.bm_request_type;
        raw[1] = self.b_request;
        raw[2..4].copy_from_slice(&self.w_value.to_le_bytes());
        raw[4..6].copy_from_slice(&self.w_index.to_le_bytes());
        raw[6..8].copy_from_slice(&self.w_length.to_le_bytes());
        raw
    }

    pub fn get_device_descriptor(len: u16) -> Self {
        Self::new(0x80, REQ_GET_DESCRIPTOR, DESC_DEVICE, 0, len)
    }

    pub fn set_address(addr: u8) -> Self {
        Self::new(0x00, REQ_SET_ADDRESS, u16::from(addr), 0, 0)
    }

    pub fn get_configuration_descriptor(len: u16) -> Self {
        Self::new(0x80, REQ_GET_DESCRIPTOR, DESC_CONFIGURATION, 0, len)
    }

    pub fn get_string_descriptor(index: u8, len: u16) -> Self {
        Self::new(
            0x80,
            REQ_GET_DESCRIPTOR,
            DESC_STRING | u16::from(index),
            0x0409,
            len,
        )
    }

    pub fn set_configuration(config_value: u8) -> Self {
        Self::new(0x00, REQ_SET_CONFIGURATION, u16::from(config_value), 0, 0)
    }

    pub fn set_line_coding(comm_if: u8) -> Self {
        Self::new(0x21, REQ_SET_LINE_CODING, 0, u16::from(comm_if), 7)
    }

    pub fn set_control_line_state(comm_if: u8, state: u16) -> Self {
        Self::new(0x21, REQ_SET_CONTROL_LINE_STATE, state, u16::from(comm_if), 0)
    }
}

/// Standard 7-byte CDC ACM `SET_LINE_CODING` payload (115200 baud, 8N1).
pub fn default_line_coding() -> [u8; 7] {
    let mut raw = [0u8; 7];
    raw[..4].copy_from_slice(&115_200u32.to_le_bytes());
    raw[6] = 8;
    raw
}

/// Controller-agnostic endpoint & interface map parsed from a USB 2.0
/// configuration descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedConfigDescriptor {
    pub config_value: u8,
    pub total_length: u16,
    pub comm_if: u8,
    pub saw_comm: bool,
    pub bulk_in_ep: Option<u8>,
    pub bulk_out_ep: Option<u8>,
    pub bulk_out_mps: u16,
    pub out_endpoints: Vec<(u8, u16)>,
}

/// Parse a USB 2.0 configuration descriptor blob into standard interface and
/// endpoint assignments (CDC ACM comm/data interfaces plus all non-zero OUT
/// bulk/interrupt endpoints).
pub fn parse_config_descriptor(buf: &[u8]) -> ParsedConfigDescriptor {
    let mut out = ParsedConfigDescriptor {
        config_value: 1,
        bulk_out_mps: 64,
        ..ParsedConfigDescriptor::default()
    };
    if buf.len() >= 6 && buf[1] == 2 {
        out.total_length = u16::from_le_bytes([buf[2], buf[3]]);
        if buf[5] != 0 {
            out.config_value = buf[5];
        }
    }
    let mut idx = 0usize;
    let mut cur_if_class: u8 = 0;
    while idx + 2 <= buf.len() {
        let len = usize::from(buf[idx]);
        if len < 2 || idx + len > buf.len() {
            break;
        }
        let kind = buf[idx + 1];
        match kind {
            // Interface descriptor
            4 if len >= 9 => {
                let if_num = buf[idx + 2];
                let class = buf[idx + 5];
                cur_if_class = class;
                if class == 0x02 && !out.saw_comm {
                    out.comm_if = if_num;
                    out.saw_comm = true;
                }
            }
            // Endpoint descriptor
            5 if len >= 7 => {
                let ep_addr = buf[idx + 2];
                let ep_num = ep_addr & 0x0F;
                let is_in = (ep_addr & 0x80) != 0;
                let transfer_type = buf[idx + 3] & 0x03;
                let mps = u16::from_le_bytes([buf[idx + 4], buf[idx + 5]]).max(8);
                if ep_num != 0 && !is_in && (transfer_type == 2 || transfer_type == 3) {
                    if !out.out_endpoints.iter().any(|&(e, _)| e == ep_num) {
                        out.out_endpoints.push((ep_num, mps));
                    }
                }
                if ep_num != 0 && transfer_type == 2 && cur_if_class == 0x0A {
                    if is_in && out.bulk_in_ep.is_none() {
                        out.bulk_in_ep = Some(ep_num);
                    } else if !is_in && out.bulk_out_ep.is_none() {
                        out.bulk_out_ep = Some(ep_num);
                        out.bulk_out_mps = mps;
                    }
                }
            }
            _ => {}
        }
        idx += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_packets_and_config_descriptor_parse_cleanly() {
        let pkt = SetupPacket::get_device_descriptor(18).to_bytes();
        assert_eq!(pkt, [0x80, REQ_GET_DESCRIPTOR, 0x00, 0x01, 0x00, 0x00, 18, 0]);
        assert_eq!(default_line_coding(), [0x00, 0xC2, 0x01, 0x00, 0, 0, 8]);

        // Minimal CDC ACM configuration descriptor (Config + Comm IF + Data IF + Bulk IN EP1 + Bulk OUT EP2)
        let cfg: &[u8] = &[
            9, 2, 32, 0, 2, 1, 0, 0x80, 50,
            9, 4, 0, 0, 0, 0x02, 0x02, 0x01, 0,
            9, 4, 1, 0, 2, 0x0A, 0x00, 0x00, 0,
            7, 5, 0x81, 0x02, 64, 0, 0,
            7, 5, 0x02, 0x02, 64, 0, 0,
        ];
        let parsed = parse_config_descriptor(cfg);
        assert_eq!(parsed.config_value, 1);
        assert!(parsed.saw_comm);
        assert_eq!(parsed.comm_if, 0);
        assert_eq!(parsed.bulk_in_ep, Some(1));
        assert_eq!(parsed.bulk_out_ep, Some(2));
        assert_eq!(parsed.bulk_out_mps, 64);
        assert_eq!(parsed.out_endpoints, vec![(2, 64)]);
    }
}
