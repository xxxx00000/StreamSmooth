//! Pure RFC 1035 DNS packet decoder and minimal response synthesizer (zero I/O).

use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub txid: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub qend: usize,
}

fn decode_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), &'static str> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = offset;
    let mut visited = HashSet::new();
    let len = packet.len();

    while offset < len {
        if !visited.insert(offset) {
            return Err("DNS name compression loop");
        }
        let size = packet[offset] as usize;
        if size == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (size & 0xC0) == 0xC0 {
            if offset + 1 >= len {
                return Err("Truncated DNS pointer");
            }
            let ptr = ((size & 0x3F) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
            }
            offset = ptr;
            jumped = true;
            continue;
        }
        if size > 63 || offset + 1 + size > len {
            return Err("Invalid DNS label length");
        }
        let label = String::from_utf8_lossy(&packet[offset + 1..offset + 1 + size]).into_owned();
        labels.push(label);
        offset += 1 + size;
        if !jumped {
            end_offset = offset;
        }
    }

    let joined = labels.join(".").to_lowercase();
    Ok((joined.trim_matches('.').to_string(), end_offset))
}

pub fn parse_dns_question(packet: &[u8]) -> Result<DnsQuestion, &'static str> {
    if packet.len() < 12 {
        return Err("DNS packet shorter than 12 bytes");
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount < 1 {
        return Err("DNS packet contains no questions");
    }
    let (qname, qend) = decode_dns_name(packet, 12)?;
    if qend + 4 > packet.len() {
        return Err("Truncated DNS question tail");
    }
    let qtype = u16::from_be_bytes([packet[qend], packet[qend + 1]]);
    let qclass = u16::from_be_bytes([packet[qend + 2], packet[qend + 3]]);
    Ok(DnsQuestion {
        txid,
        qname,
        qtype,
        qclass,
        qend: qend + 4,
    })
}

fn build_minimal_header_response(query: &[u8], qend: usize, rcode: u16) -> Vec<u8> {
    let txid = u16::from_be_bytes([query[0], query[1]]);
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let rd = req_flags & 0x0100;
    let resp_flags = 0x8480 | rd | (rcode & 0x0F);
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..qend]);
    out
}

pub fn build_nxdomain_response(query: &[u8], qend: usize) -> Vec<u8> {
    build_minimal_header_response(query, qend, 3)
}

pub fn build_empty_noerror_response(query: &[u8], qend: usize) -> Vec<u8> {
    build_minimal_header_response(query, qend, 0)
}

pub fn build_servfail_response(query: &[u8], qend: usize) -> Vec<u8> {
    build_minimal_header_response(query, qend, 2)
}

pub fn build_dns_query(domain: &str, qtype: u16, txid: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 18);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for part in domain.trim_matches('.').split('.') {
        if !part.is_empty() {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}
