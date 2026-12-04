// SPDX-License-Identifier: Apache-2.0

//! Bounded DNS wire-format inspection for caching and forwarding.
//!
//! The cache is transparent: forwarded query and response bytes are preserved,
//! while this module locates the fields required for cache keys, TTL aging,
//! negative-cache TTLs, EDNS handling, and truncation.

use std::{collections::BTreeSet, fmt};

pub(crate) const DNS_HEADER_LEN: usize = 12;
pub(crate) const DNS_TYPE_SOA: u16 = 6;
pub(crate) const DNS_TYPE_OPT: u16 = 41;
pub(crate) const DNS_RCODE_NOERROR: u8 = 0;
pub(crate) const DNS_RCODE_SERVFAIL: u8 = 2;
pub(crate) const DNS_RCODE_NXDOMAIN: u8 = 3;

pub(crate) const FLAG_QR: u16 = 0x8000;
pub(crate) const FLAG_OPCODE_MASK: u16 = 0x7800;
pub(crate) const FLAG_TC: u16 = 0x0200;
pub(crate) const FLAG_AA: u16 = 0x0400;
pub(crate) const FLAG_RD: u16 = 0x0100;
pub(crate) const FLAG_RA: u16 = 0x0080;
pub(crate) const FLAG_CD: u16 = 0x0010;
pub(crate) const FLAG_RCODE_MASK: u16 = 0x000f;
pub(crate) const EDNS_DO: u16 = 0x8000;

const MAX_COMPRESSION_JUMPS: usize = 64;
const MAX_NAME_LEN: usize = 255;

/// Stable parse failure without exposing packet contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodecError;

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("malformed DNS packet")
    }
}

type Result<T> = std::result::Result<T, CodecError>;

/// Canonical domain name represented as lower-case labels.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Name {
    labels: Vec<String>,
}

impl Name {
    pub(crate) fn from_canonical(value: &str) -> Self {
        if value.is_empty() {
            return Self::default();
        }
        Self {
            labels: value.split('.').map(ToOwned::to_owned).collect(),
        }
    }

    pub(crate) fn as_key(&self) -> String {
        self.labels.join(".")
    }

    #[cfg(test)]
    pub(crate) fn ends_with(&self, suffix: &Self) -> bool {
        suffix.labels.len() <= self.labels.len()
            && self.labels[self.labels.len() - suffix.labels.len()..]
                == suffix.labels
    }

    /// Returns every label-aligned suffix from most to least specific.
    pub(crate) fn suffixes(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.labels.len()).map(|start| self.labels[start..].join("."))
    }
}

/// EDNS state required for one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EdnsRequest {
    pub udp_payload_size: u16,
    pub dnssec_ok: bool,
    pub has_cache_sensitive_options: bool,
}

/// Query fields used by forwarding, cache lookup, and error replies.
#[derive(Debug, Clone)]
pub(crate) struct Query {
    pub id: u16,
    pub flags: u16,
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
    pub question: Vec<u8>,
    pub edns: Option<EdnsRequest>,
    pub cacheable: bool,
}

impl Query {
    pub(crate) fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    pub(crate) fn checking_disabled(&self) -> bool {
        self.flags & FLAG_CD != 0
    }

    pub(crate) fn dnssec_ok(&self) -> bool {
        self.edns.is_some_and(|edns| edns.dnssec_ok)
    }

    pub(crate) fn udp_payload_size(&self) -> usize {
        let size = self
            .edns
            .map_or(512, |edns| usize::from(edns.udp_payload_size));
        size.clamp(512, 4096)
    }
}

/// Parses one DNS query and validates every section boundary.
pub(crate) fn parse_query(packet: &[u8]) -> Result<Query> {
    let header = Header::parse(packet)?;
    if header.qdcount != 1 || header.flags & FLAG_QR != 0 {
        return Err(CodecError);
    }
    if header.flags & FLAG_OPCODE_MASK != 0 {
        return Err(CodecError);
    }
    let question = parse_question(packet, DNS_HEADER_LEN)?;
    let mut offset = question.end;
    skip_records(packet, &mut offset, u32::from(header.ancount))?;
    skip_records(packet, &mut offset, u32::from(header.nscount))?;
    let mut edns = None;
    let mut non_opt_additional = false;
    let mut opt_count = 0_u16;
    for _ in 0..header.arcount {
        let record = parse_record(packet, &mut offset)?;
        if record.kind == DNS_TYPE_OPT {
            opt_count = opt_count.saturating_add(1);
            let cache_sensitive = opt_has_cache_sensitive_options(
                &packet[record.rdata_start..record.rdata_end],
            )?;
            if edns.is_none() {
                let ttl = record.ttl;
                edns = Some(EdnsRequest {
                    udp_payload_size: record.class,
                    dnssec_ok: ttl & u32::from(EDNS_DO) != 0,
                    has_cache_sensitive_options: cache_sensitive,
                });
            }
        } else {
            non_opt_additional = true;
        }
    }
    if offset != packet.len() {
        return Err(CodecError);
    }
    Ok(Query {
        id: header.id,
        flags: header.flags,
        name: question.name,
        qtype: question.qtype,
        qclass: question.qclass,
        question_end: question.end,
        question: packet[DNS_HEADER_LEN..question.end].to_vec(),
        edns,
        cacheable: !non_opt_additional
            && opt_count <= 1
            && !edns.is_some_and(|edns| edns.has_cache_sensitive_options)
            && header.ancount == 0
            && header.nscount == 0,
    })
}

/// One resource record boundary used for TTL rewriting and OPT removal.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RecordRef {
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub ttl_offset: usize,
    pub start: usize,
    pub end: usize,
    pub rdata_start: usize,
    pub rdata_end: usize,
    pub section: Section,
}

/// DNS section containing a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Answer,
    Authority,
    Additional,
}

/// Fields required to cache and serve one upstream response.
#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub id: u16,
    #[cfg_attr(not(test), allow(dead_code))]
    pub flags: u16,
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub truncated: bool,
    pub rcode: u8,
    pub additional_start: usize,
    pub records: Vec<RecordRef>,
    pub negative_ttl: Option<u32>,
    pub positive_ttl: Option<u32>,
    pub opt_records: Vec<RecordRef>,
    pub cacheable: bool,
}

impl Response {
    pub(crate) fn authoritative_negative(&self) -> bool {
        self.rcode == DNS_RCODE_NXDOMAIN
            || (self.rcode == DNS_RCODE_NOERROR
                && !self
                    .records
                    .iter()
                    .any(|record| record.section == Section::Answer))
    }

    /// Returns the cache lifetime for this response.
    pub(crate) fn cache_ttl(&self) -> Option<u32> {
        if self.truncated
            || !self.cacheable
            || !matches!(self.rcode, DNS_RCODE_NOERROR | DNS_RCODE_NXDOMAIN)
        {
            return None;
        }
        if self.authoritative_negative() {
            self.negative_ttl
        } else {
            self.positive_ttl
        }
    }

    pub(crate) fn ttl_offsets(&self) -> Vec<usize> {
        self.records
            .iter()
            .filter(|record| record.kind != DNS_TYPE_OPT)
            .map(|record| record.ttl_offset)
            .collect()
    }

    /// Rebuilds the response without OPT pseudo-records.
    pub(crate) fn without_opt(&self, packet: &[u8]) -> Vec<u8> {
        if self.opt_records.is_empty() {
            return packet.to_vec();
        }
        let mut output = packet[..self.additional_start].to_vec();
        let mut arcount = 0_u16;
        for record in self
            .records
            .iter()
            .filter(|record| record.section == Section::Additional)
        {
            if record.kind == DNS_TYPE_OPT {
                continue;
            }
            output.extend_from_slice(&packet[record.start..record.end]);
            arcount = arcount.saturating_add(1);
        }
        output[10..12].copy_from_slice(&arcount.to_be_bytes());
        output
    }
}

/// Parses one upstream response and records TTL offsets.
pub(crate) fn parse_response(packet: &[u8]) -> Result<Response> {
    let header = Header::parse(packet)?;
    if header.flags & FLAG_QR == 0 || header.qdcount != 1 {
        return Err(CodecError);
    }
    let question = parse_question(packet, DNS_HEADER_LEN)?;
    let mut offset = question.end;
    let mut records = Vec::new();
    let mut answer_count = 0_usize;
    for _ in 0..header.ancount {
        let mut record = parse_record(packet, &mut offset)?;
        record.section = Section::Answer;
        answer_count += 1;
        records.push(record);
    }
    let mut authority_records = Vec::new();
    for _ in 0..header.nscount {
        let mut record = parse_record(packet, &mut offset)?;
        record.section = Section::Authority;
        authority_records.push(record);
        records.push(record);
    }
    let additional_start = offset;
    for _ in 0..header.arcount {
        let mut record = parse_record(packet, &mut offset)?;
        record.section = Section::Additional;
        records.push(record);
    }
    if offset != packet.len() {
        return Err(CodecError);
    }

    let opt_records = records
        .iter()
        .copied()
        .filter(|record| record.kind == DNS_TYPE_OPT)
        .collect::<Vec<_>>();
    let mut cacheable = opt_records.len() <= 1
        && !records.iter().any(|record| {
            record.section == Section::Additional
                && matches!(record.kind, 250 | 251)
        });
    for opt in &opt_records {
        match opt_has_cache_sensitive_options(
            &packet[opt.rdata_start..opt.rdata_end],
        ) {
            Ok(sensitive) => {
                if sensitive {
                    cacheable = false;
                }
            }
            Err(_) => cacheable = false,
        }
    }
    let positive_ttl = records
        .iter()
        .filter(|record| record.kind != DNS_TYPE_OPT)
        .map(|record| record.ttl)
        .min();
    let negative_ttl = if header.flags & FLAG_RCODE_MASK
        == u16::from(DNS_RCODE_NXDOMAIN)
        || (header.flags & FLAG_RCODE_MASK == u16::from(DNS_RCODE_NOERROR)
            && answer_count == 0)
    {
        authority_records
            .iter()
            .filter(|record| record.kind == DNS_TYPE_SOA)
            .filter_map(|record| {
                let rdata = &packet[record.rdata_start..record.rdata_end];
                let minimum = rdata.get(rdata.len().checked_sub(4)?..)?;
                let minimum = u32::from_be_bytes(minimum.try_into().ok()?);
                Some(record.ttl.min(minimum))
            })
            .min()
    } else {
        None
    };

    Ok(Response {
        id: header.id,
        flags: header.flags,
        name: question.name,
        qtype: question.qtype,
        qclass: question.qclass,
        truncated: header.flags & FLAG_TC != 0,
        rcode: (header.flags & FLAG_RCODE_MASK) as u8,
        additional_start,
        records,
        negative_ttl,
        positive_ttl,
        opt_records,
        cacheable,
    })
}

/// Builds an error response preserving the query question.
pub(crate) fn error_response(query: &Query, rcode: u8) -> Vec<u8> {
    let mut response = Vec::with_capacity(query.question_end);
    response.extend_from_slice(&query.id.to_be_bytes());
    let flags = FLAG_QR
        | (query.flags & (FLAG_OPCODE_MASK | FLAG_RD))
        | FLAG_RA
        | u16::from(rcode & 0x0f);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query.question);
    response
}

/// Builds a truncated response containing only the header and question.
pub(crate) fn truncated_response(query: &Query, original: &[u8]) -> Vec<u8> {
    let end = query.question_end.min(original.len());
    let mut response = original[..end].to_vec();
    if response.len() < DNS_HEADER_LEN {
        return Vec::new();
    }
    let mut flags = u16::from_be_bytes([response[2], response[3]]);
    flags |= FLAG_QR | FLAG_TC | FLAG_RA;
    flags &= !FLAG_RCODE_MASK;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[4..6].copy_from_slice(&1_u16.to_be_bytes());
    response[6..8].copy_from_slice(&0_u16.to_be_bytes());
    response[8..10].copy_from_slice(&0_u16.to_be_bytes());
    response[10..12].copy_from_slice(&0_u16.to_be_bytes());
    response
}

/// Rewrites one cached response for a client.
pub(crate) fn rewrite_cached(
    stored: &[u8],
    ttl_offsets: &[usize],
    query: &Query,
    elapsed_seconds: u32,
) -> Vec<u8> {
    let mut packet = stored.to_vec();
    if packet.len() < DNS_HEADER_LEN {
        return Vec::new();
    }
    packet[0..2].copy_from_slice(&query.id.to_be_bytes());
    let mut flags = u16::from_be_bytes([packet[2], packet[3]]);
    flags &= !(FLAG_AA | FLAG_RD | FLAG_CD);
    if query.recursion_desired() {
        flags |= FLAG_RD;
    }
    if query.checking_disabled() {
        flags |= FLAG_CD;
    }
    packet[2..4].copy_from_slice(&flags.to_be_bytes());
    for offset in ttl_offsets {
        let Some(bytes) = packet.get_mut(*offset..offset.saturating_add(4))
        else {
            continue;
        };
        let ttl = u32::from_be_bytes(bytes.try_into().expect("four bytes"));
        bytes.copy_from_slice(
            &ttl.saturating_sub(elapsed_seconds).to_be_bytes(),
        );
    }
    packet
}

/// Appends an EDNS OPT acknowledgement for clients that used EDNS.
pub(crate) fn append_edns_ack(packet: &mut Vec<u8>, query: &Query) {
    let Some(edns) = query.edns else {
        return;
    };
    let payload_size = edns.udp_payload_size.clamp(512, 4096);
    packet.push(0);
    packet.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    packet.extend_from_slice(&payload_size.to_be_bytes());
    let ttl = if edns.dnssec_ok {
        u32::from(EDNS_DO)
    } else {
        0
    };
    packet.extend_from_slice(&ttl.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    if packet.len() >= 12 {
        let arcount =
            u16::from_be_bytes([packet[10], packet[11]]).saturating_add(1);
        packet[10..12].copy_from_slice(&arcount.to_be_bytes());
    }
}

#[derive(Debug, Clone, Copy)]
struct Header {
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

impl Header {
    fn parse(packet: &[u8]) -> Result<Self> {
        if packet.len() < DNS_HEADER_LEN {
            return Err(CodecError);
        }
        Ok(Self {
            id: u16::from_be_bytes([packet[0], packet[1]]),
            flags: u16::from_be_bytes([packet[2], packet[3]]),
            qdcount: u16::from_be_bytes([packet[4], packet[5]]),
            ancount: u16::from_be_bytes([packet[6], packet[7]]),
            nscount: u16::from_be_bytes([packet[8], packet[9]]),
            arcount: u16::from_be_bytes([packet[10], packet[11]]),
        })
    }
}

struct Question {
    name: Name,
    qtype: u16,
    qclass: u16,
    end: usize,
}

fn parse_question(packet: &[u8], offset: usize) -> Result<Question> {
    let (name, mut offset) = parse_name(packet, offset)?;
    if packet.len().saturating_sub(offset) < 4 {
        return Err(CodecError);
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    offset += 4;
    Ok(Question {
        name,
        qtype,
        qclass,
        end: offset,
    })
}

fn skip_records(packet: &[u8], offset: &mut usize, count: u32) -> Result<()> {
    for _ in 0..count {
        parse_record(packet, offset)?;
    }
    Ok(())
}

fn parse_record(packet: &[u8], offset: &mut usize) -> Result<RecordRef> {
    let start = *offset;
    let (_, mut cursor) = parse_name(packet, start)?;
    if packet.len().saturating_sub(cursor) < 10 {
        return Err(CodecError);
    }
    let kind = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
    let class = u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]);
    let ttl_offset = cursor + 4;
    let ttl = u32::from_be_bytes([
        packet[ttl_offset],
        packet[ttl_offset + 1],
        packet[ttl_offset + 2],
        packet[ttl_offset + 3],
    ]);
    let rdlength = u16::from_be_bytes([packet[cursor + 8], packet[cursor + 9]]);
    cursor += 10;
    let rdata_start = cursor;
    let rdata_end = cursor
        .checked_add(usize::from(rdlength))
        .ok_or(CodecError)?;
    if rdata_end > packet.len() {
        return Err(CodecError);
    }
    *offset = rdata_end;
    Ok(RecordRef {
        kind,
        class,
        ttl,
        ttl_offset,
        start,
        end: rdata_end,
        rdata_start,
        rdata_end,
        section: Section::Additional, // filled by caller context
    })
}

fn parse_name(packet: &[u8], start: usize) -> Result<(Name, usize)> {
    if start >= packet.len() {
        return Err(CodecError);
    }
    let mut labels = Vec::new();
    let mut offset = start;
    let mut original_end = None;
    let mut jumps = 0_usize;
    let mut total = 0_usize;
    let mut visited = BTreeSet::new();
    loop {
        if offset >= packet.len() {
            return Err(CodecError);
        }
        let length = packet[offset];
        if length & 0xc0 == 0xc0 {
            if packet.len().saturating_sub(offset) < 2 {
                return Err(CodecError);
            }
            let pointer = (usize::from(length & 0x3f) << 8)
                | usize::from(packet[offset + 1]);
            if pointer >= packet.len() || pointer >= offset {
                return Err(CodecError);
            }
            original_end.get_or_insert(offset + 2);
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS || !visited.insert(pointer) {
                return Err(CodecError);
            }
            offset = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(CodecError);
        }
        let length = usize::from(length);
        offset += 1;
        if length == 0 {
            let end = original_end.unwrap_or(offset);
            return Ok((Name { labels }, end));
        }
        if length > 63 || packet.len().saturating_sub(offset) < length {
            return Err(CodecError);
        }
        total = total.checked_add(length + 1).ok_or(CodecError)?;
        if total > MAX_NAME_LEN {
            return Err(CodecError);
        }
        let label = &packet[offset..offset + length];
        let mut label_text = String::new();
        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                label_text.push(char::from(byte.to_ascii_lowercase()));
            } else {
                // Escape uncommon bytes to keep distinct wire labels
                // distinct in the string representation.
                label_text.push_str(&format!("\\x{byte:02x}"));
            }
        }
        let label = label_text;
        labels.push(label);
        offset += length;
    }
}

fn opt_has_cache_sensitive_options(rdata: &[u8]) -> Result<bool> {
    let mut offset = 0;
    let mut sensitive = false;
    while offset < rdata.len() {
        if rdata.len().saturating_sub(offset) < 4 {
            return Err(CodecError);
        }
        let code = u16::from_be_bytes([rdata[offset], rdata[offset + 1]]);
        let length = u16::from_be_bytes([rdata[offset + 2], rdata[offset + 3]]);
        offset += 4;
        let end = offset.checked_add(usize::from(length)).ok_or(CodecError)?;
        if end > rdata.len() {
            return Err(CodecError);
        }
        // Padding is the only EDNS option that cannot change an answer.
        if code != 12 {
            sensitive = true;
        }
        offset = end;
    }
    Ok(sensitive)
}

/// Validates that a response matches the outstanding query.
pub(crate) fn response_matches_query(
    response: &Response,
    query: &Query,
) -> bool {
    response.name == query.name
        && response.qtype == query.qtype
        && response.qclass == query.qclass
}

#[cfg(test)]
#[path = "../unit_tests/dns/codec.rs"]
mod tests;
