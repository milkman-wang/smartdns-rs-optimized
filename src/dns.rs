#![allow(unused_imports)]

use std::borrow::Borrow;
use std::fmt::Debug;

use std::net::IpAddr;
use std::{str::FromStr, sync::Arc, time::Duration};

use futures::future::BoxFuture;

use crate::dns_error::LookupError;
use crate::dns_rule::DomainRuleTreeNode;

use crate::config::ServerOpts;
use crate::dns_conf::RuntimeConfig;

pub use crate::dns_rule::DomainRuleGetter;

pub use crate::libdns::proto::{
    ProtoErrorKind, op,
    rr::{self, Name, RData, Record, RecordType, rdata::SOA},
};

pub use crate::libdns::{
    proto::xfer::Protocol,
    resolver::{config::NameServerConfig, lookup::Lookup},
};

#[derive(Clone)]
pub struct DnsContext {
    cfg: Arc<RuntimeConfig>,
    pub server_opts: ServerOpts,
    pub domain_rule: Option<Arc<DomainRuleTreeNode>>,
    pub fastest_speed: Duration,
    pub source: LookupFrom,
    pub no_cache: bool,
    pub is_dualstack: bool,
    pub pending_speed_check: PendingSpeedCheck,
}

impl DnsContext {
    pub fn new(name: &Name, cfg: Arc<RuntimeConfig>, server_opts: ServerOpts) -> Self {
        let group_name = server_opts.rule_group.as_deref().unwrap_or_default();
        let domain_rule = cfg.find_domain_rule(name, group_name);

        let no_cache = domain_rule.get(|n| n.no_cache).unwrap_or_default();

        DnsContext {
            cfg,
            server_opts,
            domain_rule,
            fastest_speed: Default::default(),
            source: Default::default(),
            no_cache,
            is_dualstack: false,
            pending_speed_check: Default::default(),
        }
    }

    #[inline]
    pub fn cfg(&self) -> &Arc<RuntimeConfig> {
        &self.cfg
    }

    #[inline]
    pub fn server_opts(&self) -> &ServerOpts {
        &self.server_opts
    }

    /// The upstream group for this query, chosen as in C SmartDNS
    /// (`_dns_server_setup_dns_group_name`): a domain rule's `-nameserver`
    /// first, then the bind's `-group`, then `default`. A bind `-group` is
    /// the fallback for names no rule routes; `-no-rule-nameserver` on the
    /// bind is how to ignore the rules.
    pub fn server_group_name(&self) -> &str {
        let mut node = self.domain_rule.as_ref();

        while let Some(rule) = node {
            if let Some(name) = rule.nameserver.as_deref() {
                return name;
            }

            node = rule.zone();
        }

        self.server_opts().group().unwrap_or("default")
    }

    /// The `rr-ttl`, `rr-ttl-min` and `rr-ttl-max` limits for this query,
    /// combined as in C SmartDNS. A fixed `rr-ttl`, the domain rule's first,
    /// sets both. A domain rule's limit replaces the global one and also moves
    /// the opposite global limit it crosses. The minimum wins over a smaller
    /// maximum, and zero means unset.
    pub fn rr_ttl_limits(&self) -> TtlLimits {
        let set = |ttl: Option<u64>| {
            ttl.filter(|&ttl| ttl > 0)
                .map(|ttl| u32::try_from(ttl).unwrap_or(u32::MAX))
        };
        let fixed =
            set(self.domain_rule.get(|rule| rule.rr_ttl)).or_else(|| set(self.cfg.rr_ttl()));
        if let Some(ttl) = fixed {
            return TtlLimits {
                min: Some(ttl),
                max: Some(ttl),
            };
        }

        let rule_min = set(self.domain_rule.get(|rule| rule.rr_ttl_min));
        let rule_max = set(self.domain_rule.get(|rule| rule.rr_ttl_max));
        let global_min = set(self.cfg.rr_ttl_min());
        let global_max = set(self.cfg.rr_ttl_max());
        let mut limits = TtlLimits {
            min: global_min,
            max: global_max,
        };
        if let Some(min) = rule_min {
            limits.min = Some(min);
            if global_max.is_some_and(|max| max <= min) {
                limits.max = Some(min);
            }
        }
        if let Some(max) = rule_max {
            limits.max = Some(max);
            if rule_min.is_none() && global_min.is_some_and(|min| min >= max) {
                limits.min = Some(max);
            }
        }
        if let (Some(min), Some(max)) = (limits.min, limits.max)
            && max < min
        {
            limits.max = Some(min);
        }
        limits
    }
}

/// How long an answer may live. Replies and cache entries use the same
/// limits, as in C SmartDNS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TtlLimits {
    pub min: Option<u32>,
    pub max: Option<u32>,
}

impl TtlLimits {
    pub fn apply(self, ttl: u32) -> u32 {
        let ttl = self.max.map_or(ttl, |max| ttl.min(max));
        self.min.map_or(ttl, |min| ttl.max(min))
    }
}

/// The rest of a `fastest-response` lookup that already returned its first
/// upstream answer. It waits for the other upstreams of the same lookup,
/// probes every address and resolves to the answer for the fastest one.
/// Dropping it cancels the lookup.
#[derive(Default)]
pub struct PendingSpeedCheck(Option<BoxFuture<'static, Result<DnsResponse, DnsError>>>);

impl PendingSpeedCheck {
    pub fn set(&mut self, lookup: BoxFuture<'static, Result<DnsResponse, DnsError>>) {
        self.0 = Some(lookup);
    }

    pub fn take(&mut self) -> Option<BoxFuture<'static, Result<DnsResponse, DnsError>>> {
        self.0.take()
    }
}

/// A cloned context runs a lookup of its own, so it starts without one.
impl Clone for PendingSpeedCheck {
    fn clone(&self) -> Self {
        Self::default()
    }
}

#[derive(Clone)]
pub enum LookupFrom {
    None,
    Cache,
    Static,
    Zone(String),
    Server(String),
}

impl Debug for LookupFrom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Cache => write!(f, "Cache"),
            Self::Static => write!(f, "Static"),
            Self::Zone(arg0) => write!(f, "Zone: {arg0}"),
            Self::Server(arg0) => write!(f, "Server: {arg0}"),
        }
    }
}

impl Default for LookupFrom {
    #[inline]
    fn default() -> Self {
        Self::None
    }
}

mod serial_message {

    use crate::dns_error::LookupError;
    use crate::libdns::Protocol;
    use crate::libdns::proto::{
        ProtoError,
        op::{Header, Query, ResponseCode},
        rr::{Record, RecordType},
        serialize::binary::{BinEncodable, BinEncoder},
    };
    use crate::{config::ServerOpts, libdns::proto::op::Message};
    use bytes::Bytes;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;

    use super::{DnsRequest, DnsResponse};

    pub enum SerialMessage {
        Raw(Box<Message>, SocketAddr, Protocol),
        Bytes(Vec<u8>, SocketAddr, Protocol),
        Reply(
            Arc<Message>,
            Header,
            Option<Arc<[u8]>>,
            SocketAddr,
            Protocol,
            /// The largest reply the client accepts.
            u16,
        ),
    }

    impl SerialMessage {
        pub fn binary(bytes: Vec<u8>, addr: SocketAddr, protocol: Protocol) -> Self {
            Self::Bytes(bytes, addr, protocol)
        }
        pub fn raw(message: Message, addr: SocketAddr, protocol: Protocol) -> Self {
            Self::Raw(message.into(), addr, protocol)
        }

        /// Use the request's reply header without copying shared cached records.
        pub fn reply(
            mut message: DnsResponse,
            mut header: Header,
            addr: SocketAddr,
            protocol: Protocol,
            max_len: u16,
        ) -> Self {
            header.set_truncated(header.truncated() || message.truncated());
            if header.response_code() == ResponseCode::NoError {
                header.set_response_code(message.response_code());
            } else if header.response_code() != message.response_code() {
                message.set_response_code(header.response_code());
            }
            let (message, wire) = message.into_reply_parts();
            Self::Reply(message, header, wire, addr, protocol, max_len)
        }

        pub fn is_binray(&self) -> bool {
            matches!(self, SerialMessage::Bytes(_, _, _))
        }

        pub fn protocol(&self) -> Protocol {
            match self {
                SerialMessage::Raw(_, _, p) => *p,
                SerialMessage::Bytes(_, _, p) => *p,
                SerialMessage::Reply(_, _, _, _, p, _) => *p,
            }
        }

        pub fn addr(&self) -> SocketAddr {
            match self {
                SerialMessage::Raw(_, a, _) => *a,
                SerialMessage::Bytes(_, a, _) => *a,
                SerialMessage::Reply(_, _, _, a, _, _) => *a,
            }
        }
    }

    /// Encodes a reply in at most `max_len` bytes. The additional section goes
    /// first, then the authority section of an answer. Both are optional there,
    /// so the reply is still complete. If the rest is too long as well, it keeps
    /// the records that fit and sets TC, and the client may ask again over TCP.
    fn fit_reply(mut message: Message, max_len: u16) -> Result<Vec<u8>, ProtoError> {
        let max = usize::from(max_len);
        if !message.additionals().is_empty() {
            message.additionals_mut().clear();
            let bytes = message.to_vec()?;
            if bytes.len() <= max {
                return Ok(bytes);
            }
        }
        // An SOA makes a negative answer cacheable, also after a CNAME.
        if !message.answers().is_empty()
            && !message.authorities().is_empty()
            && !message
                .authorities()
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        {
            // DNSSEC proofs belong to the answer.
            if message
                .authorities()
                .iter()
                .any(|record| record.record_type().is_dnssec())
            {
                message.set_truncated(true);
            }
            message.authorities_mut().clear();
            let bytes = message.to_vec()?;
            if bytes.len() <= max {
                return Ok(bytes);
            }
        }

        message.set_truncated(true);
        // The OPT record must stay, but not its options, which can be long.
        let mut opt = Vec::new();
        let edns = message.extensions_mut().take().map(|mut edns| {
            *edns.options_mut() = Default::default();
            edns
        });
        if let Some(edns) = edns.as_ref() {
            Record::from(edns).emit(&mut BinEncoder::new(&mut opt))?;
        }
        // Find how many records fit beside it.
        let mut bytes = Vec::with_capacity(max);
        let mut encoder = BinEncoder::new(&mut bytes);
        encoder.set_max_size(max_len.saturating_sub(opt.len() as u16));
        message.emit(&mut encoder)?;
        let count = |at: usize| usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        let (answers, authorities) = (count(6), count(8));
        message.answers_mut().truncate(answers);
        message.authorities_mut().truncate(authorities);
        *message.extensions_mut() = edns;
        message.to_vec()
    }

    impl From<Query> for SerialMessage {
        fn from(query: Query) -> Self {
            let mut message = Message::query();
            message.add_query(query);
            message.into()
        }
    }

    impl From<Message> for SerialMessage {
        fn from(message: Message) -> Self {
            Self::raw(
                message,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0)),
                Protocol::Udp,
            )
        }
    }

    impl TryFrom<SerialMessage> for crate::libdns::proto::xfer::SerialMessage {
        type Error = ProtoError;
        fn try_from(value: SerialMessage) -> Result<Self, Self::Error> {
            Ok(match value {
                SerialMessage::Bytes(bytes, addr, _) => Self::new(bytes, addr),
                SerialMessage::Raw(message, addr, _) => Self::new(message.to_vec()?, addr),
                SerialMessage::Reply(message, mut header, wire, addr, _, max_len) => {
                    let fits = |len: usize| len <= usize::from(max_len);
                    let mut bytes = match wire {
                        Some(wire) if fits(wire.len()) => wire.to_vec(),
                        Some(_) => fit_reply(Arc::unwrap_or_clone(message), max_len)?,
                        None => {
                            let bytes = message.to_vec()?;
                            if fits(bytes.len()) {
                                bytes
                            } else {
                                fit_reply(Arc::unwrap_or_clone(message), max_len)?
                            }
                        }
                    };
                    // Encoding computes section counts from the records. Keep
                    // those counts when replacing the request-dependent flags.
                    let counts: [u8; 8] = bytes[4..12].try_into().unwrap();
                    // The encoder can also truncate records at the wire limit.
                    header.set_truncated(header.truncated() || bytes[2] & 0x02 != 0);
                    header.emit(&mut BinEncoder::new(&mut bytes))?;
                    bytes[4..12].copy_from_slice(&counts);
                    Self::new(bytes, addr)
                }
            })
        }
    }

    impl TryFrom<SerialMessage> for Vec<u8> {
        type Error = ProtoError;
        #[inline]
        fn try_from(value: SerialMessage) -> Result<Self, Self::Error> {
            Ok(crate::libdns::proto::xfer::SerialMessage::try_from(value)?
                .into_parts()
                .0)
        }
    }

    impl TryFrom<SerialMessage> for Bytes {
        type Error = ProtoError;
        #[inline]
        fn try_from(value: SerialMessage) -> Result<Self, Self::Error> {
            Ok(crate::libdns::proto::xfer::SerialMessage::try_from(value)?
                .into_parts()
                .0
                .into())
        }
    }

    impl TryFrom<SerialMessage> for Message {
        type Error = ProtoError;

        fn try_from(value: SerialMessage) -> Result<Self, Self::Error> {
            match value {
                SerialMessage::Raw(message, _, _) => Ok(*message),
                SerialMessage::Bytes(bytes, _, _) => Message::from_vec(&bytes),
                SerialMessage::Reply(message, header, ..) => {
                    let mut message = Arc::unwrap_or_clone(message);
                    message.set_header(header);
                    Ok(message)
                }
            }
        }
    }
}

mod request {

    use std::{fmt::Debug, net::SocketAddr, ops::Deref, sync::Arc};

    use crate::libdns::{
        Protocol,
        proto::{
            ProtoError,
            op::{LowerQuery, Message, Query},
            rr::{Name, RecordType},
        },
    };

    use super::{DnsError, SerialMessage};

    #[derive(Clone)]
    pub struct DnsRequest {
        id: u16,
        /// Message with the associated query or update data
        query: LowerQuery,
        message: Arc<Message>,
        /// Source address of the Client
        src: SocketAddr,
        /// Protocol of the request
        protocol: Protocol,
    }

    impl DnsRequest {
        pub fn new(message: Message, src_addr: SocketAddr, protocol: Protocol) -> Self {
            let id = message.id();
            let query = message.queries().first().cloned().unwrap_or_default();
            Self {
                id,
                query: query.into(),
                message: Arc::new(message),
                src: src_addr,
                protocol,
            }
        }

        /// see `Header::id()`
        pub fn id(&self) -> u16 {
            self.id
        }

        /// ```text
        /// Question        Carries the query name and other query parameters.
        /// ```
        #[inline]
        pub fn query(&self) -> &LowerQuery {
            &self.query
        }

        /// The IP address from which the request originated.
        #[inline]
        pub fn src(&self) -> SocketAddr {
            self.src
        }

        /// The protocol that was used for the request
        #[inline]
        pub fn protocol(&self) -> Protocol {
            self.protocol
        }

        pub fn with_cname(&self, name: Name) -> Self {
            Self {
                id: self.id,
                query: LowerQuery::from(Query::query(name, self.query().query_type())),
                message: self.message.clone(),
                src: self.src,
                protocol: self.protocol,
            }
        }

        pub fn set_query_type(&mut self, query_type: RecordType) {
            let mut query = self.query.original().clone();
            query.set_query_type(query_type);
            self.query = LowerQuery::from(query)
        }

        pub fn is_dnssec(&self) -> bool {
            let rtype = self.query().query_type();
            self.extensions()
                .as_ref()
                .map(|e| e.flags().dnssec_ok)
                .unwrap_or(rtype.is_dnssec())
        }
    }

    impl Debug for DnsRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let id = self.id();
            let src_addr = self.src();
            let protocol = self.protocol();
            let query = self.query();
            let query_name = query.name();
            let query_type = query.query_type();
            let query_class = query.query_class();

            let message_type = self.message_type();
            let is_dnssec = self.is_dnssec();
            let qop_code = self.op_code();
            let qflags = self.flags();

            write!(
                f,
                "{id} src:{proto}://{addr}#{port} type:{message_type} dnssec:{is_dnssec} {op}:{query}:{qtype}:{class} qflags:{qflags}",
                id = id,
                proto = protocol,
                addr = src_addr.ip(),
                port = src_addr.port(),
                message_type = message_type,
                is_dnssec = is_dnssec,
                op = qop_code,
                query = query_name,
                qtype = query_type,
                class = query_class,
                qflags = qflags,
            )
        }
    }

    impl std::ops::Deref for DnsRequest {
        type Target = Message;

        fn deref(&self) -> &Self::Target {
            self.message.as_ref()
        }
    }

    impl From<Query> for DnsRequest {
        fn from(query: Query) -> Self {
            use std::net::{Ipv4Addr, SocketAddrV4};

            let mut message = Message::query();
            message.add_query(query.clone());

            Self {
                id: message.id(),
                query: query.into(),
                message: Arc::new(message),
                src: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
                protocol: Protocol::Udp,
            }
        }
    }

    impl TryFrom<SerialMessage> for DnsRequest {
        type Error = ProtoError;

        fn try_from(value: SerialMessage) -> Result<Self, Self::Error> {
            match value {
                SerialMessage::Reply(message, header, _, src_addr, protocol, _) => {
                    let mut message = Arc::unwrap_or_clone(message);
                    message.set_header(header);
                    Ok(DnsRequest::new(message, src_addr, protocol))
                }
                SerialMessage::Raw(message, src_addr, protocol) => {
                    Ok(DnsRequest::new(*message, src_addr, protocol))
                }
                SerialMessage::Bytes(bytes, src_addr, protocol) => {
                    use crate::libdns::proto::serialize::binary::{BinDecodable, BinDecoder};
                    let mut decoder = BinDecoder::new(&bytes);
                    let message = Message::read(&mut decoder).inspect_err(|_| {
                        crate::infra::packet_debug::save(
                            "server",
                            src_addr,
                            &protocol.to_string(),
                            &bytes,
                        );
                    })?;
                    Ok(DnsRequest::new(message, src_addr, protocol))
                }
            }
        }
    }
}

mod response {

    use crate::dns_client::MAX_TTL;
    use crate::libdns::proto::{
        ProtoError,
        op::{self, Header, Message, MessageType, Query},
        rr::{RData, Record},
    };
    use crate::libdns::resolver::TtlClip as _;

    use std::net::IpAddr;
    use std::ops::Deref;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::DnsRequest;

    static DEFAULT_QUERY: once_cell::sync::Lazy<Query> = once_cell::sync::Lazy::new(Query::default);

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub enum ProbeResult {
        #[default]
        Unchecked,
        Failed,
        Measured(Duration),
    }

    #[derive(Debug, Clone, Eq)]
    pub struct DnsResponse {
        message: Arc<Message>,
        prepared_wire: Option<Arc<[u8]>>,
        wire_len: Option<std::num::NonZeroUsize>,
        valid_until: Instant,
        name_server_group: Option<String>,
        probe_result: ProbeResult,
    }

    impl PartialEq for DnsResponse {
        fn eq(&self, other: &Self) -> bool {
            self.message == other.message && self.name_server_group == other.name_server_group
        }
    }

    impl DnsResponse {
        pub fn new_with_max_ttl<R, I>(query: Query, records: R) -> Self
        where
            R: IntoIterator<Item = Record, IntoIter = I>,
            I: Iterator<Item = Record>,
        {
            let valid_until = Instant::now() + Duration::from_secs(u64::from(MAX_TTL));
            Self::new_with_deadline(query, records, valid_until)
        }

        pub fn new_with_deadline<R, I>(query: Query, records: R, valid_until: Instant) -> Self
        where
            R: IntoIterator<Item = Record, IntoIter = I>,
            I: Iterator<Item = Record>,
        {
            use op::message::{HeaderCounts, update_header_counts};
            let mut message = Message::query().to_response();
            message.add_query(query);
            message.add_answers(records);

            let header = update_header_counts(
                message.header(),
                message.truncated(),
                HeaderCounts {
                    query_count: message.queries().len(),
                    answer_count: message.answers().len(),
                    authority_count: message.authorities().len(),
                    additional_count: message.additionals().len(),
                },
            );

            message.set_header(header);

            Self {
                message: Arc::new(message),
                prepared_wire: None,
                wire_len: None,
                valid_until,
                name_server_group: None,
                probe_result: ProbeResult::Unchecked,
            }
        }

        pub fn empty() -> Self {
            Self {
                message: Arc::new(Message::query()),
                prepared_wire: None,
                wire_len: None,
                valid_until: Instant::now(),
                name_server_group: None,
                probe_result: ProbeResult::Unchecked,
            }
        }

        /// Return new instance with given rdata and the maximum TTL.
        pub fn from_rdata(query: Query, rdata: RData) -> Self {
            let record = Record::from_rdata(query.name().clone(), MAX_TTL, rdata);
            Self::new_with_max_ttl(query, vec![record])
        }

        pub fn query(&self) -> &Query {
            self.deref().queries().first().unwrap_or(&DEFAULT_QUERY)
        }

        pub fn message(&self) -> &Message {
            &self.message
        }

        /// Received payload size for cache accounting while the message
        /// structure is unchanged. TTL and routing metadata do not change it.
        pub fn wire_len(&self) -> Option<usize> {
            self.wire_len.map(std::num::NonZeroUsize::get)
        }

        /// Retain the encoding of an admitted hot-cache response.
        pub fn prepare_wire(&mut self) {
            if self.prepared_wire.is_none() {
                self.prepared_wire = self.message.to_vec().ok().map(Arc::from);
            }
        }

        /// Estimated retained encoding storage, including its Arc counters.
        pub fn prepared_wire_memory(&self) -> usize {
            self.prepared_wire
                .as_ref()
                .map_or(0, |wire| wire.len() + 2 * std::mem::size_of::<usize>())
        }

        /// Encode the current message, reusing an unchanged prepared response.
        pub fn to_vec(&self) -> Result<Vec<u8>, ProtoError> {
            match &self.prepared_wire {
                Some(wire) => Ok(wire.to_vec()),
                None => self.message.to_vec(),
            }
        }

        pub fn valid_until(&self) -> Instant {
            self.valid_until
        }

        pub fn with_valid_until(mut self, valid_until: Instant) -> Self {
            self.valid_until = valid_until;
            self
        }

        pub fn name_server_group(&self) -> Option<&str> {
            self.name_server_group.as_deref()
        }

        pub fn with_name_server_group(mut self, group_name: String) -> Self {
            self.name_server_group = Some(group_name);
            self
        }

        pub fn records(&self) -> &[Record] {
            self.answers()
        }

        pub fn probe_result(&self) -> ProbeResult {
            self.probe_result
        }

        pub fn with_probe_result(mut self, result: ProbeResult) -> Self {
            self.probe_result = result;
            self
        }

        pub fn record_iter(&self) -> std::slice::Iter<'_, Record> {
            self.answers().iter()
        }

        pub fn ip_addrs(&self) -> Vec<IpAddr> {
            self.ip_addrs_iter().collect()
        }

        pub fn ip_addrs_iter(&self) -> impl Iterator<Item = IpAddr> + '_ {
            self.message()
                .answers()
                .iter()
                .flat_map(|r| r.data().ip_addr())
        }

        pub fn set_valid_until_max(&mut self) {
            self.set_valid_until(MAX_TTL)
        }

        pub fn set_valid_until(&mut self, ttl: u32) {
            let valid_until = Instant::now() + Duration::from_secs(ttl as u64);
            self.valid_until = valid_until
        }

        /// Transfer the shared message and encoding without copying their contents.
        pub(super) fn into_reply_parts(self) -> (Arc<Message>, Option<Arc<[u8]>>) {
            (self.message, self.prepared_wire)
        }
    }

    impl std::ops::Deref for DnsResponse {
        type Target = Message;

        fn deref(&self) -> &Self::Target {
            &self.message
        }
    }

    impl std::ops::DerefMut for DnsResponse {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.wire_len = None;
            self.prepared_wire = None;
            Arc::make_mut(&mut self.message)
        }
    }

    impl From<Message> for DnsResponse {
        fn from(message: Message) -> Self {
            let valid_until = Instant::now()
                + Duration::from_secs(
                    message
                        .answers()
                        .iter()
                        .map(|r| r.ttl())
                        .min()
                        .unwrap_or(MAX_TTL) as u64,
                );
            Self {
                message: Arc::new(message),
                prepared_wire: None,
                wire_len: None,
                valid_until,
                name_server_group: None,
                probe_result: ProbeResult::Unchecked,
            }
        }
    }

    impl From<crate::libdns::proto::xfer::DnsResponse> for DnsResponse {
        fn from(response: crate::libdns::proto::xfer::DnsResponse) -> Self {
            let wire_len = response.as_buffer().len();
            let mut response = Self::from(response.into_message());
            response.wire_len = std::num::NonZeroUsize::new(wire_len);
            response
        }
    }

    impl DnsResponse {
        pub fn max_ttl(&self) -> Option<u32> {
            self.answers().iter().map(|record| record.ttl()).max()
        }

        pub fn min_ttl(&self) -> Option<u32> {
            self.answers().iter().map(|record| record.ttl()).min()
        }

        pub fn set_new_ttl(&mut self, ttl: u32) {
            if self.answers().iter().any(|record| record.ttl() != ttl) {
                self.prepared_wire = None;
                for record in Arc::make_mut(&mut self.message).answers_mut() {
                    record.set_ttl(ttl);
                }
            }
        }

        pub fn set_max_ttl(&mut self, ttl: u32) {
            if !self
                .answers()
                .iter()
                .chain(self.authorities())
                .chain(self.additionals())
                .any(|record| record.ttl() > ttl)
            {
                return;
            }
            self.prepared_wire = None;
            let message = Arc::make_mut(&mut self.message);
            for record in message.answers_mut() {
                record.set_max_ttl(ttl);
            }
            for record in message.authorities_mut() {
                record.set_max_ttl(ttl);
            }
            for record in message.additionals_mut() {
                record.set_max_ttl(ttl);
            }
        }

        pub fn set_min_ttl(&mut self, ttl: u32) {
            if self.answers().iter().any(|record| record.ttl() < ttl) {
                self.prepared_wire = None;
                for record in Arc::make_mut(&mut self.message).answers_mut() {
                    record.set_min_ttl(ttl);
                }
            }
        }
    }
}

pub type DnsRequest = request::DnsRequest;
pub type DnsResponse = response::DnsResponse;
pub use response::ProbeResult;
pub type DnsError = LookupError;
use ipnet::IpAdd;
pub use serial_message::SerialMessage;

#[derive(Debug, Clone, Copy, Default)]
pub enum LookupResponseStrategy {
    #[default]
    FirstPing, // query + ping
    FastestIp,       // ping
    FastestResponse, // query
}

pub trait DefaultSOA {
    fn default_soa() -> Self;
}

impl DefaultSOA for SOA {
    #[inline]
    fn default_soa() -> Self {
        Self::new(
            Name::from_str("a.gtld-servers.net").unwrap(),
            Name::from_str("nstld.verisign-grs.com").unwrap(),
            1800,
            1800,
            900,
            604800,
            86400,
        )
    }
}

impl DefaultSOA for RData {
    fn default_soa() -> Self {
        Self::SOA(SOA::default_soa())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ttl_limits(directives: &[&str]) -> TtlLimits {
        let cfg = directives
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .build()
            .unwrap();
        let name: Name = "www.example.com.".parse().unwrap();
        DnsContext::new(&name, Arc::new(cfg), Default::default()).rr_ttl_limits()
    }

    fn limits(min: Option<u32>, max: Option<u32>) -> TtlLimits {
        TtlLimits { min, max }
    }

    #[test]
    fn rule_nameserver_wins_over_bind_group_like_c() {
        let cfg = Arc::new(
            [
                "domain-rules /listed.example/ -nameserver unicom",
                "domain-rules /addr.listed.example/ -address #6",
            ]
            .iter()
            .fold(RuntimeConfig::builder(), |builder, directive| {
                builder.with(directive)
            })
            .build()
            .unwrap(),
        );
        let group = |name: &str, bind_group: Option<&str>| {
            let opts = ServerOpts {
                group: bind_group.map(str::to_string),
                ..Default::default()
            };
            let name: Name = name.parse().unwrap();
            DnsContext::new(&name, cfg.clone(), opts)
                .server_group_name()
                .to_string()
        };

        assert_eq!(group("www.listed.example.", Some("China")), "unicom");
        assert_eq!(group("www.addr.listed.example.", Some("China")), "unicom");
        assert_eq!(group("other.example.", Some("China")), "China");
        assert_eq!(group("other.example.", None), "default");
        assert_eq!(group("www.listed.example.", None), "unicom");
    }

    #[test]
    fn rr_ttl_limits_combine_like_c() {
        assert_eq!(ttl_limits(&[]), limits(None, None));
        assert_eq!(ttl_limits(&["rr-ttl-min 600"]), limits(Some(600), None));
        assert_eq!(
            ttl_limits(&["rr-ttl-min 0", "rr-ttl-max 0"]),
            limits(None, None),
            "zero means unset"
        );
        assert_eq!(
            ttl_limits(&["rr-ttl-min 600", "rr-ttl-max 300"]),
            limits(Some(600), Some(600)),
            "the minimum wins"
        );
        assert_eq!(
            ttl_limits(&["rr-ttl 120", "rr-ttl-min 600"]),
            limits(Some(120), Some(120)),
            "a fixed rr-ttl overrides the limits"
        );
        assert_eq!(
            ttl_limits(&[
                "rr-ttl-min 600",
                "rr-ttl-max 900",
                "domain-rules /example.com/ -rr-ttl 30"
            ]),
            limits(Some(30), Some(30)),
            "a domain rule's rr-ttl applies to its subdomains"
        );
        assert_eq!(
            ttl_limits(&[
                "rr-ttl-max 600",
                "domain-rules /example.com/ -rr-ttl-min 900"
            ]),
            limits(Some(900), Some(900)),
            "a rule minimum above the global maximum moves it"
        );
        assert_eq!(
            ttl_limits(&[
                "rr-ttl-min 300",
                "domain-rules /example.com/ -rr-ttl-max 60"
            ]),
            limits(Some(60), Some(60)),
            "a rule maximum below the global minimum moves it"
        );
        assert_eq!(
            ttl_limits(&[
                "rr-ttl-min 300",
                "domain-rules /example.com/ -rr-ttl-min 30 -rr-ttl-max 60"
            ]),
            limits(Some(30), Some(60))
        );
    }

    #[test]
    fn ttl_limits_bound_a_ttl() {
        assert_eq!(limits(None, None).apply(20), 20);
        assert_eq!(limits(Some(600), None).apply(20), 600);
        assert_eq!(limits(Some(600), None).apply(3600), 3600);
        assert_eq!(limits(None, Some(60)).apply(3600), 60);
        assert_eq!(limits(Some(30), Some(60)).apply(0), 30);
    }

    #[test]
    fn prepared_encoding_is_invalidated_by_ttl_records_and_edns_changes() {
        let mut original = DnsResponse::from_rdata(
            op::Query::query("prepared.example.".parse().unwrap(), RecordType::A),
            "192.0.2.1".parse::<IpAddr>().unwrap().into(),
        );
        original.set_new_ttl(30);
        original.prepare_wire();
        let wire = original.to_vec().unwrap();
        assert!(original.prepared_wire_memory() > wire.len());
        for operation in 0..3 {
            let mut changed = original.clone();
            match operation {
                0 => changed.set_new_ttl(10),
                1 => changed.set_max_ttl(10),
                _ => changed.set_min_ttl(40),
            }
            assert_eq!(changed.prepared_wire_memory(), 0);
            let decoded = op::Message::from_vec(&changed.to_vec().unwrap()).unwrap();
            assert_eq!(
                decoded.answers()[0].ttl(),
                if operation == 2 { 40 } else { 10 }
            );
        }
        let mut changed = original.clone();
        changed.answers_mut()[0].set_data("192.0.2.2".parse::<IpAddr>().unwrap().into());
        let mut edns = op::Edns::new();
        edns.set_max_payload(1232).set_dnssec_ok(true);
        *changed.extensions_mut() = Some(edns);
        let decoded = op::Message::from_vec(&changed.to_vec().unwrap()).unwrap();
        assert_eq!(decoded.answers(), changed.answers());
        assert_eq!(decoded.extensions(), changed.extensions());
        assert_eq!(original.to_vec().unwrap(), wire);
    }

    #[test]
    fn received_payload_size_survives_ttl_changes_and_invalidates_on_record_changes() {
        let name: Name = "wire-size.example.".parse().unwrap();
        let response = DnsResponse::from_rdata(
            op::Query::query(name.clone(), RecordType::A),
            "192.0.2.1".parse::<std::net::IpAddr>().unwrap().into(),
        );
        let wire = response.to_vec().unwrap();
        let received = crate::libdns::proto::xfer::DnsResponse::from_buffer(wire.clone()).unwrap();
        let mut response = DnsResponse::from(received).with_name_server_group("default".into());
        assert_eq!(response.wire_len(), Some(wire.len()));
        response.set_new_ttl(30);
        response.set_max_ttl(20);
        response.set_min_ttl(25);
        assert_eq!(response.answers()[0].ttl(), 25);
        assert_eq!(response.wire_len(), Some(response.to_vec().unwrap().len()));
        response.add_answer(Record::from_rdata(
            name,
            25,
            "192.0.2.2".parse::<std::net::IpAddr>().unwrap().into(),
        ));
        assert_eq!(response.wire_len(), None);
        assert!(response.to_vec().unwrap().len() > wire.len());
    }
    #[test]
    fn shared_responses_keep_independent_record_and_ttl_changes() {
        let original = DnsResponse::from_rdata(
            op::Query::query("shared.example.".parse().unwrap(), RecordType::A),
            "192.0.2.1".parse::<IpAddr>().unwrap().into(),
        );
        let original_ttl = original.answers()[0].ttl();
        let mut modified = original.clone();
        modified.set_max_ttl(5);
        modified.answers_mut()[0].set_data("192.0.2.2".parse::<IpAddr>().unwrap().into());
        assert_eq!(original.answers()[0].ttl(), original_ttl);
        assert_eq!(
            original.ip_addrs(),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(modified.answers()[0].ttl(), 5);
        assert_eq!(
            modified.ip_addrs(),
            vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn shared_reply_encoding_preserves_counts_flags_and_extended_response_codes() {
        use op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
        let mut message = Message::response(7, OpCode::Query);
        message.add_query(Query::query(
            "MiXeD.example.".parse().unwrap(),
            RecordType::A,
        ));
        message.add_answer(Record::from_rdata(
            "MiXeD.example.".parse().unwrap(),
            30,
            "192.0.2.1".parse::<IpAddr>().unwrap().into(),
        ));
        message.add_authority(Record::from_rdata(
            "example.".parse().unwrap(),
            60,
            RData::SOA(SOA::new(
                "ns.example.".parse().unwrap(),
                "hostmaster.example.".parse().unwrap(),
                1,
                60,
                60,
                3600,
                30,
            )),
        ));
        message.add_additional(Record::from_rdata(
            "additional.example.".parse().unwrap(),
            90,
            RData::TXT(rr::rdata::TXT::new(vec!["payload".into()])),
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232).set_dnssec_ok(true);
        *message.extensions_mut() = Some(edns);
        let mut shared = DnsResponse::from(message);
        shared.prepare_wire();
        for code in [
            ResponseCode::NoError,
            ResponseCode::ServFail,
            ResponseCode::from(1, 7),
        ] {
            let mut header = Header::new(4321, MessageType::Response, OpCode::Query);
            header
                .set_response_code(code)
                .set_recursion_available(true)
                .set_authentic_data(true)
                .set_checking_disabled(true);
            let packet = SerialMessage::reply(
                shared.clone(),
                header,
                "127.0.0.1:5300".parse().unwrap(),
                Protocol::Udp,
                1232,
            );
            let bytes = Vec::<u8>::try_from(packet).unwrap();
            let decoded = Message::from_vec(&bytes).unwrap();
            assert_eq!(decoded.id(), 4321);
            assert_eq!(decoded.response_code(), code);
            assert!(
                decoded.recursion_available()
                    && decoded.authentic_data()
                    && decoded.checking_disabled()
            );
            assert_eq!(decoded.queries(), shared.queries());
            assert_eq!(decoded.answers(), shared.answers());
            assert_eq!(decoded.authorities(), shared.authorities());
            assert_eq!(decoded.additionals(), shared.additionals());
            assert_eq!(decoded.extensions().as_ref().unwrap().max_payload(), 1232);
            assert!(decoded.extensions().as_ref().unwrap().flags().dnssec_ok);
            assert_eq!(shared.id(), 7);
            assert_eq!(shared.response_code(), ResponseCode::NoError);
        }
    }

    #[test]
    fn oversized_replies_drop_optional_sections_before_answers() {
        use op::{Edns, Header, Message, MessageType, OpCode, Query};
        let name: Name = "large.example.".parse().unwrap();
        let build = |answers: u8, authorities: u8, additionals: u8, edns: bool| {
            let mut message = Message::response(7, OpCode::Query);
            message.add_query(Query::query(name.clone(), RecordType::A));
            let record = |owner: Name, i: u8| {
                Record::from_rdata(owner, 30, IpAddr::from([192, 0, 2, i]).into())
            };
            for i in 0..answers {
                message.add_answer(record(name.clone(), i));
            }
            for i in 0..authorities {
                message.add_authority(record(format!("authority-{i}.test.").parse().unwrap(), i));
            }
            for i in 0..additionals {
                message.add_additional(record(format!("more-{i}.test.").parse().unwrap(), i));
            }
            if edns {
                let mut edns = Edns::new();
                edns.set_max_payload(1232);
                *message.extensions_mut() = Some(edns);
            }
            let mut response = DnsResponse::from(message);
            response.prepare_wire();
            response
        };
        let send = |response: &DnsResponse, max_len: u16| {
            let packet = SerialMessage::reply(
                response.clone(),
                Header::new(4321, MessageType::Response, OpCode::Query),
                "127.0.0.1:5300".parse().unwrap(),
                Protocol::Udp,
                max_len,
            );
            let bytes = Vec::<u8>::try_from(packet).unwrap();
            assert!(bytes.len() <= usize::from(max_len));
            let reply = Message::from_vec(&bytes).unwrap();
            assert_eq!(reply.id(), 4321);
            assert_eq!(reply.extensions(), response.extensions());
            (
                reply.answers().len(),
                reply.authorities().len(),
                reply.additionals().len(),
                reply.truncated(),
            )
        };
        for edns in [false, true] {
            assert_eq!(send(&build(2, 10, 20, edns), 4096), (2, 10, 20, false));
            assert_eq!(send(&build(2, 10, 20, edns), 512), (2, 10, 0, false));
            assert_eq!(send(&build(2, 30, 5, edns), 512), (2, 0, 0, false));
            let (answers, _, _, truncated) = send(&build(60, 3, 3, edns), 512);
            assert!((25..60).contains(&answers) && truncated);
            // Without an answer the authority section is the reply.
            let (_, authorities, _, truncated) = send(&build(0, 60, 0, edns), 512);
            assert!((10..60).contains(&authorities) && truncated);
        }
        // The shared cached reply stays whole.
        let cached = build(60, 3, 3, true);
        send(&cached, 512);
        assert_eq!(send(&cached, 4096), (60, 3, 3, false));
    }

    #[test]
    fn oversized_replies_keep_the_soa_and_drop_long_edns_options() {
        use op::{Edns, Header, Message, MessageType, OpCode, Query};
        use rr::rdata::{CNAME, opt::EdnsOption};
        let encode = |message: Message| {
            let packet = SerialMessage::reply(
                DnsResponse::from(message),
                Header::new(1, MessageType::Response, OpCode::Query),
                "127.0.0.1:5300".parse().unwrap(),
                Protocol::Udp,
                512,
            );
            let bytes = Vec::<u8>::try_from(packet).unwrap();
            assert!(bytes.len() <= 512);
            Message::from_vec(&bytes).unwrap()
        };
        let long = |i: usize| -> Name {
            let label = "x".repeat(60);
            format!("a{i}.{label}.{label}.{label}.").parse().unwrap()
        };
        let question = || {
            let mut message = Message::response(1, OpCode::Query);
            message.add_query(Query::query(long(0), RecordType::A));
            message
        };

        let mut negative = question();
        negative.add_answer(Record::from_rdata(
            long(0),
            30,
            RData::CNAME(CNAME("alias.example.".parse().unwrap())),
        ));
        let soa = SOA::new(
            format!("ns.{0}.{0}.{0}.", "y".repeat(60)).parse().unwrap(),
            format!("mail.{0}.{0}.{0}.", "z".repeat(60))
                .parse()
                .unwrap(),
            1,
            60,
            60,
            3600,
            30,
        );
        negative.add_authority(Record::from_rdata(
            "example.".parse().unwrap(),
            60,
            RData::SOA(soa),
        ));
        assert!(negative.to_vec().unwrap().len() > 512);
        // The SOA is not dropped silently.
        assert!(encode(negative).truncated());

        let mut options = question();
        let mut edns = Edns::new();
        edns.set_max_payload(1232).set_dnssec_ok(true);
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0; 600]));
        *options.extensions_mut() = Some(edns);
        let reply = encode(options);
        assert!(reply.extensions().as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(reply.queries().len(), 1);
    }
}
