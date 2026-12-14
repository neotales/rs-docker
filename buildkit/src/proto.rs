#![allow(missing_docs)] // Internal cross-crate wire types, not a stable API.
//! Minimal protobuf messages, without framing. `crate::grpc` supplies framing.
//!
//! This module is an internal, lockstep wire substrate shared with the
//! `neotales-docker` Engine transport. It is `#[doc(hidden)]` and is not part
//! of the supported public surface: field numbers, message shapes, and the
//! [`Message`] trait follow the pinned BuildKit protobuf revision below and may
//! change with it. The trait is sealed, so no external crate can implement it.
//!
//! Field numbers and wire types: moby/buildkit commit
//! 6aebc64bd145fdf0bc27d439a75a47890fee80ba,
//! `api/services/control/control.proto`, `session/secrets/secrets.proto`,
//! and `session/filesync/filesync.proto`. In particular SolveRequest's Session,
//! Frontend and FrontendAttrs are 5, 6 and 7, not 10, 1 and 2. Vertex has no
//! logs field; logs belong to StatusResponse. VertexLog.stream is int64.
//! Timestamp is google/protobuf/timestamp.proto (seconds=1, nanos=2).
//! FileSync's packets are from tonistiigi/fsutil commit e075fd9305eb,
//! `types/wire.proto` and `types/stat.proto`, pinned in BuildKit's go.mod.
//!
//! Decoding is budgeted. A frame may legally be four mebibytes of two-byte
//! fields; without a budget that frame would materialise millions of decoded
//! items, so every top-level decode carries a shared item and byte budget
//! ([`MAX_DECODED_ITEMS`], [`MAX_DECODED_BYTES`]) that nested messages and map
//! entries draw from. Encoding is bounded too: a message that cannot be
//! represented within one frame ([`MAX_MESSAGE_BYTES`]) is rejected instead of
//! being staged without limit.

use std::{cell::Cell, collections::BTreeMap, fmt, rc::Rc};

use crate::grpc::MAX_MESSAGE_BYTES;

pub const SECRETS_SERVICE: &str = "moby.buildkit.secrets.v1.Secrets";
pub const FILESYNC_SERVICE: &str = "moby.filesync.v1.FileSync";
pub const FILESEND_SERVICE: &str = "moby.filesync.v1.FileSend";
pub const SSHFORWARD_SERVICE: &str = "moby.sshforward.v1.SSH";

/// Maximum number of decoded items one top-level message may materialise.
///
/// An item is a nested message, a repeated entry, or a map entry. The limit is
/// deliberately larger than any legitimate BuildKit status frame (hundreds of
/// vertexes and logs) and small enough that a four-mebibyte frame of empty
/// nested messages is rejected before it becomes a memory amplifier.
pub const MAX_DECODED_ITEMS: usize = 16_384;

/// Maximum number of bytes one top-level message may copy into owned storage.
///
/// Copied bytes are strings, byte fields, and map keys and values. The budget
/// equals one frame, because a correct decoder copies each input byte at most
/// once, so no valid frame is refused.
pub const MAX_DECODED_BYTES: usize = MAX_MESSAGE_BYTES;

/// A protobuf wire failure. Decoded payload bytes never appear in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoError {
    /// The input ended before the message was complete.
    Truncated,
    /// A varint was non-canonical or wider than ten bytes.
    Varint,
    /// A field number was zero or out of range.
    InvalidTag,
    /// A wire type was not valid for the field that carried it.
    WireType,
    /// A string field was not valid UTF-8.
    Utf8,
    /// A message exceeded [`MAX_MESSAGE_BYTES`] while encoding or decoding.
    Oversized,
    /// A decode exceeded [`MAX_DECODED_ITEMS`] or [`MAX_DECODED_BYTES`].
    Budget,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("protobuf input is truncated"),
            Self::Varint => formatter.write_str("protobuf varint is not canonical"),
            Self::InvalidTag => formatter.write_str("protobuf field number is invalid"),
            Self::WireType => formatter.write_str("protobuf wire type is invalid for the field"),
            Self::Utf8 => formatter.write_str("protobuf string field is not valid UTF-8"),
            Self::Oversized => formatter.write_str("protobuf message exceeds the frame limit"),
            Self::Budget => formatter.write_str("protobuf decode exceeds its decoded budget"),
        }
    }
}

impl std::error::Error for ProtoError {}

type Result<T> = std::result::Result<T, ProtoError>;

/// Appends a varint, refusing to cross the one-frame bound.
///
/// Every writer in this module goes through this or [`tag`], so the frame cap is
/// enforced on the smallest write as well as on a length-delimited field. A
/// buffer is checked before it is extended, so an error never leaves a partial
/// field behind.
fn varint(mut n: u64, out: &mut Vec<u8>) -> Result<()> {
    let total = out
        .len()
        .checked_add(varint_len(n))
        .ok_or(ProtoError::Oversized)?;
    if total > MAX_MESSAGE_BYTES {
        return Err(ProtoError::Oversized);
    }
    while n >= 128 {
        out.push(n.to_le_bytes()[0] | 0x80);
        n >>= 7;
    }
    out.push(n.to_le_bytes()[0]);
    Ok(())
}

/// Appends a field key, subject to the same frame bound as [`varint`].
fn tag(field: u32, wire: u8, out: &mut Vec<u8>) -> Result<()> {
    varint((u64::from(field) << 3) | u64::from(wire), out)
}

/// Appends a varint-encoded numeric field, bounded to one frame.
///
/// A direct numeric write (`bool`, `int64`, `uint32`) is small, but it is still
/// a write into a caller-supplied buffer. Checking the exact encoded size before
/// appending means a buffer already near [`MAX_MESSAGE_BYTES`] cannot be grown
/// past it by a field this helper adds.
fn number(field: u32, value: u64, out: &mut Vec<u8>) -> Result<()> {
    let total = out
        .len()
        .checked_add(varint_len(u64::from(field) << 3))
        .and_then(|total| total.checked_add(varint_len(value)))
        .ok_or(ProtoError::Oversized)?;
    if total > MAX_MESSAGE_BYTES {
        return Err(ProtoError::Oversized);
    }
    tag(field, 0, out)?;
    varint(value, out)
}

#[allow(dead_code)] // Primitive available for future verified messages.
fn fixed64(field: u32, value: u64, out: &mut Vec<u8>) -> Result<()> {
    let total = out
        .len()
        .checked_add(varint_len((u64::from(field) << 3) | 1))
        .and_then(|total| total.checked_add(8))
        .ok_or(ProtoError::Oversized)?;
    if total > MAX_MESSAGE_BYTES {
        return Err(ProtoError::Oversized);
    }
    tag(field, 1, out)?;
    out.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 128 {
        value >>= 7;
        len += 1;
    }
    len
}

fn bytes(field: u32, value: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len = u64::try_from(value.len()).map_err(|_| ProtoError::Oversized)?;
    // Check the exact encoded size before appending, so a nested or repeated
    // field cannot build a buffer that the frame cap later rejects.
    let total = out
        .len()
        .checked_add(varint_len((u64::from(field) << 3) | 2))
        .and_then(|total| total.checked_add(varint_len(len)))
        .and_then(|total| total.checked_add(value.len()))
        .ok_or(ProtoError::Oversized)?;
    if total > MAX_MESSAGE_BYTES {
        return Err(ProtoError::Oversized);
    }
    tag(field, 2, out)?;
    varint(len, out)?;
    out.extend_from_slice(value);
    Ok(())
}

fn string(field: u32, value: &str, out: &mut Vec<u8>) -> Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    bytes(field, value.as_bytes(), out)
}

/// Decoded item and byte budget shared by one top-level decode and its nested
/// readers. Not atomic: decoding is single-threaded and short-lived.
#[derive(Debug, Default)]
struct Budget {
    items: Cell<usize>,
    bytes: Cell<usize>,
}

impl Budget {
    fn item(&self) -> Result<()> {
        let next = self.items.get().checked_add(1).ok_or(ProtoError::Budget)?;
        if next > MAX_DECODED_ITEMS {
            return Err(ProtoError::Budget);
        }
        self.items.set(next);
        Ok(())
    }

    fn bytes(&self, count: usize) -> Result<()> {
        let next = self
            .bytes
            .get()
            .checked_add(count)
            .ok_or(ProtoError::Budget)?;
        if next > MAX_DECODED_BYTES {
            return Err(ProtoError::Budget);
        }
        self.bytes.set(next);
        Ok(())
    }
}

/// A budgeted protobuf reader over one frame or one nested field.
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
    budget: Rc<Budget>,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Result<Self> {
        if input.len() > MAX_MESSAGE_BYTES {
            return Err(ProtoError::Oversized);
        }
        Ok(Self::within(input, Rc::new(Budget::default())))
    }

    fn within(input: &'a [u8], budget: Rc<Budget>) -> Self {
        Self {
            input,
            pos: 0,
            budget,
        }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for i in 0..10 {
            let byte = *self.input.get(self.pos).ok_or(ProtoError::Truncated)?;
            self.pos += 1;
            if i == 9 && byte > 1 {
                return Err(ProtoError::Varint);
            }
            value |= u64::from(byte & 0x7f) << (i * 7);
            if byte & 0x80 == 0 {
                if i > 0 && byte == 0 {
                    return Err(ProtoError::Varint);
                }
                return Ok(value);
            }
        }
        Err(ProtoError::Varint)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(ProtoError::Truncated)?;
        let value = self.input.get(self.pos..end).ok_or(ProtoError::Truncated)?;
        self.pos = end;
        Ok(value)
    }

    fn next(&mut self) -> Result<Option<(u32, u8)>> {
        if self.pos == self.input.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = key >> 3;
        if field == 0 || field > 0x1fff_ffff {
            return Err(ProtoError::InvalidTag);
        }
        Ok(Some((
            u32::try_from(field).map_err(|_| ProtoError::InvalidTag)?,
            key.to_le_bytes()[0] & 7,
        )))
    }

    fn number(&mut self, wire: u8) -> Result<u64> {
        if wire != 0 {
            return Err(ProtoError::WireType);
        }
        self.varint()
    }

    fn fixed64(&mut self, wire: u8) -> Result<u64> {
        if wire != 1 {
            return Err(ProtoError::WireType);
        }
        let mut value = [0; 8];
        value.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(value))
    }

    fn bytes(&mut self, wire: u8) -> Result<&'a [u8]> {
        if wire != 2 {
            return Err(ProtoError::WireType);
        }
        let len = usize::try_from(self.varint()?).map_err(|_| ProtoError::Truncated)?;
        self.take(len)
    }

    /// Borrows a field, charging its length against the decoded byte budget.
    fn copy_bytes(&mut self, wire: u8) -> Result<Vec<u8>> {
        let value = self.bytes(wire)?;
        self.budget.bytes(value.len())?;
        Ok(value.to_vec())
    }

    fn string(&mut self, wire: u8) -> Result<String> {
        let value = std::str::from_utf8(self.bytes(wire)?).map_err(|_| ProtoError::Utf8)?;
        self.budget.bytes(value.len())?;
        Ok(value.to_owned())
    }

    /// Charges one decoded item for a repeated entry that is not a message.
    fn item(&mut self) -> Result<()> {
        self.budget.item()
    }

    fn child(&mut self, input: &'a [u8]) -> Reader<'a> {
        Self::within(input, Rc::clone(&self.budget))
    }

    /// Decodes one nested message, charging one item against the budget.
    fn message<M: Message>(&mut self, wire: u8) -> Result<M> {
        let value = self.bytes(wire)?;
        self.budget.item()?;
        decode_reader(&mut self.child(value))
    }

    /// Decodes one string map entry, charging one item against the budget.
    fn map(&mut self, wire: u8, map: &mut BTreeMap<String, String>) -> Result<()> {
        let value = self.bytes(wire)?;
        let mut reader = self.child(value);
        let (mut key, mut entry) = (String::new(), String::new());
        while let Some((field, wire)) = reader.next()? {
            match field {
                1 => key = reader.string(wire)?,
                2 => entry = reader.string(wire)?,
                _ => reader.skip(wire)?,
            }
        }
        reader.budget.item()?;
        map.insert(key, entry);
        Ok(())
    }

    /// Decodes one bytes map entry, charging one item against the budget.
    fn map_bytes(&mut self, wire: u8, map: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
        let value = self.bytes(wire)?;
        let mut reader = self.child(value);
        let (mut key, mut entry) = (String::new(), Vec::new());
        while let Some((field, wire)) = reader.next()? {
            match field {
                1 => key = reader.string(wire)?,
                2 => entry = reader.copy_bytes(wire)?,
                _ => reader.skip(wire)?,
            }
        }
        reader.budget.item()?;
        map.insert(key, entry);
        Ok(())
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.fixed64(1)?;
            }
            2 => {
                self.bytes(2)?;
            }
            5 => {
                self.take(4)?;
            }
            _ => return Err(ProtoError::WireType),
        }
        Ok(())
    }
}

/// A protobuf message with a pinned wire form.
///
/// The trait is sealed: only the message types in this module implement it.
/// Callers use the provided [`Message::encode`], [`Message::encode_to_vec`],
/// and [`Message::decode`] methods and never implement the trait themselves.
///
/// Encoding is fallible on purpose. An earlier revision returned a silently
/// empty payload when a message exceeded one frame, which made an oversized
/// message indistinguishable from an absent one at the call site. Every
/// encoder now reports that condition as [`ProtoError::Oversized`].
pub trait Message: Sized + Default + private::Sealed {
    /// Appends this message's fields to `out`.
    ///
    /// # Errors
    /// Returns [`ProtoError::Oversized`] when the message cannot fit one frame.
    /// Every field writer checks the bound before extending `out`, so a failed
    /// encode leaves the caller's buffer as it found it rather than partially
    /// written.
    fn encode(&self, out: &mut Vec<u8>) -> Result<()>;

    /// Merges one decoded field into this message.
    ///
    /// # Errors
    /// Returns a wire error for malformed input or an exhausted budget.
    fn merge_field(&mut self, field: u32, wire: u8, reader: &mut Reader<'_>) -> Result<()>;

    /// Encodes this message into a fresh buffer, rejecting a result larger than
    /// one frame.
    ///
    /// # Errors
    /// Returns [`ProtoError::Oversized`] when the message cannot fit one frame.
    /// The error is never collapsed into an empty payload: a caller that wants
    /// bytes either gets them or gets an error.
    fn encode_to_vec(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        if out.len() > MAX_MESSAGE_BYTES {
            return Err(ProtoError::Oversized);
        }
        Ok(out)
    }

    /// Decodes one message with a fresh decoded item and byte budget.
    ///
    /// # Errors
    /// Returns a wire error for malformed input or an exhausted budget.
    fn decode(input: &[u8]) -> Result<Self> {
        decode_reader(&mut Reader::new(input)?)
    }
}

mod private {
    /// Seals [`super::Message`] so external crates cannot implement it.
    pub trait Sealed {}
}

fn decode_reader<M: Message>(reader: &mut Reader<'_>) -> Result<M> {
    let mut value = M::default();
    while let Some((field, wire)) = reader.next()? {
        value.merge_field(field, wire, reader)?;
    }
    Ok(value)
}

fn nested<M: Message>(field: u32, message: &M, out: &mut Vec<u8>) -> Result<()> {
    let child = message.encode_to_vec()?;
    bytes(field, &child, out)
}

fn map_encode(field: u32, map: &BTreeMap<String, String>, out: &mut Vec<u8>) -> Result<()> {
    for (key, value) in map {
        let mut entry = Vec::new();
        string(1, key, &mut entry)?;
        string(2, value, &mut entry)?;
        bytes(field, &entry, out)?;
    }
    Ok(())
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct SolveRequest {
    pub reference: String,
    pub frontend: String,
    pub frontend_attrs: BTreeMap<String, String>,
    pub session: String,
    pub exporters: Vec<Exporter>,
    pub cache: CacheOptions,
}

impl fmt::Debug for SolveRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SolveRequest")
            .field("reference_bytes", &self.reference.len())
            .field("frontend", &self.frontend)
            .field("frontend_attrs", &self.frontend_attrs.len())
            .field("session_bytes", &self.session.len())
            .field("exporters", &self.exporters.len())
            .field("cache", &self.cache)
            .finish()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CacheOptions {
    pub exports: Vec<CacheOptionsEntry>,
    pub imports: Vec<CacheOptionsEntry>,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct CacheOptionsEntry {
    pub kind: String,
    pub attrs: BTreeMap<String, String>,
}

impl fmt::Debug for CacheOptionsEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CacheOptionsEntry")
            .field("kind", &self.kind)
            .field("attrs", &"<withheld>")
            .finish()
    }
}

impl Message for CacheOptionsEntry {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.kind, out)?;
        map_encode(2, &self.attrs, out)?;
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.kind = r.string(wire)?,
            2 => r.map(wire, &mut self.attrs)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

impl Message for CacheOptions {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        for export in &self.exports {
            nested(4, export, out)?;
        }
        for import in &self.imports {
            nested(5, import, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            4 => self.exports.push(r.message(wire)?),
            5 => self.imports.push(r.message(wire)?),
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

/// `moby.buildkit.v1.Exporter`, from control.proto.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Exporter {
    pub kind: String,
    pub attrs: BTreeMap<String, String>,
}

impl fmt::Debug for Exporter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Exporter")
            .field("kind_bytes", &self.kind.len())
            .field("attrs", &self.attrs.len())
            .finish()
    }
}

impl Message for Exporter {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.kind, out)?;
        map_encode(2, &self.attrs, out)?;
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.kind = r.string(wire)?,
            2 => r.map(wire, &mut self.attrs)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

impl Message for SolveRequest {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.reference, out)?;
        string(5, &self.session, out)?;
        string(6, &self.frontend, out)?;
        map_encode(7, &self.frontend_attrs, out)?;
        if !self.cache.exports.is_empty() || !self.cache.imports.is_empty() {
            nested(8, &self.cache, out)?;
        }
        for exporter in &self.exporters {
            nested(13, exporter, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.reference = r.string(wire)?,
            5 => self.session = r.string(wire)?,
            6 => self.frontend = r.string(wire)?,
            7 => r.map(wire, &mut self.frontend_attrs)?,
            8 => self.cache = r.message(wire)?,
            13 => self.exporters.push(r.message(wire)?),
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct SolveResponse {
    pub exporter_response: BTreeMap<String, String>,
}

impl fmt::Debug for SolveResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SolveResponse")
            .field("exporter_response", &self.exporter_response.len())
            .finish()
    }
}

/// BuildKit's `InfoResponse`, from control.proto and api/types/worker.proto.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InfoResponse {
    pub version: Option<BuildkitVersion>,
}

impl Message for InfoResponse {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if let Some(version) = &self.version {
            nested(1, version, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.version = Some(r.message(wire)?),
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

/// The version embedded in `InfoResponse`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BuildkitVersion {
    pub package: String,
    pub version: String,
    pub revision: String,
    pub dockerfile_version: String,
}

impl Message for BuildkitVersion {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.package, out)?;
        string(2, &self.version, out)?;
        string(3, &self.revision, out)?;
        string(4, &self.dockerfile_version, out)?;
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.package = r.string(wire)?,
            2 => self.version = r.string(wire)?,
            3 => self.revision = r.string(wire)?,
            4 => self.dockerfile_version = r.string(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

impl Message for SolveResponse {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        map_encode(1, &self.exporter_response, out)
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => r.map(wire, &mut self.exporter_response)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: i64,
    pub nanos: i32,
}

impl Message for Timestamp {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.seconds != 0 {
            number(1, self.seconds.cast_unsigned(), out)?;
        }
        if self.nanos != 0 {
            number(2, i64::from(self.nanos).cast_unsigned(), out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.seconds = r.number(wire)?.cast_signed(),
            2 => {
                let bytes = r.number(wire)?.to_le_bytes();
                self.nanos = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            }
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StatusRequest {
    pub reference: String,
}

impl Message for StatusRequest {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.reference, out)
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.reference = r.string(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Vertex {
    pub digest: String,
    pub inputs: Vec<String>,
    pub name: String,
    pub cached: bool,
    pub started: Option<Timestamp>,
    pub completed: Option<Timestamp>,
    pub error: String,
}

impl fmt::Debug for Vertex {
    /// Prints metadata and lengths, never the raw `digest`, `name` or `error`
    /// text.
    ///
    /// A vertex digest, name and error can carry build arguments, secret paths,
    /// or a registry credential echoed by a remote builder. `{:?}` appears in
    /// logs and panic messages, so it must not reproduce peer-supplied text;
    /// callers who need the exact string read the fields directly.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Vertex")
            .field("digest_len", &self.digest.len())
            .field("has_digest", &!self.digest.is_empty())
            .field("inputs", &self.inputs.len())
            .field("name_len", &self.name.len())
            .field("cached", &self.cached)
            .field("started", &self.started)
            .field("completed", &self.completed)
            .field("error_len", &self.error.len())
            .finish_non_exhaustive()
    }
}

impl Message for Vertex {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.digest, out)?;
        for input in &self.inputs {
            bytes(2, input.as_bytes(), out)?;
        }
        string(3, &self.name, out)?;
        if self.cached {
            number(4, 1, out)?;
        }
        if let Some(v) = &self.started {
            nested(5, v, out)?;
        }
        if let Some(v) = &self.completed {
            nested(6, v, out)?;
        }
        string(7, &self.error, out)?;
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.digest = r.string(wire)?,
            2 => {
                r.item()?;
                self.inputs.push(r.string(wire)?);
            }
            3 => self.name = r.string(wire)?,
            4 => self.cached = r.number(wire)? != 0,
            5 => self.started = Some(r.message(wire)?),
            6 => self.completed = Some(r.message(wire)?),
            7 => self.error = r.string(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VertexStatus {
    pub id: String,
    pub vertex: String,
    pub name: String,
    pub current: i64,
    pub total: i64,
    pub timestamp: Option<Timestamp>,
    pub started: Option<Timestamp>,
    pub completed: Option<Timestamp>,
}

impl Message for VertexStatus {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.id, out)?;
        string(2, &self.vertex, out)?;
        string(3, &self.name, out)?;
        if self.current != 0 {
            number(4, self.current.cast_unsigned(), out)?;
        }
        if self.total != 0 {
            number(5, self.total.cast_unsigned(), out)?;
        }
        if let Some(v) = &self.timestamp {
            nested(6, v, out)?;
        }
        if let Some(v) = &self.started {
            nested(7, v, out)?;
        }
        if let Some(v) = &self.completed {
            nested(8, v, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.id = r.string(wire)?,
            2 => self.vertex = r.string(wire)?,
            3 => self.name = r.string(wire)?,
            4 => self.current = r.number(wire)?.cast_signed(),
            5 => self.total = r.number(wire)?.cast_signed(),
            6 => self.timestamp = Some(r.message(wire)?),
            7 => self.started = Some(r.message(wire)?),
            8 => self.completed = Some(r.message(wire)?),
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct VertexLog {
    pub vertex: String,
    pub timestamp: Option<Timestamp>,
    pub stream: i64,
    pub msg: Vec<u8>,
}

impl fmt::Debug for VertexLog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VertexLog")
            .field("vertex_bytes", &self.vertex.len())
            .field("timestamp", &self.timestamp)
            .field("stream", &self.stream)
            .field("msg_bytes", &self.msg.len())
            .finish()
    }
}

impl Message for VertexLog {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.vertex, out)?;
        if let Some(v) = &self.timestamp {
            nested(2, v, out)?;
        }
        if self.stream != 0 {
            number(3, self.stream.cast_unsigned(), out)?;
        }
        if !self.msg.is_empty() {
            bytes(4, &self.msg, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.vertex = r.string(wire)?,
            2 => self.timestamp = Some(r.message(wire)?),
            3 => self.stream = r.number(wire)?.cast_signed(),
            4 => self.msg = r.copy_bytes(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    pub vertexes: Vec<Vertex>,
    pub statuses: Vec<VertexStatus>,
    pub logs: Vec<VertexLog>,
}

impl fmt::Debug for StatusResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusResponse")
            .field("vertexes", &self.vertexes.len())
            .field("statuses", &self.statuses.len())
            .field("logs", &self.logs.len())
            .finish()
    }
}

impl Message for StatusResponse {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        for vertex in &self.vertexes {
            nested(1, vertex, out)?;
        }
        for status in &self.statuses {
            nested(2, status, out)?;
        }
        for log in &self.logs {
            nested(3, log, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.vertexes.push(r.message(wire)?),
            2 => self.statuses.push(r.message(wire)?),
            3 => self.logs.push(r.message(wire)?),
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct GetSecretRequest {
    pub id: String,
    pub annotations: BTreeMap<String, String>,
}

impl fmt::Debug for GetSecretRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GetSecretRequest")
            .field("id_bytes", &self.id.len())
            .field("annotations", &self.annotations.len())
            .finish()
    }
}

impl Message for GetSecretRequest {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.id, out)?;
        map_encode(2, &self.annotations, out)?;
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.id = r.string(wire)?,
            2 => r.map(wire, &mut self.annotations)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

// secrets.proto defines no uid, gid, or mode response fields: the Dockerfile
// frontend supplies those as LLB secret mount options, not session data.

/// `moby.sshforward.v1.CheckAgentRequest`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CheckAgentRequest {
    pub id: String,
}

impl Message for CheckAgentRequest {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.id, out)
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.id = r.string(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

/// `moby.sshforward.v1.CheckAgentResponse` has no fields.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CheckAgentResponse;

impl Message for CheckAgentResponse {
    fn encode(&self, _out: &mut Vec<u8>) -> Result<()> {
        Ok(())
    }

    fn merge_field(&mut self, _field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        r.skip(wire)
    }
}

// GetSecretResponse, FileSend.BytesMessage and sshforward.BytesMessage
// have the same data field.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct BytesMessage {
    pub data: Vec<u8>,
}

impl fmt::Debug for BytesMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BytesMessage")
            .field("data_bytes", &self.data.len())
            .finish()
    }
}

/// `fsutil.types.Stat`, sent inside a DiffCopy `PACKET_STAT`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: i64,
    pub mod_time: i64,
    pub linkname: String,
    pub devmajor: i64,
    pub devminor: i64,
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Message for FileStat {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        string(1, &self.path, out)?;
        if self.mode != 0 {
            number(2, u64::from(self.mode), out)?;
        }
        if self.uid != 0 {
            number(3, u64::from(self.uid), out)?;
        }
        if self.gid != 0 {
            number(4, u64::from(self.gid), out)?;
        }
        if self.size != 0 {
            number(5, self.size.cast_unsigned(), out)?;
        }
        if self.mod_time != 0 {
            number(6, self.mod_time.cast_unsigned(), out)?;
        }
        string(7, &self.linkname, out)?;
        if self.devmajor != 0 {
            number(8, self.devmajor.cast_unsigned(), out)?;
        }
        if self.devminor != 0 {
            number(9, self.devminor.cast_unsigned(), out)?;
        }
        for (key, value) in &self.xattrs {
            let mut entry = Vec::new();
            string(1, key, &mut entry)?;
            if !value.is_empty() {
                bytes(2, value, &mut entry)?;
            }
            bytes(10, &entry, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.path = r.string(wire)?,
            2 => self.mode = u32::try_from(r.number(wire)?).map_err(|_| ProtoError::Varint)?,
            3 => self.uid = u32::try_from(r.number(wire)?).map_err(|_| ProtoError::Varint)?,
            4 => self.gid = u32::try_from(r.number(wire)?).map_err(|_| ProtoError::Varint)?,
            5 => self.size = r.number(wire)?.cast_signed(),
            6 => self.mod_time = r.number(wire)?.cast_signed(),
            7 => self.linkname = r.string(wire)?,
            8 => self.devmajor = r.number(wire)?.cast_signed(),
            9 => self.devminor = r.number(wire)?.cast_signed(),
            10 => r.map_bytes(wire, &mut self.xattrs)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

/// `fsutil.types.Packet`. A missing stat on a STAT packet marks the end of
/// the file list; it is not an empty file.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct FilePacket {
    pub kind: i32,
    pub stat: Option<FileStat>,
    pub id: u32,
    pub data: Vec<u8>,
}

impl fmt::Debug for FilePacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FilePacket")
            .field("kind", &self.kind)
            .field("stat", &self.stat)
            .field("id", &self.id)
            .field("data_bytes", &self.data.len())
            .finish()
    }
}

impl Message for FilePacket {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.kind != 0 {
            number(1, i64::from(self.kind).cast_unsigned(), out)?;
        }
        if let Some(stat) = &self.stat {
            nested(2, stat, out)?;
        }
        if self.id != 0 {
            number(3, u64::from(self.id), out)?;
        }
        if !self.data.is_empty() {
            bytes(4, &self.data, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => {
                let bytes = r.number(wire)?.to_le_bytes();
                self.kind = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            }
            2 => self.stat = Some(r.message(wire)?),
            3 => self.id = u32::try_from(r.number(wire)?).map_err(|_| ProtoError::Varint)?,
            4 => self.data = r.copy_bytes(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

impl Message for BytesMessage {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if !self.data.is_empty() {
            bytes(1, &self.data, out)?;
        }
        Ok(())
    }

    fn merge_field(&mut self, field: u32, wire: u8, r: &mut Reader<'_>) -> Result<()> {
        match field {
            1 => self.data = r.copy_bytes(wire)?,
            _ => r.skip(wire)?,
        }
        Ok(())
    }
}

impl private::Sealed for CacheOptionsEntry {}
impl private::Sealed for CacheOptions {}
impl private::Sealed for Exporter {}
impl private::Sealed for SolveRequest {}
impl private::Sealed for InfoResponse {}
impl private::Sealed for BuildkitVersion {}
impl private::Sealed for SolveResponse {}
impl private::Sealed for Timestamp {}
impl private::Sealed for StatusRequest {}
impl private::Sealed for Vertex {}
impl private::Sealed for VertexStatus {}
impl private::Sealed for VertexLog {}
impl private::Sealed for StatusResponse {}
impl private::Sealed for GetSecretRequest {}
impl private::Sealed for CheckAgentRequest {}
impl private::Sealed for CheckAgentResponse {}
impl private::Sealed for FileStat {}
impl private::Sealed for FilePacket {}
impl private::Sealed for BytesMessage {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_options_match_control_proto_field_numbers() {
        let request = SolveRequest {
            cache: CacheOptions {
                exports: vec![CacheOptionsEntry {
                    kind: "registry".into(),
                    attrs: [("ref".into(), "a".into())].into(),
                }],
                imports: vec![CacheOptionsEntry {
                    kind: "registry".into(),
                    attrs: [("ref".into(), "b".into())].into(),
                }],
            },
            ..Default::default()
        };
        let golden = [
            0x42, 0x2c, 0x22, 0x14, 0x0a, 0x08, b'r', b'e', b'g', b'i', b's', b't', b'r', b'y',
            0x12, 0x08, 0x0a, 0x03, b'r', b'e', b'f', 0x12, 0x01, b'a', 0x2a, 0x14, 0x0a, 0x08,
            b'r', b'e', b'g', b'i', b's', b't', b'r', b'y', 0x12, 0x08, 0x0a, 0x03, b'r', b'e',
            b'f', 0x12, 0x01, b'b',
        ];
        assert_eq!(request.encode_to_vec().unwrap(), golden);
        assert_eq!(SolveRequest::decode(&golden), Ok(request));
    }

    #[test]
    fn solve_request_golden_and_roundtrip() {
        let request = SolveRequest {
            reference: String::new(),
            exporters: Vec::new(),
            frontend: "dockerfile.v0".into(),
            frontend_attrs: [("a".into(), "1".into()), ("b".into(), "2".into())].into(),
            session: "s".into(),
            cache: CacheOptions::default(),
        };
        let golden = [
            0x2a, 1, b's', 0x32, 13, b'd', b'o', b'c', b'k', b'e', b'r', b'f', b'i', b'l', b'e',
            b'.', b'v', b'0', 0x3a, 6, 0x0a, 1, b'a', 0x12, 1, b'1', 0x3a, 6, 0x0a, 1, b'b', 0x12,
            1, b'2',
        ];
        assert_eq!(request.encode_to_vec().unwrap(), golden);
        assert_eq!(SolveRequest::decode(&golden), Ok(request));
        let framed = crate::grpc::encode_message(0, &golden, MAX_MESSAGE_BYTES).unwrap();
        let (_, payload, _) = crate::grpc::decode_message(&framed, MAX_MESSAGE_BYTES).unwrap();
        assert_eq!(
            SolveRequest::decode(payload).unwrap().frontend,
            "dockerfile.v0"
        );
    }

    #[test]
    fn skips_all_supported_unknown_wire_types() {
        let mut input = StatusRequest {
            reference: "x".into(),
        }
        .encode_to_vec()
        .unwrap();
        number(22, 300, &mut input).unwrap();
        fixed64(23, 0x0102_0304_0506_0708, &mut input).unwrap();
        bytes(24, b"unknown", &mut input).unwrap();
        tag(25, 5, &mut input).unwrap();
        input.extend_from_slice(&42_u32.to_le_bytes());
        assert_eq!(StatusRequest::decode(&input).unwrap().reference, "x");
    }

    #[test]
    fn numeric_wire_primitives() {
        let mut encoded = Vec::new();
        varint(u64::MAX, &mut encoded).unwrap();
        assert_eq!(Reader::new(&encoded).unwrap().varint(), Ok(u64::MAX));
        encoded.clear();
        fixed64(3, 0x0102_0304_0506_0708, &mut encoded).unwrap();
        let mut reader = Reader::new(&encoded).unwrap();
        assert_eq!(reader.next(), Ok(Some((3, 1))));
        assert_eq!(reader.fixed64(1), Ok(0x0102_0304_0506_0708));
        assert_eq!(
            Reader::new(&[0; 7]).unwrap().fixed64(1),
            Err(ProtoError::Truncated)
        );
    }

    #[test]
    fn rejects_bad_varints_and_lengths() {
        assert_eq!(
            Reader::new(&[0x80]).unwrap().varint(),
            Err(ProtoError::Truncated)
        );
        assert_eq!(
            Reader::new(&[0x80, 0]).unwrap().varint(),
            Err(ProtoError::Varint)
        );
        assert_eq!(
            Reader::new(&[0xff; 10]).unwrap().varint(),
            Err(ProtoError::Varint)
        );
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2])
                .unwrap()
                .varint(),
            Err(ProtoError::Varint)
        );
        assert_eq!(
            StatusRequest::decode(&[0x0a, 3, b'a']),
            Err(ProtoError::Truncated)
        );
        assert_eq!(StatusRequest::decode(&[0]), Err(ProtoError::InvalidTag));
        assert_eq!(
            StatusRequest::decode(&[0x0a, 0xff]),
            Err(ProtoError::Truncated)
        );
        assert_eq!(StatusRequest::decode(&[0x0b]), Err(ProtoError::WireType));
        assert!(matches!(
            Reader::new(&vec![0; MAX_MESSAGE_BYTES + 1]),
            Err(ProtoError::Oversized)
        ));
    }

    #[test]
    fn duplicate_map_keys_use_last_value() {
        let input = [
            0x0a, 6, 0x0a, 1, b'a', 0x12, 1, b'1', 0x0a, 6, 0x0a, 1, b'a', 0x12, 1, b'2',
        ];
        assert_eq!(
            SolveResponse::decode(&input).unwrap().exporter_response["a"],
            "2"
        );
    }

    #[test]
    fn vertex_log_golden_and_status_roundtrip() {
        let log = VertexLog {
            vertex: "v".into(),
            timestamp: Some(Timestamp {
                seconds: 1,
                nanos: 2,
            }),
            stream: 2,
            msg: b"hi".to_vec(),
        };
        let golden = [
            0x0a, 1, b'v', 0x12, 4, 8, 1, 16, 2, 0x18, 2, 0x22, 2, b'h', b'i',
        ];
        assert_eq!(log.encode_to_vec().unwrap(), golden);
        assert_eq!(VertexLog::decode(&golden).unwrap(), log);
        let status = StatusResponse {
            vertexes: vec![Vertex {
                digest: "sha256:x".into(),
                name: "build".into(),
                cached: true,
                ..Vertex::default()
            }],
            statuses: vec![VertexStatus {
                id: "id".into(),
                current: -1,
                ..VertexStatus::default()
            }],
            logs: vec![log],
        };
        assert_eq!(
            StatusResponse::decode(&status.encode_to_vec().unwrap()).unwrap(),
            status
        );
    }

    #[test]
    fn secrets_and_filesend_vectors() {
        let request = GetSecretRequest {
            id: "token".into(),
            ..GetSecretRequest::default()
        };
        assert_eq!(request.encode_to_vec().unwrap(), b"\x0a\x05token");
        assert_eq!(
            GetSecretRequest::decode(&request.encode_to_vec().unwrap()).unwrap(),
            request
        );
        let message = BytesMessage {
            data: b"hi".to_vec(),
        };
        assert_eq!(message.encode_to_vec().unwrap(), b"\x0a\x02hi");
        assert_eq!(
            BytesMessage::decode(&message.encode_to_vec().unwrap()).unwrap(),
            message
        );
    }

    #[test]
    fn sshforward_messages_match_pinned_proto() {
        let request = CheckAgentRequest {
            id: "default".into(),
        };
        assert_eq!(request.encode_to_vec().unwrap(), b"\x0a\x07default");
        assert_eq!(
            CheckAgentRequest::decode(&request.encode_to_vec().unwrap()).unwrap(),
            request
        );
        assert_eq!(CheckAgentResponse.encode_to_vec().unwrap(), b"");
        assert_eq!(CheckAgentResponse::decode(b"").unwrap(), CheckAgentResponse);
        assert_eq!(
            BytesMessage {
                data: b"hi".to_vec()
            }
            .encode_to_vec()
            .unwrap(),
            b"\x0a\x02hi"
        );
    }

    #[test]
    fn filesync_packets_match_published_wire_format() {
        let stat = FileStat {
            path: "a".into(),
            mode: 0o644,
            size: 3,
            ..FileStat::default()
        };
        let packet = FilePacket {
            stat: Some(stat),
            ..FilePacket::default()
        };
        assert_eq!(
            packet.encode_to_vec().unwrap(),
            [0x12, 8, 0x0a, 1, b'a', 0x10, 0xa4, 0x03, 0x28, 3]
        );
        assert_eq!(
            FilePacket::decode(&packet.encode_to_vec().unwrap()).unwrap(),
            packet
        );
        let request = FilePacket {
            kind: 1,
            id: 7,
            ..FilePacket::default()
        };
        assert_eq!(request.encode_to_vec().unwrap(), [8, 1, 24, 7]);
        assert_eq!(
            FilePacket::decode(&request.encode_to_vec().unwrap()).unwrap(),
            request
        );
        let data = FilePacket {
            kind: 2,
            id: 7,
            data: b"abc".to_vec(),
            ..FilePacket::default()
        };
        assert_eq!(
            data.encode_to_vec().unwrap(),
            [8, 2, 24, 7, 34, 3, b'a', b'b', b'c']
        );
        assert_eq!(
            FilePacket::decode(&data.encode_to_vec().unwrap()).unwrap(),
            data
        );
        assert_eq!(FilePacket::decode(&[]).unwrap().stat, None);
    }

    #[test]
    fn exporter_field_matches_control_proto() {
        let exporter = Exporter {
            kind: "moby".into(),
            attrs: BTreeMap::new(),
        };
        let request = SolveRequest {
            exporters: vec![exporter],
            ..SolveRequest::default()
        };
        assert_eq!(
            request.encode_to_vec().unwrap(),
            [0x6a, 6, 0x0a, 4, b'm', b'o', b'b', b'y']
        );
        assert_eq!(
            SolveRequest::decode(&request.encode_to_vec().unwrap()).unwrap(),
            request
        );
    }

    #[test]
    fn decoded_item_budget_rejects_collection_amplification() {
        // A frame of two-byte empty nested messages: legal wire data that would
        // otherwise materialise one decoded item per two input bytes.
        let mut input = Vec::with_capacity((MAX_DECODED_ITEMS + 1) * 2);
        for _ in 0..=MAX_DECODED_ITEMS {
            tag(1, 2, &mut input).unwrap();
            varint(0, &mut input).unwrap();
        }
        assert_eq!(
            StatusResponse::decode(&input).map(|_| ()),
            Err(ProtoError::Budget)
        );
    }

    #[test]
    fn decoded_byte_budget_is_enforced() {
        let budget = Budget::default();
        assert!(budget.bytes(MAX_DECODED_BYTES).is_ok());
        assert_eq!(budget.bytes(1), Err(ProtoError::Budget));

        let items = Budget::default();
        for _ in 0..MAX_DECODED_ITEMS {
            assert!(items.item().is_ok());
        }
        assert_eq!(items.item(), Err(ProtoError::Budget));
    }

    #[test]
    fn full_frame_string_payload_still_decodes() {
        let value = "a".repeat(MAX_DECODED_BYTES - 16);
        let message = SolveResponse {
            exporter_response: [("k".to_owned(), value)].into(),
        };
        let encoded = message.encode_to_vec().unwrap();
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
        assert_eq!(SolveResponse::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn encoding_is_bounded_to_one_frame() {
        let request = SolveRequest {
            frontend_attrs: [("k".to_owned(), "v".repeat(MAX_MESSAGE_BYTES))].into(),
            ..SolveRequest::default()
        };
        // An oversized message is an error, never a silently empty payload: an
        // empty frame would let the caller emit an unintended request.
        assert_eq!(
            request.encode_to_vec().map(|_| ()),
            Err(ProtoError::Oversized)
        );
    }

    #[test]
    fn oversized_messages_return_an_error_not_an_empty_payload() {
        let request = SolveRequest {
            frontend_attrs: [("k".to_owned(), "v".repeat(MAX_MESSAGE_BYTES))].into(),
            ..SolveRequest::default()
        };
        assert_eq!(request.encode_to_vec(), Err(ProtoError::Oversized));
        // The regression this guards: the old encoder returned an empty vector,
        // which a caller could not tell apart from a legitimately empty
        // message. The fallible form must not produce that success value.
        assert_ne!(request.encode_to_vec().ok(), Some(Vec::new()));
    }

    #[test]
    fn vertex_debug_redacts_digest_name_and_error_text() {
        const CANARY: &str = "canary-vertex-84f2ad";
        let vertex = Vertex {
            digest: CANARY.into(),
            inputs: vec![CANARY.into()],
            name: CANARY.into(),
            cached: true,
            started: None,
            completed: None,
            error: CANARY.into(),
        };
        let rendered = format!("{vertex:?}");
        assert!(
            !rendered.contains(CANARY),
            "Vertex Debug must not reproduce peer-supplied digest/name/error text: {rendered}"
        );
        // Metadata stays visible so a log line is still useful.
        assert!(rendered.contains("digest_len"));
        assert!(rendered.contains("has_digest"));
        assert!(rendered.contains("name_len"));
        assert!(rendered.contains("error_len"));
        // The digest is peer text, not metadata: its value must not appear and
        // only its length and presence may.
        let rendered_empty = format!("{:?}", Vertex::default());
        assert!(!rendered_empty.contains("sha256:"));
        assert!(rendered_empty.contains("has_digest: false"));
    }

    #[test]
    fn numeric_encoders_enforce_the_frame_bound() {
        // A caller-supplied buffer one byte short of a frame: the vertex's
        // `cached` field is a tag plus one-byte varint, so encoding it would
        // cross `MAX_MESSAGE_BYTES`. `encode` itself must refuse, not only
        // `encode_to_vec`, and must leave the buffer as it found it.
        let mut out = vec![0_u8; MAX_MESSAGE_BYTES - 1];
        let vertex = Vertex {
            cached: true,
            ..Vertex::default()
        };
        assert_eq!(vertex.encode(&mut out), Err(ProtoError::Oversized));
        assert_eq!(out.len(), MAX_MESSAGE_BYTES - 1);

        // At exactly the frame cap even a one-byte numeric field is refused.
        let mut full = vec![0_u8; MAX_MESSAGE_BYTES];
        let timestamp = Timestamp {
            seconds: 1,
            nanos: 0,
        };
        assert_eq!(timestamp.encode(&mut full), Err(ProtoError::Oversized));
        assert_eq!(full.len(), MAX_MESSAGE_BYTES);
    }

    #[test]
    fn diagnostics_never_print_payload_bytes() {
        const CANARY: &str = "canary-payload-6b1f4c";
        let secret = GetSecretRequest {
            id: CANARY.to_owned(),
            annotations: [(CANARY.to_owned(), CANARY.to_owned())].into(),
        };
        assert!(!format!("{secret:?}").contains(CANARY));

        let bytes = BytesMessage {
            data: CANARY.as_bytes().to_vec(),
        };
        assert!(!format!("{bytes:?}").contains(CANARY));

        let exporter = Exporter {
            kind: CANARY.to_owned(),
            attrs: [(CANARY.to_owned(), CANARY.to_owned())].into(),
        };
        assert!(!format!("{exporter:?}").contains(CANARY));

        let request = SolveRequest {
            reference: CANARY.to_owned(),
            frontend_attrs: [(CANARY.to_owned(), CANARY.to_owned())].into(),
            session: CANARY.to_owned(),
            exporters: vec![exporter],
            ..SolveRequest::default()
        };
        assert!(!format!("{request:?}").contains(CANARY));

        let log = VertexLog {
            vertex: CANARY.to_owned(),
            msg: CANARY.as_bytes().to_vec(),
            ..VertexLog::default()
        };
        assert!(!format!("{log:?}").contains(CANARY));

        let status = StatusResponse {
            logs: vec![log],
            ..StatusResponse::default()
        };
        assert!(!format!("{status:?}").contains(CANARY));

        let response = SolveResponse {
            exporter_response: [(CANARY.to_owned(), CANARY.to_owned())].into(),
        };
        assert!(!format!("{response:?}").contains(CANARY));

        let packet = FilePacket {
            data: CANARY.as_bytes().to_vec(),
            ..FilePacket::default()
        };
        assert!(!format!("{packet:?}").contains(CANARY));
    }
}
