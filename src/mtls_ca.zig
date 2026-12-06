//! Short-lived Ed25519 X.509 v3 mTLS certificate issuance, DER verification,
//! one-time enrollment token hashing, replay protection, protocol negotiation,
//! and node heartbeat/inventory coordination (#50).
//!
//! Complements `src/fleet_nodes.zig` (PostgreSQL persistence) with the pure-Zig
//! X.509 certificate authority and in-memory lifecycle primitives so enrollment,
//! overlapping mTLS rotation, revocation, and inventory liveness are executable
//! and verified in `zig build test` without requiring an external database or CA.

const std = @import("std");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Short-lived certificate bounds (60 seconds to 30 days).
pub const min_cert_lifetime_seconds: u64 = 60;
pub const max_cert_lifetime_seconds: u64 = 30 * 24 * 60 * 60;
pub const max_node_id_len: usize = 128;
pub const max_der_cert_bytes: usize = 4096;
pub const fingerprint_hex_len: usize = 64;

pub const ProtocolVersion = struct {
    pub const minimum: u16 = 1;
    pub const current: u16 = 1;

    pub fn negotiate(node_version: u16) error{UnsupportedProtocolVersion}!u16 {
        if (node_version < minimum) return error.UnsupportedProtocolVersion;
        return @min(node_version, current);
    }
};

pub const Capabilities = packed struct(u32) {
    crs_4: bool = true,
    hot_reload: bool = true,
    zstd_events: bool = true,
    guardian_inspect_file: bool = false,
    _reserved: u28 = 0,
};

pub const NodeHealth = enum {
    healthy,
    stale,
    retired,
};

pub const IssuedCertificate = struct {
    serial: u64,
    not_before: i64,
    not_after: i64,
    fingerprint: [fingerprint_hex_len]u8,
    der: []u8,

    pub fn deinit(self: *IssuedCertificate, allocator: std.mem.Allocator) void {
        allocator.free(self.der);
        self.* = undefined;
    }
};

pub const VerifiedCertificate = struct {
    serial: u64,
    not_before: i64,
    not_after: i64,
    fingerprint: [fingerprint_hex_len]u8,
    subject_node_id: []const u8,
    subject_public_key: [32]u8,
};

pub const CaError = std.mem.Allocator.Error || error{
    InvalidLifetime,
    InvalidNodeId,
    MalformedCertificate,
    BadSignature,
    CertificateNotYetValid,
    CertificateExpired,
    InvalidSerial,
};

/// DER-encoded AlgorithmIdentifier for Ed25519: SEQUENCE { OID 1.3.101.112 }
const ed25519_alg_id = [_]u8{ 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };

/// Minimal pure-Zig Ed25519 X.509 v3 Certificate Authority for short-lived node mTLS.
pub const FleetCa = struct {
    key_pair: Ed25519.KeyPair,
    issuer_cn: []const u8 = "zig-waf-fleet-ca",

    pub fn fromSeed(seed: [32]u8) !FleetCa {
        return .{
            .key_pair = try Ed25519.KeyPair.generateDeterministic(seed),
        };
    }

    pub fn publicKeyBytes(self: *const FleetCa) [32]u8 {
        return self.key_pair.public_key.bytes;
    }

    /// Issue a signed X.509 v3 DER certificate binding `node_id` to `subject_public_key`.
    pub fn issueNodeCertificate(
        self: *const FleetCa,
        allocator: std.mem.Allocator,
        node_id: []const u8,
        subject_public_key: [32]u8,
        serial: u64,
        not_before_unix: i64,
        lifetime_seconds: u64,
    ) CaError!IssuedCertificate {
        if (node_id.len == 0 or node_id.len > max_node_id_len) return error.InvalidNodeId;
        for (node_id) |ch| {
            if (ch < 0x20 or ch == 0x7f) return error.InvalidNodeId;
        }
        if (serial == 0) return error.InvalidSerial;
        if (lifetime_seconds < min_cert_lifetime_seconds or lifetime_seconds > max_cert_lifetime_seconds) {
            return error.InvalidLifetime;
        }

        const not_after_unix: i64 = not_before_unix + @as(i64, @intCast(lifetime_seconds));
        const tbs = try encodeTbsCertificate(
            allocator,
            serial,
            self.issuer_cn,
            node_id,
            not_before_unix,
            not_after_unix,
            subject_public_key,
        );
        defer allocator.free(tbs);

        const sig = self.key_pair.sign(tbs, null) catch return error.BadSignature;
        const sig_bytes = sig.toBytes();

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, tbs);
        try body.appendSlice(allocator, &ed25519_alg_id);
        // BIT STRING: tag 0x03, len 65 (1 unused-bits byte 0x00 + 64 sig bytes)
        try appendTagLen(&body, allocator, 0x03, 1 + sig_bytes.len);
        try body.append(allocator, 0x00);
        try body.appendSlice(allocator, &sig_bytes);

        var der_list: std.ArrayList(u8) = .empty;
        errdefer der_list.deinit(allocator);
        try appendTagLen(&der_list, allocator, 0x30, body.items.len);
        try der_list.appendSlice(allocator, body.items);

        const der = try der_list.toOwnedSlice(allocator);
        return .{
            .serial = serial,
            .not_before = not_before_unix,
            .not_after = not_after_unix,
            .fingerprint = derFingerprintHex(der),
            .der = der,
        };
    }

    /// Verify a DER X.509 v3 certificate issued by this CA at `now_unix`.
    pub fn verifyNodeCertificate(
        self: *const FleetCa,
        der: []const u8,
        now_unix: i64,
    ) CaError!VerifiedCertificate {
        if (der.len == 0 or der.len > max_der_cert_bytes) return error.MalformedCertificate;

        var outer = DerReader{ .bytes = der };
        const cert_seq = outer.readTlv(0x30) orelse return error.MalformedCertificate;
        if (outer.pos != der.len) return error.MalformedCertificate;

        var cert = DerReader{ .bytes = cert_seq };
        const tbs_start = cert.pos;
        const tbs_body = cert.readTlv(0x30) orelse return error.MalformedCertificate;
        const tbs_raw = cert_seq[tbs_start..cert.pos];

        const alg = cert.readTlv(0x30) orelse return error.MalformedCertificate;
        if (!std.mem.eql(u8, alg, ed25519_alg_id[2..])) return error.MalformedCertificate;

        const sig_bitstring = cert.readTlv(0x03) orelse return error.MalformedCertificate;
        if (sig_bitstring.len != 65 or sig_bitstring[0] != 0x00) return error.MalformedCertificate;
        if (cert.pos != cert_seq.len) return error.MalformedCertificate;

        const sig = Ed25519.Signature.fromBytes(sig_bitstring[1..65].*);
        sig.verify(tbs_raw, self.key_pair.public_key) catch return error.BadSignature;

        // Parse TBSCertificate fields
        var tbs = DerReader{ .bytes = tbs_body };
        // [0] EXPLICIT version (v3 = 2)
        const version_wrap = tbs.readTlv(0xa0) orelse return error.MalformedCertificate;
        var ver_reader = DerReader{ .bytes = version_wrap };
        const ver_int = ver_reader.readTlv(0x02) orelse return error.MalformedCertificate;
        if (ver_int.len != 1 or ver_int[0] != 2) return error.MalformedCertificate;

        // serialNumber INTEGER
        const serial_bytes = tbs.readTlv(0x02) orelse return error.MalformedCertificate;
        const serial = parseUnsignedDerInt(serial_bytes) orelse return error.MalformedCertificate;

        // signature AlgorithmIdentifier
        const inner_alg = tbs.readTlv(0x30) orelse return error.MalformedCertificate;
        if (!std.mem.eql(u8, inner_alg, ed25519_alg_id[2..])) return error.MalformedCertificate;

        // issuer Name
        const issuer_seq = tbs.readTlv(0x30) orelse return error.MalformedCertificate;
        const issuer_cn = extractCommonName(issuer_seq) orelse return error.MalformedCertificate;
        if (!std.mem.eql(u8, issuer_cn, self.issuer_cn)) return error.MalformedCertificate;

        // validity SEQUENCE { notBefore GeneralizedTime, notAfter GeneralizedTime }
        const validity_seq = tbs.readTlv(0x30) orelse return error.MalformedCertificate;
        var val = DerReader{ .bytes = validity_seq };
        const nb_bytes = val.readTlv(0x18) orelse return error.MalformedCertificate;
        const na_bytes = val.readTlv(0x18) orelse return error.MalformedCertificate;
        const not_before = parseGeneralizedTime(nb_bytes) orelse return error.MalformedCertificate;
        const not_after = parseGeneralizedTime(na_bytes) orelse return error.MalformedCertificate;
        if (now_unix < not_before) return error.CertificateNotYetValid;
        if (now_unix > not_after) return error.CertificateExpired;

        // subject Name
        const subject_seq = tbs.readTlv(0x30) orelse return error.MalformedCertificate;
        const subject_cn = extractCommonName(subject_seq) orelse return error.MalformedCertificate;

        // subjectPublicKeyInfo SEQUENCE { algId, BIT STRING (0x00 || 32-byte key) }
        const spki_seq = tbs.readTlv(0x30) orelse return error.MalformedCertificate;
        var spki = DerReader{ .bytes = spki_seq };
        const spki_alg = spki.readTlv(0x30) orelse return error.MalformedCertificate;
        if (!std.mem.eql(u8, spki_alg, ed25519_alg_id[2..])) return error.MalformedCertificate;
        const pub_bits = spki.readTlv(0x03) orelse return error.MalformedCertificate;
        if (pub_bits.len != 33 or pub_bits[0] != 0x00) return error.MalformedCertificate;

        var pub_key: [32]u8 = undefined;
        @memcpy(&pub_key, pub_bits[1..33]);

        return .{
            .serial = serial,
            .not_before = not_before,
            .not_after = not_after,
            .fingerprint = derFingerprintHex(der),
            .subject_node_id = subject_cn,
            .subject_public_key = pub_key,
        };
    }
};

pub fn derFingerprintHex(der: []const u8) [fingerprint_hex_len]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(der, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn appendTagLen(out: *std.ArrayList(u8), allocator: std.mem.Allocator, tag: u8, len: usize) !void {
    try out.append(allocator, tag);
    if (len < 128) {
        try out.append(allocator, @intCast(len));
    } else if (len <= 0xff) {
        try out.append(allocator, 0x81);
        try out.append(allocator, @intCast(len));
    } else {
        try out.append(allocator, 0x82);
        try out.append(allocator, @intCast((len >> 8) & 0xff));
        try out.append(allocator, @intCast(len & 0xff));
    }
}

fn appendUnsignedInt(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) !void {
    var buf: [9]u8 = undefined;
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, value, .big);
    var start: usize = 0;
    while (start < 7 and tmp[start] == 0) : (start += 1) {}
    var idx: usize = 0;
    if ((tmp[start] & 0x80) != 0) {
        buf[0] = 0x00;
        idx = 1;
    }
    const len = 8 - start;
    @memcpy(buf[idx .. idx + len], tmp[start..8]);
    try appendTagLen(out, allocator, 0x02, idx + len);
    try out.appendSlice(allocator, buf[0 .. idx + len]);
}

fn encodeCommonName(allocator: std.mem.Allocator, cn: []const u8) ![]u8 {
    // OID 2.5.4.3 (commonName) = 06 03 55 04 03
    var atv: std.ArrayList(u8) = .empty;
    defer atv.deinit(allocator);
    try atv.appendSlice(allocator, &.{ 0x06, 0x03, 0x55, 0x04, 0x03 });
    try appendTagLen(&atv, allocator, 0x0c, cn.len); // UTF8String
    try atv.appendSlice(allocator, cn);

    var seq_atv: std.ArrayList(u8) = .empty;
    defer seq_atv.deinit(allocator);
    try appendTagLen(&seq_atv, allocator, 0x30, atv.items.len);
    try seq_atv.appendSlice(allocator, atv.items);

    var rdn: std.ArrayList(u8) = .empty;
    defer rdn.deinit(allocator);
    try appendTagLen(&rdn, allocator, 0x31, seq_atv.items.len); // SET
    try rdn.appendSlice(allocator, seq_atv.items);

    var name: std.ArrayList(u8) = .empty;
    errdefer name.deinit(allocator);
    try appendTagLen(&name, allocator, 0x30, rdn.items.len); // SEQUENCE
    try name.appendSlice(allocator, rdn.items);
    return name.toOwnedSlice(allocator);
}

fn formatGeneralizedTime(unix_seconds: i64, buf: *[15]u8) void {
    const secs: u64 = if (unix_seconds < 0) 0 else @intCast(unix_seconds);
    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = secs };
    const epoch_day = epoch_secs.getEpochDay();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_secs = epoch_secs.getDaySeconds();
    _ = std.fmt.bufPrint(buf, "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_secs.getHoursIntoDay(),
        day_secs.getMinutesIntoHour(),
        day_secs.getSecondsIntoMinute(),
    }) catch unreachable;
}

fn encodeTbsCertificate(
    allocator: std.mem.Allocator,
    serial: u64,
    issuer_cn: []const u8,
    subject_cn: []const u8,
    not_before: i64,
    not_after: i64,
    subject_public_key: [32]u8,
) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    // [0] EXPLICIT Version ::= INTEGER { v3(2) }
    try body.appendSlice(allocator, &.{ 0xa0, 0x03, 0x02, 0x01, 0x02 });
    try appendUnsignedInt(&body, allocator, serial);
    try body.appendSlice(allocator, &ed25519_alg_id);

    const issuer = try encodeCommonName(allocator, issuer_cn);
    defer allocator.free(issuer);
    try body.appendSlice(allocator, issuer);

    // Validity SEQUENCE { GeneralizedTime, GeneralizedTime }
    var nb_buf: [15]u8 = undefined;
    var na_buf: [15]u8 = undefined;
    formatGeneralizedTime(not_before, &nb_buf);
    formatGeneralizedTime(not_after, &na_buf);
    try appendTagLen(&body, allocator, 0x30, 2 + nb_buf.len + 2 + na_buf.len);
    try appendTagLen(&body, allocator, 0x18, nb_buf.len);
    try body.appendSlice(allocator, &nb_buf);
    try appendTagLen(&body, allocator, 0x18, na_buf.len);
    try body.appendSlice(allocator, &na_buf);

    const subject = try encodeCommonName(allocator, subject_cn);
    defer allocator.free(subject);
    try body.appendSlice(allocator, subject);

    // SubjectPublicKeyInfo
    try appendTagLen(&body, allocator, 0x30, ed25519_alg_id.len + 2 + 1 + subject_public_key.len);
    try body.appendSlice(allocator, &ed25519_alg_id);
    try appendTagLen(&body, allocator, 0x03, 1 + subject_public_key.len);
    try body.append(allocator, 0x00);
    try body.appendSlice(allocator, &subject_public_key);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendTagLen(&out, allocator, 0x30, body.items.len);
    try out.appendSlice(allocator, body.items);
    return out.toOwnedSlice(allocator);
}

const DerReader = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn readTlv(self: *DerReader, expected_tag: u8) ?[]const u8 {
        if (self.pos + 2 > self.bytes.len) return null;
        if (self.bytes[self.pos] != expected_tag) return null;
        self.pos += 1;

        const len_byte = self.bytes[self.pos];
        self.pos += 1;
        var len: usize = 0;
        if (len_byte < 128) {
            len = len_byte;
        } else {
            const count = len_byte & 0x7f;
            if (count == 0 or count > 2 or self.pos + count > self.bytes.len) return null;
            for (0..count) |_| {
                len = (len << 8) | self.bytes[self.pos];
                self.pos += 1;
            }
        }
        if (self.pos + len > self.bytes.len) return null;
        const slice = self.bytes[self.pos .. self.pos + len];
        self.pos += len;
        return slice;
    }
};

fn parseUnsignedDerInt(bytes: []const u8) ?u64 {
    if (bytes.len == 0 or bytes.len > 9) return null;
    var start: usize = 0;
    if (bytes[0] == 0x00 and bytes.len > 1) start = 1;
    if (bytes.len - start > 8) return null;
    var val: u64 = 0;
    for (bytes[start..]) |b| val = (val << 8) | b;
    return val;
}

fn extractCommonName(name_seq: []const u8) ?[]const u8 {
    var r = DerReader{ .bytes = name_seq };
    const rdn = r.readTlv(0x31) orelse return null;
    var r2 = DerReader{ .bytes = rdn };
    const atv = r2.readTlv(0x30) orelse return null;
    var r3 = DerReader{ .bytes = atv };
    const oid = r3.readTlv(0x06) orelse return null;
    if (!std.mem.eql(u8, oid, &.{ 0x55, 0x04, 0x03 })) return null;
    return r3.readTlv(0x0c);
}

fn parseDigits(s: []const u8) ?u32 {
    var v: u32 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return null;
        v = v * 10 + (c - '0');
    }
    return v;
}

fn parseGeneralizedTime(bytes: []const u8) ?i64 {
    if (bytes.len != 15 or bytes[14] != 'Z') return null;
    const year = parseDigits(bytes[0..4]) orelse return null;
    const month = parseDigits(bytes[4..6]) orelse return null;
    const day = parseDigits(bytes[6..8]) orelse return null;
    const hour = parseDigits(bytes[8..10]) orelse return null;
    const minute = parseDigits(bytes[10..12]) orelse return null;
    const second = parseDigits(bytes[12..14]) orelse return null;
    if (year < 1970 or month < 1 or month > 12 or day < 1 or day > 31) return null;
    if (hour > 23 or minute > 59 or second > 59) return null;

    // Howard Hinnant civil-from-days inverse for UTC unix seconds.
    const y: i64 = @as(i64, year) - @as(i64, if (month <= 2) 1 else 0);
    const era: i64 = @divFloor(y, 400);
    const yoe: u64 = @intCast(y - era * 400);
    const m: i64 = month;
    const doy: u64 = @intCast(@divTrunc(153 * (m + (if (m > 2) @as(i64, -3) else 9)) + 2, 5) + day - 1);
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const days: i64 = era * 146097 + @as(i64, @intCast(doe)) - 719468;
    return days * 86400 + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + @as(i64, second);
}

/// Pure-Zig in-memory fleet node directory implementing enrollment tokens,
/// overlapping mTLS rotation, revocation, replay nonces, and heartbeat inventory.
pub const NodeDirectory = struct {
    pub const TokenRecord = struct {
        hash: [32]u8,
        expires_at: i64,
        claimed_by: ?[]u8 = null,
    };

    pub const CertRecord = struct {
        node_id: []u8,
        fingerprint: [fingerprint_hex_len]u8,
        not_before: i64,
        not_after: i64,
        revoked: bool = false,
        revocation_reason: ?[]u8 = null,
    };

    pub const NodeRecord = struct {
        node_id: []u8,
        hostname: []u8,
        engine_version: []u8,
        protocol_version: u16,
        capabilities: Capabilities,
        last_heartbeat: i64,
        retired: bool = false,
    };

    const NonceRecord = struct {
        node_id: []u8,
        nonce_hash: [32]u8,
        expires_at: i64,
    };

    allocator: std.mem.Allocator,
    ca: FleetCa,
    next_serial: u64 = 1,
    tokens: std.ArrayList(TokenRecord) = .empty,
    certs: std.ArrayList(CertRecord) = .empty,
    nodes: std.ArrayList(NodeRecord) = .empty,
    nonces: std.ArrayList(NonceRecord) = .empty,

    pub fn init(allocator: std.mem.Allocator, ca: FleetCa) NodeDirectory {
        return .{ .allocator = allocator, .ca = ca };
    }

    pub fn deinit(self: *NodeDirectory) void {
        for (self.tokens.items) |t| if (t.claimed_by) |c| self.allocator.free(c);
        self.tokens.deinit(self.allocator);
        for (self.certs.items) |c| {
            self.allocator.free(c.node_id);
            if (c.revocation_reason) |r| self.allocator.free(r);
        }
        self.certs.deinit(self.allocator);
        for (self.nodes.items) |n| {
            self.allocator.free(n.node_id);
            self.allocator.free(n.hostname);
            self.allocator.free(n.engine_version);
        }
        self.nodes.deinit(self.allocator);
        for (self.nonces.items) |n| self.allocator.free(n.node_id);
        self.nonces.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn registerEnrollmentToken(self: *NodeDirectory, raw_secret: []const u8, expires_at: i64) !void {
        var digest: [32]u8 = undefined;
        Sha256.hash(raw_secret, &digest, .{});
        try self.tokens.append(self.allocator, .{ .hash = digest, .expires_at = expires_at });
    }

    pub fn enrollNode(
        self: *NodeDirectory,
        raw_secret: []const u8,
        node_id: []const u8,
        hostname: []const u8,
        engine_version: []const u8,
        node_protocol_version: u16,
        capabilities: Capabilities,
        subject_public_key: [32]u8,
        now_unix: i64,
        cert_lifetime_seconds: u64,
    ) !IssuedCertificate {
        const negotiated = try ProtocolVersion.negotiate(node_protocol_version);

        var digest: [32]u8 = undefined;
        Sha256.hash(raw_secret, &digest, .{});
        var matched_token: ?*TokenRecord = null;
        for (self.tokens.items) |*tok| {
            if (std.crypto.timing_safe.eql([32]u8, tok.hash, digest)) {
                if (tok.claimed_by != null or now_unix > tok.expires_at) return error.TokenUnusable;
                matched_token = tok;
                break;
            }
        }
        const tok = matched_token orelse return error.TokenUnusable;

        const serial = self.next_serial;
        self.next_serial += 1;
        var cert = try self.ca.issueNodeCertificate(
            self.allocator,
            node_id,
            subject_public_key,
            serial,
            now_unix,
            cert_lifetime_seconds,
        );
        errdefer cert.deinit(self.allocator);

        tok.claimed_by = try self.allocator.dupe(u8, node_id);

        try self.nodes.append(self.allocator, .{
            .node_id = try self.allocator.dupe(u8, node_id),
            .hostname = try self.allocator.dupe(u8, hostname),
            .engine_version = try self.allocator.dupe(u8, engine_version),
            .protocol_version = negotiated,
            .capabilities = capabilities,
            .last_heartbeat = now_unix,
        });
        try self.certs.append(self.allocator, .{
            .node_id = try self.allocator.dupe(u8, node_id),
            .fingerprint = cert.fingerprint,
            .not_before = cert.not_before,
            .not_after = cert.not_after,
        });
        return cert;
    }

    /// Issue an overlapping replacement certificate without revoking the outgoing one.
    pub fn rotateCertificate(
        self: *NodeDirectory,
        node_id: []const u8,
        new_public_key: [32]u8,
        now_unix: i64,
        cert_lifetime_seconds: u64,
    ) !IssuedCertificate {
        const serial = self.next_serial;
        self.next_serial += 1;
        var cert = try self.ca.issueNodeCertificate(
            self.allocator,
            node_id,
            new_public_key,
            serial,
            now_unix,
            cert_lifetime_seconds,
        );
        errdefer cert.deinit(self.allocator);
        try self.certs.append(self.allocator, .{
            .node_id = try self.allocator.dupe(u8, node_id),
            .fingerprint = cert.fingerprint,
            .not_before = cert.not_before,
            .not_after = cert.not_after,
        });
        return cert;
    }

    pub fn revokeCertificate(self: *NodeDirectory, fingerprint: [fingerprint_hex_len]u8, reason: []const u8) !bool {
        if (reason.len == 0) return error.RevocationReasonRequired;
        for (self.certs.items) |*c| {
            if (std.mem.eql(u8, &c.fingerprint, &fingerprint) and !c.revoked) {
                c.revoked = true;
                c.revocation_reason = try self.allocator.dupe(u8, reason);
                return true;
            }
        }
        return false;
    }

    pub fn authenticateCertificate(self: *const NodeDirectory, der: []const u8, now_unix: i64) !VerifiedCertificate {
        const verified = try self.ca.verifyNodeCertificate(der, now_unix);
        for (self.certs.items) |c| {
            if (std.mem.eql(u8, &c.fingerprint, &verified.fingerprint)) {
                if (c.revoked) return error.CertificateRevoked;
                if (now_unix < c.not_before) return error.CertificateNotYetValid;
                if (now_unix > c.not_after) return error.CertificateExpired;
                for (self.nodes.items) |n| {
                    if (std.mem.eql(u8, n.node_id, verified.subject_node_id)) {
                        if (n.retired) return error.NodeRetired;
                        return verified;
                    }
                }
                return error.UnknownNode;
            }
        }
        return error.UnknownCertificate;
    }

    pub fn acceptNonce(self: *NodeDirectory, node_id: []const u8, nonce: []const u8, now_unix: i64, ttl_seconds: i64) !void {
        var digest: [32]u8 = undefined;
        Sha256.hash(nonce, &digest, .{});
        for (self.nonces.items) |n| {
            if (now_unix <= n.expires_at and
                std.mem.eql(u8, n.node_id, node_id) and
                std.mem.eql(u8, &n.nonce_hash, &digest))
            {
                return error.ReplayedNonce;
            }
        }
        try self.nonces.append(self.allocator, .{
            .node_id = try self.allocator.dupe(u8, node_id),
            .nonce_hash = digest,
            .expires_at = now_unix + ttl_seconds,
        });
    }

    pub fn recordHeartbeat(self: *NodeDirectory, node_id: []const u8, now_unix: i64) !void {
        for (self.nodes.items) |*n| {
            if (std.mem.eql(u8, n.node_id, node_id)) {
                if (n.retired) return error.NodeRetired;
                n.last_heartbeat = now_unix;
                return;
            }
        }
        return error.UnknownNode;
    }

    pub fn nodeHealth(self: *const NodeDirectory, node_id: []const u8, now_unix: i64, stale_after_seconds: i64) ?NodeHealth {
        for (self.nodes.items) |n| {
            if (std.mem.eql(u8, n.node_id, node_id)) {
                if (n.retired) return .retired;
                return if (now_unix - n.last_heartbeat > stale_after_seconds) .stale else .healthy;
            }
        }
        return null;
    }
};

// ---- tests --------------------------------------------------------------

const testing = std.testing;

test "Ed25519 X.509 v3 mTLS CA issues, verifies, enforces expiry, and detects tampering" {
    const ca = try FleetCa.fromSeed(@splat(0x42));
    const node_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x11));
    const now: i64 = 1_796_580_000;

    var cert = try ca.issueNodeCertificate(
        testing.allocator,
        "edge-node-01",
        node_kp.public_key.bytes,
        101,
        now,
        3600,
    );
    defer cert.deinit(testing.allocator);

    const verified = try ca.verifyNodeCertificate(cert.der, now + 60);
    try testing.expectEqual(@as(u64, 101), verified.serial);
    try testing.expectEqualStrings("edge-node-01", verified.subject_node_id);
    try testing.expectEqualSlices(u8, &node_kp.public_key.bytes, &verified.subject_public_key);
    try testing.expectEqualSlices(u8, &cert.fingerprint, &verified.fingerprint);

    try testing.expectError(error.CertificateNotYetValid, ca.verifyNodeCertificate(cert.der, now - 1));
    try testing.expectError(error.CertificateExpired, ca.verifyNodeCertificate(cert.der, now + 3601));

    // Flipping a signature byte fails verification.
    cert.der[cert.der.len - 1] ^= 0xff;
    try testing.expectError(error.BadSignature, ca.verifyNodeCertificate(cert.der, now + 60));
}

test "one-time enrollment, overlapping mTLS rotation, revocation, replay prevention, and heartbeats (#50)" {
    const ca = try FleetCa.fromSeed(@splat(0x77));
    var dir = NodeDirectory.init(testing.allocator, ca);
    defer dir.deinit();

    const now: i64 = 1_796_580_000;
    try dir.registerEnrollmentToken("one-time-enroll-secret", now + 600);

    const kp1 = try Ed25519.KeyPair.generateDeterministic(@splat(0x01));
    const kp2 = try Ed25519.KeyPair.generateDeterministic(@splat(0x02));

    var c1 = try dir.enrollNode(
        "one-time-enroll-secret",
        "node-a",
        "edge-a.example",
        "0.1.0",
        1,
        .{ .guardian_inspect_file = true },
        kp1.public_key.bytes,
        now,
        3600,
    );
    defer c1.deinit(testing.allocator);

    // Reusing the one-time token fails.
    try testing.expectError(
        error.TokenUnusable,
        dir.enrollNode("one-time-enroll-secret", "node-b", "edge-b.example", "0.1.0", 1, .{}, kp2.public_key.bytes, now, 3600),
    );

    // Overlapping rotation keeps both old and new certificates valid during cutover.
    var c2 = try dir.rotateCertificate("node-a", kp2.public_key.bytes, now + 1800, 3600);
    defer c2.deinit(testing.allocator);
    _ = try dir.authenticateCertificate(c1.der, now + 1900);
    _ = try dir.authenticateCertificate(c2.der, now + 1900);

    // Revocation requires a reason and takes effect immediately on next auth.
    try testing.expectError(error.RevocationReasonRequired, dir.revokeCertificate(c1.fingerprint, ""));
    try testing.expect(try dir.revokeCertificate(c1.fingerprint, "rotated to c2"));
    try testing.expectError(error.CertificateRevoked, dir.authenticateCertificate(c1.der, now + 1901));
    _ = try dir.authenticateCertificate(c2.der, now + 1901);

    // Replay protection rejects duplicate nonces within TTL.
    try dir.acceptNonce("node-a", "req-nonce-1", now + 1901, 300);
    try testing.expectError(error.ReplayedNonce, dir.acceptNonce("node-a", "req-nonce-1", now + 1902, 300));

    // Heartbeat inventory tracks healthy vs stale state.
    try dir.recordHeartbeat("node-a", now + 2000);
    try testing.expectEqual(NodeHealth.healthy, dir.nodeHealth("node-a", now + 2030, 60).?);
    try testing.expectEqual(NodeHealth.stale, dir.nodeHealth("node-a", now + 2120, 60).?);
}
