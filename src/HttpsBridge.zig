//! Frame-agnostic OpenSSL forwarding behind a private Unix listener.
//!
//! Only the HTTPS worker mutates channels, remote sockets and SSL/BIO state.
//! Dialers own their application fds; the worker owns the other local ends.
//! The originating Client keeps this backing alive until callers are collected
//! and the worker is joined. Closing the current channels never destroys it.

const HttpsBridge = @This();

const std = @import("std");
const c = @import("c");
const linux = std.os.linux;
const posix = std.posix;

const bio_capacity = 65536;
const record_size = 16384;
const open_ms = 15000;
const poll_rdhup: i16 = c.POLLRDHUP;
// Pinned translate-c gives SSL_OP_BIT a u64 shift count, which Zig rejects.
// These are the corresponding stable OpenSSL 3 option bits.
const ssl_op_no_compression: u64 = 1 << 17;
const ssl_op_no_renegotiation: u64 = 1 << 30;

comptime {
    if (c.OPENSSL_VERSION_MAJOR < 3) @compileError("OpenSSL 3 or newer is required");
    std.debug.assert(3 * c.SSL3_RT_MAX_PACKET_SIZE <= bio_capacity);
}

alloc: std.mem.Allocator,
listener: posix.fd_t = -1,
directory: [108]u8 = @splat(0),
path: [108]u8 = @splat(0),
directory_stat: ?c.struct_stat = null,
path_stat: ?c.struct_stat = null,
host: [:0]u8,
is_ip: bool,
ctx: ?*c.SSL_CTX = null,
addresses: []const std.Io.net.IpAddress,
channels: ?*Channel = null,
channel_count: usize = 0,
polls: []linux.pollfd = &.{},

const Channel = struct {
    next: ?*Channel = null,
    phase: enum { connecting, handshake, report, forward, closed } = .connecting,
    remote_fd: posix.fd_t = -1,
    local_fd: posix.fd_t,
    pending: enum { none, read, write } = .none,
    want: i16 = 0,
    eof: bool = false,
    terminal: i16 = 0,
    address: usize = 0,
    deadline: i64,
    ssl: ?*c.SSL = null,
    net: ?*c.BIO = null,
    status: [4]u8 = undefined,
    status_sent: usize = 0,
    cipher: [4096]u8 = undefined,
    incoming: [record_size]u8 = undefined,
    outgoing: [record_size]u8 = undefined,
    cipher_start: usize = 0,
    cipher_end: usize = 0,
    incoming_start: usize = 0,
    incoming_end: usize = 0,
    outgoing_start: usize = 0,
    outgoing_end: usize = 0,

    fn close(p: *Channel) void {
        c.SSL_free(p.ssl);
        _ = c.BIO_free(p.net);
        p.ssl = null;
        p.net = null;
        if (p.remote_fd >= 0) _ = linux.close(p.remote_fd);
        if (p.local_fd >= 0) {
            _ = linux.shutdown(p.local_fd, linux.SHUT.RDWR);
            _ = linux.close(p.local_fd);
        }
        p.local_fd = -1;
        p.remote_fd = -1;
        p.phase = .closed;
    }

    fn report(p: *Channel, status: u8) void {
        const verify: u64 = if (p.ssl) |ssl| @intCast(c.SSL_get_verify_result(ssl)) else 0;
        p.status = .{ 1, status, @truncate(verify >> 8), @truncate(verify) };
        p.status_sent = 0;
        p.phase = .report;
    }

    fn fail(p: *Channel) void {
        if (p.phase == .forward) p.close() else p.report(if (p.ssl != null and c.SSL_get_verify_result(p.ssl) != c.X509_V_OK) 2 else 1);
    }

    // SSL_get_error immediately follows the failed SSL call on this worker,
    // with no intervening OpenSSL call. Retry buffers remain unchanged.
    fn classify(p: *Channel, result: c_int) !void {
        switch (c.SSL_get_error(p.ssl, result)) {
            c.SSL_ERROR_WANT_READ => p.want = linux.POLL.IN,
            c.SSL_ERROR_WANT_WRITE => p.want = linux.POLL.OUT,
            else => return error.HttpsIoFailed,
        }
    }

    fn drained(p: *const Channel) bool {
        return p.cipher_start == p.cipher_end and c.BIO_ctrl_pending(p.net) == 0;
    }

    fn network(p: *Channel) !bool {
        var moved = false;
        if (p.cipher_start == p.cipher_end) {
            p.cipher_start = 0;
            p.cipher_end = 0;
            const n = c.BIO_read(p.net, &p.cipher, p.cipher.len);
            if (n > 0) p.cipher_end = @intCast(n);
        }
        if (p.cipher_end > p.cipher_start) {
            const n = linux.sendto(p.remote_fd, p.cipher[p.cipher_start..].ptr, p.cipher_end - p.cipher_start, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(n) == .SUCCESS) {
                if (n > 0) {
                    p.cipher_start += n;
                    moved = true;
                }
            } else if (!again(n)) return error.HttpsIoFailed;
        }
        const credit = c.BIO_ctrl_get_write_guarantee(p.net);
        if (credit > 0 and !p.eof) {
            var buf: [4096]u8 = undefined;
            const n = linux.recvfrom(p.remote_fd, &buf, @min(credit, buf.len), 0, null, null);
            if (linux.errno(n) == .SUCCESS) {
                if (n > 0) {
                    const written = c.BIO_write(p.net, &buf, @intCast(n));
                    if (written != n) return error.HttpsIoFailed;
                    moved = true;
                } else {
                    p.eof = true;
                    _ = c.BIO_shutdown_wr(p.net);
                    moved = true;
                }
            } else if (!again(n)) return error.HttpsIoFailed;
        }
        return moved;
    }

    fn startTls(p: *Channel, b: *HttpsBridge) !void {
        p.ssl = c.SSL_new(b.ctx) orelse return error.HttpsIoFailed;
        const param = c.SSL_get0_param(p.ssl);
        c.X509_VERIFY_PARAM_set_hostflags(param, c.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (b.is_ip) {
            if (c.X509_VERIFY_PARAM_set1_ip_asc(param, b.host) == 0) return error.HttpsIoFailed;
        } else if (c.SSL_set1_host(p.ssl, b.host) == 0 or
            c.SSL_set_tlsext_host_name(p.ssl, b.host.ptr) == 0) return error.HttpsIoFailed;
        if (c.SSL_set_max_pipelines(p.ssl, 1) == 0 or
            c.SSL_set_max_send_fragment(p.ssl, record_size) == 0) return error.HttpsIoFailed;
        c.SSL_set_read_ahead(p.ssl, 0);
        c.SSL_set_post_handshake_auth(p.ssl, 0);
        var inside: ?*c.BIO = null;
        if (c.BIO_new_bio_pair(&inside, bio_capacity, &p.net, bio_capacity) == 0) return error.HttpsIoFailed;
        // SSL owns two references to inside; the worker owns only net.
        if (c.BIO_up_ref(inside) == 0) {
            _ = c.BIO_free(inside);
            return error.HttpsIoFailed;
        }
        c.SSL_set0_rbio(p.ssl, inside);
        c.SSL_set0_wbio(p.ssl, inside);
        _ = c.SSL_set_mode(p.ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_AUTO_RETRY);
        c.SSL_set_connect_state(p.ssl);
        p.phase = .handshake;
    }

    // All address candidates share the original admission deadline. Trying
    // another address never blocks progress on an independent channel.
    fn nextAddress(p: *Channel, b: *HttpsBridge) !void {
        if (p.remote_fd >= 0) _ = linux.close(p.remote_fd);
        p.remote_fd = -1;
        while (p.address < b.addresses.len) {
            const address = b.addresses[p.address];
            p.address += 1;
            const fd = linux.socket(if (address == .ip6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(fd) != .SUCCESS) continue;
            p.remote_fd = @intCast(fd);
            const result = switch (address) {
                .ip4 => |ip| result: {
                    const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) };
                    break :result linux.connect(p.remote_fd, &sa, @sizeOf(@TypeOf(sa)));
                },
                .ip6 => |ip| result: {
                    const sa: linux.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, ip.port), .addr = ip.bytes, .scope_id = 0, .flowinfo = 0 };
                    break :result linux.connect(p.remote_fd, &sa, @sizeOf(@TypeOf(sa)));
                },
            };
            if (linux.errno(result) == .SUCCESS or linux.errno(result) == .INPROGRESS) {
                p.phase = .connecting;
                return;
            }
            _ = linux.close(p.remote_fd);
            p.remote_fd = -1;
        }
        return error.HttpsIoFailed;
    }

    // One visit permits two 4 KiB network moves per direction and at most
    // one application SSL read/write. WANT alone is never progress.
    fn step(p: *Channel) bool {
        if (p.phase != .forward and now() >= p.deadline) {
            if (p.phase == .report) {
                p.close();
                return true;
            }
            p.report(3);
        }
        var local = [_]linux.pollfd{.{ .fd = p.local_fd, .events = 0, .revents = 0 }};
        const rc = linux.poll(&local, local.len, 0);
        if ((linux.errno(rc) != .SUCCESS and linux.errno(rc) != .INTR) or
            local[0].revents & (linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0)
        {
            p.close();
            return true;
        }
        if (p.phase == .connecting) return false;
        if (p.phase == .report) {
            const n = linux.sendto(p.local_fd, p.status[p.status_sent..].ptr, p.status.len - p.status_sent, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(n) == .SUCCESS) {
                if (n > 0) {
                    p.status_sent += n;
                    if (p.status_sent == p.status.len) {
                        if (p.status[1] != 0) p.close() else p.phase = .forward;
                    }
                    return true;
                }
            } else if (!again(n)) {
                p.close();
                return true;
            }
            return false;
        }
        var moved = p.network() catch {
            p.fail();
            return true;
        };
        if (p.phase == .handshake) {
            c.ERR_clear_error();
            const result = c.SSL_do_handshake(p.ssl);
            if (result != 1) p.classify(result) catch {
                p.fail();
                return true;
            };
            const n = p.network() catch {
                p.fail();
                return true;
            };
            if (result == 1 and p.drained()) {
                if (c.SSL_get_verify_result(p.ssl) != c.X509_V_OK) {
                    p.fail();
                    return true;
                }
                p.want = 0;
                p.report(0);
                return true;
            }
            return moved or n;
        }
        std.debug.assert(p.phase == .forward);
        if (p.outgoing_end == p.outgoing_start) {
            p.outgoing_end = 0;
            p.outgoing_start = 0;
            const n = linux.recvfrom(p.local_fd, &p.outgoing, p.outgoing.len, 0, null, null);
            if (linux.errno(n) == .SUCCESS and n > 0) {
                p.outgoing_end = n;
                moved = true;
            } else if (n == 0 or !again(n)) {
                p.close();
                return true;
            }
        }
        const inside = c.SSL_get_wbio(p.ssl);
        if (p.outgoing_end > p.outgoing_start and p.pending != .read and
            (p.pending == .write or c.BIO_ctrl_get_write_guarantee(inside) >= 3 * c.SSL3_RT_MAX_PACKET_SIZE))
        {
            var n: usize = 0;
            c.ERR_clear_error();
            const result = c.SSL_write_ex(p.ssl, p.outgoing[p.outgoing_start..].ptr, p.outgoing_end - p.outgoing_start, &n);
            if (result == 1) {
                std.debug.assert(n > 0);
                p.outgoing_start += n;
                p.pending = .none;
                p.want = 0;
                moved = true;
            } else {
                p.classify(result) catch {
                    p.fail();
                    return true;
                };
                p.pending = .write;
            }
        }
        if (p.incoming_start == p.incoming_end and p.pending != .write) {
            p.incoming_start = 0;
            p.incoming_end = 0;
            var n: usize = 0;
            c.ERR_clear_error();
            const result = c.SSL_read_ex(p.ssl, &p.incoming, p.incoming.len, &n);
            if (result == 1) {
                p.incoming_end = n;
                p.pending = .none;
                p.want = 0;
                moved = true;
            } else {
                p.classify(result) catch {
                    p.fail();
                    return true;
                };
                p.pending = if (p.want == linux.POLL.OUT) .read else .none;
            }
        }
        if (p.incoming_end > p.incoming_start) {
            const n = linux.sendto(p.local_fd, p.incoming[p.incoming_start..].ptr, p.incoming_end - p.incoming_start, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(n) == .SUCCESS) {
                if (n > 0) {
                    p.incoming_start += n;
                    moved = true;
                }
            } else if (!again(n)) {
                p.close();
                return true;
            }
        }
        const n = p.network() catch {
            p.fail();
            return true;
        };
        return moved or n;
    }

    fn netInterest(p: *const Channel) i16 {
        if (p.phase == .connecting) return linux.POLL.OUT;
        if (p.phase == .report) return 0;
        return @as(i16, if (!p.eof and c.BIO_ctrl_get_write_guarantee(p.net) > 0) linux.POLL.IN else 0) |
            @as(i16, if (!p.drained() or p.want == linux.POLL.OUT) linux.POLL.OUT else 0) |
            @as(i16, if (p.terminal == 0) poll_rdhup else 0);
    }
};

fn again(rc: usize) bool {
    return linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR;
}

fn samePeer(fd: posix.fd_t) bool {
    var cred: extern struct { pid: linux.pid_t, uid: linux.uid_t, gid: linux.gid_t } = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(cred));
    return linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len)) == .SUCCESS and
        cred.uid == linux.getuid() and cred.pid == linux.getpid();
}

fn acceptOne(b: *HttpsBridge) void {
    const rc = linux.accept4(b.listener, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: posix.fd_t = @intCast(rc);
    if (!samePeer(fd)) {
        _ = linux.close(fd);
        return;
    }
    const p = b.alloc.create(Channel) catch {
        _ = linux.close(fd);
        return;
    };
    b.polls = b.alloc.realloc(b.polls, 2 + 2 * (b.channel_count + 1)) catch {
        b.alloc.destroy(p);
        _ = linux.close(fd);
        return;
    };
    p.* = .{ .local_fd = fd, .deadline = now() + open_ms, .next = b.channels };
    b.channels = p;
    b.channel_count += 1;
    p.nextAddress(b) catch p.fail();
}

/// Run on the sole HTTPS worker until stop is readable or the listener fails.
/// Leaves all native backing allocated for destruction after caller collection.
pub fn run(b: *HttpsBridge, stop_fd: posix.fd_t) void {
    while (true) {
        var stop = [_]linux.pollfd{.{ .fd = stop_fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&stop, stop.len, 0) != 0) break;
        var moved = false;
        var link = &b.channels;
        while (link.*) |p| {
            moved = p.step() or moved;
            if (p.phase == .closed) {
                link.* = p.next;
                b.alloc.destroy(p);
                b.channel_count -= 1;
            } else link = &p.next;
        }
        const f = b.polls[0 .. 2 + 2 * b.channel_count];
        f[0] = .{ .fd = b.listener, .events = linux.POLL.IN, .revents = 0 };
        f[1] = .{ .fd = stop_fd, .events = linux.POLL.IN, .revents = 0 };
        var timeout: i32 = if (moved) 0 else -1;
        var i: usize = 2;
        var channel = b.channels;
        while (channel) |p| : (channel = p.next) {
            var events: i16 = 0;
            if (p.phase == .report) events = linux.POLL.OUT;
            if (p.phase == .forward) events = @as(i16, if (p.outgoing_end == p.outgoing_start) linux.POLL.IN else 0) |
                @as(i16, if (p.incoming_end > p.incoming_start) linux.POLL.OUT else 0);
            f[i] = .{ .fd = p.local_fd, .events = events, .revents = 0 };
            f[i + 1] = .{ .fd = if (p.phase == .report or p.terminal & linux.POLL.HUP != 0) -1 else p.remote_fd, .events = p.netInterest(), .revents = 0 };
            i += 2;
            if (p.phase != .forward) {
                const left = @max(0, p.deadline - now());
                if (timeout < 0 or left < timeout) timeout = @intCast(left);
            }
        }
        const rc = linux.poll(f.ptr, @intCast(f.len), timeout);
        if (linux.errno(rc) != .SUCCESS) {
            if (linux.errno(rc) == .INTR) continue;
            break;
        }
        if (f[1].revents != 0) break;
        i = 2;
        channel = b.channels;
        while (channel) |p| : (channel = p.next) {
            const events = f[i + 1].revents;
            i += 2;
            if (p.phase == .connecting and events != 0) {
                var socket_error: c_int = 0;
                var n: linux.socklen_t = @sizeOf(c_int);
                if (linux.errno(linux.getsockopt(p.remote_fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&socket_error), &n)) != .SUCCESS or
                    socket_error != 0 or events & linux.POLL.OUT == 0)
                {
                    p.nextAddress(b) catch p.fail();
                } else p.startTls(b) catch p.fail();
            } else if (events & (linux.POLL.ERR | linux.POLL.NVAL) != 0) {
                p.fail();
            } else if (events & (linux.POLL.HUP | poll_rdhup) != 0) {
                // Latch terminal readiness so permanently ready HUP cannot
                // spin. Finite visits drain the bounded kernel tail.
                p.terminal |= events & (linux.POLL.HUP | poll_rdhup);
            }
        }
        if (f[0].revents & (linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0) break;
        // acceptOne can resize polls, invalidating f.
        if (f[0].revents & linux.POLL.IN != 0) b.acceptOne();
    }
    var channel = b.channels;
    while (channel) |p| : (channel = p.next) p.close();
}

fn samePath(b: *const HttpsBridge) bool {
    const directory_stat = b.directory_stat orelse return false;
    const path_stat = b.path_stat orelse return false;
    var st: c.struct_stat = undefined;
    if (c.lstat(@ptrCast(&b.directory), &st) != 0 or
        st.st_mode & linux.S.IFMT != linux.S.IFDIR or st.st_uid != linux.getuid() or
        st.st_mode & 0o777 != 0o700 or st.st_dev != directory_stat.st_dev or st.st_ino != directory_stat.st_ino) return false;
    return c.lstat(@ptrCast(&b.path), &st) == 0 and
        st.st_mode & linux.S.IFMT == linux.S.IFSOCK and st.st_uid == linux.getuid() and
        st.st_mode & 0o777 == 0o600 and st.st_dev == path_stat.st_dev and st.st_ino == path_stat.st_ino;
}

/// Nonblocking local dial only, not verified admission. The caller owns the fd
/// and must consume the four-byte status before handing it to WebSocket.
pub fn dial(b: *const HttpsBridge) !posix.fd_t {
    if (!b.samePath()) return error.HttpsLocalConnectFailed;
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.HttpsLocalConnectFailed;
    const fd: posix.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const sa: linux.sockaddr.un = .{ .path = b.path };
    if (linux.errno(linux.connect(fd, &sa, @sizeOf(@TypeOf(sa)))) != .SUCCESS or
        !samePeer(fd) or !b.samePath()) return error.HttpsLocalConnectFailed;
    return fd;
}

/// Destroy only after all callers and the worker have been collected. Never
/// closes an application fd, including one whose number has since been reused.
pub fn destroy(b: *HttpsBridge) void {
    var channel = b.channels;
    while (channel) |p| {
        const next = p.next;
        if (p.phase != .closed) p.close();
        b.alloc.destroy(p);
        channel = next;
    }
    if (b.listener >= 0) _ = linux.close(b.listener);
    var st: c.struct_stat = undefined;
    if (b.path_stat) |saved| {
        if (c.lstat(@ptrCast(&b.path), &st) == 0 and st.st_dev == saved.st_dev and st.st_ino == saved.st_ino)
            _ = linux.unlinkat(linux.AT.FDCWD, @ptrCast(&b.path), 0);
    }
    if (b.directory_stat) |saved| {
        if (c.lstat(@ptrCast(&b.directory), &st) == 0 and st.st_dev == saved.st_dev and st.st_ino == saved.st_ino)
            _ = linux.unlinkat(linux.AT.FDCWD, @ptrCast(&b.directory), linux.AT.REMOVEDIR);
    }
    c.SSL_CTX_free(b.ctx);
    b.alloc.free(b.polls);
    b.alloc.free(b.host);
    b.alloc.destroy(b);
}

/// Create on the HTTPS worker, outside the module mutex. Copies host for
/// OpenSSL; other inputs are borrowed until destroy. Null trust inputs use
/// OpenSSL's compiled defaults; empty inputs disable that trust source.
/// Caller owns the result.
pub fn create(
    alloc: std.mem.Allocator,
    runtime: [:0]const u8,
    host: []const u8,
    ca_file: ?[:0]const u8,
    ca_dir: ?[:0]const u8,
    addresses: []const std.Io.net.IpAddress,
) !*HttpsBridge {
    const b = try alloc.create(HttpsBridge);
    const owned_host = alloc.dupeSentinel(u8, host, 0) catch |err| {
        alloc.destroy(b);
        return err;
    };
    b.* = .{
        .alloc = alloc,
        .host = owned_host,
        .is_ip = if (std.Io.net.IpAddress.parse(host, 0)) |_| true else |_| false,
        .addresses = addresses,
    };
    errdefer b.destroy();
    if (addresses.len == 0 or runtime.len == 0 or runtime[0] != '/') return error.HttpsProviderFailed;
    const directory = std.mem.printSentinel(&b.directory, "{s}/monstar-XXXXXX", .{runtime}, 0) catch return error.HttpsProviderFailed;
    if (c.mkdtemp(directory) == null) return error.HttpsProviderFailed;
    var st: c.struct_stat = undefined;
    if (c.lstat(directory, &st) != 0) return error.HttpsProviderFailed;
    b.directory_stat = st;
    if (st.st_mode & 0o777 != 0o700 or st.st_uid != linux.getuid()) return error.HttpsProviderFailed;
    const path = std.mem.printSentinel(&b.path, "{s}/tls", .{directory}, 0) catch return error.HttpsProviderFailed;
    const fd = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(fd) != .SUCCESS) return error.HttpsProviderFailed;
    b.listener = @intCast(fd);
    const sa: linux.sockaddr.un = .{ .path = b.path };
    if (linux.errno(linux.bind(b.listener, @ptrCast(&sa), @sizeOf(@TypeOf(sa)))) != .SUCCESS or
        c.lstat(path, &st) != 0) return error.HttpsProviderFailed;
    b.path_stat = st;
    if (linux.errno(linux.chmod(path, 0o600)) != .SUCCESS or
        linux.errno(linux.listen(b.listener, c.SOMAXCONN)) != .SUCCESS or !b.samePath()) return error.HttpsProviderFailed;
    b.ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.HttpsProviderFailed;
    c.SSL_CTX_set_verify(b.ctx, c.SSL_VERIFY_PEER, null);
    if (c.SSL_CTX_set_min_proto_version(b.ctx, c.TLS1_2_VERSION) == 0 or
        c.SSL_CTX_set_max_proto_version(b.ctx, c.TLS1_3_VERSION) == 0) return error.HttpsProviderFailed;
    _ = c.SSL_CTX_set_options(b.ctx, ssl_op_no_compression | ssl_op_no_renegotiation);
    _ = c.SSL_CTX_set_max_early_data(b.ctx, 0);
    // Use the owner's captured choices, not OpenSSL's environment lookup.
    // Missing compiled defaults are allowed, as in its default-path loader;
    // loading defaults is not evidence that usable roots exist.
    const file = if (ca_file) |s| s.ptr else c.X509_get_default_cert_file();
    const dir = if (ca_dir) |s| s.ptr else c.X509_get_default_cert_dir();
    if (file[0] != 0 and c.SSL_CTX_load_verify_file(b.ctx, file) == 0 and ca_file != null) return error.HttpsProviderFailed;
    if (dir[0] != 0 and c.SSL_CTX_load_verify_dir(b.ctx, dir) == 0 and ca_dir != null) return error.HttpsProviderFailed;
    c.ERR_clear_error();
    b.polls = try alloc.alloc(linux.pollfd, 2);
    return b;
}

/// Monotonic milliseconds, shared with the factory's existing timeout policy.
pub fn now() i64 {
    var t: linux.timespec = undefined;
    if (linux.clock_gettime(.MONOTONIC, &t) != 0) std.process.abort();
    return @as(i64, t.sec) * 1000 + @divTrunc(t.nsec, 1000000);
}
