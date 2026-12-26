//! One target-bound Rex SSH transport. The transport owns its shared helper
//! and supervisor; callers receive only connected fds. Ready supplies
//! an immutable route, while later state reports only change open eligibility.
//! Prompt snapshots own display data and opaque local identities, never App
//! pointers. Loss and shutdown are tombstones, not permission to spawn again.
const SshTunnel = @This();
const std = @import("std");
const launch = @import("ssh_launch.zig");
const linux = std.os.linux;
const posix = std.posix;
const Io = std.Io;

var registry_mutex: std.atomic.Mutex = .unlocked;
var active: ?*SshTunnel = null;
var next_identity: u64 = 1;
var exit_registered = false;
extern "c" fn atexit(callback: *const fn () callconv(.c) void) c_int;

alloc: std.mem.Allocator,
io: std.Io,
runtime: ?*std.Io.Threaded = null,
owned_stop: ?*StopState = null,
owns_notify: bool = false,
retained: bool = false,
retiring: bool = false,
openers: usize = 0,
started: bool = false,
inputs: launch.Inputs,
target: []const u8,
identity: u64,
registration: u64,
notify_fd: linux.fd_t,
control_wake: linux.fd_t,
revoke_wake: linux.fd_t,
startup: WaitContext,
thread: ?std.Thread = null,
mutex: std.atomic.Mutex = .unlocked,
phase: enum { starting, prepared, lost, closing, collected } = .starting,
availability: enum { usable, reconnecting, unsupported } = .usable,
failure: ?Failure = null,
refusal: ?Failure = null,
stop_requested: bool = false,
registration_live: bool = true,
route: ?Route = null,
next_challenge: u64 = 1,
offered: ?u64 = null,
prompts: std.StringHashMapUnmanaged(Prompt) = .empty,
waiters: ?*Waiter = null,
revoke_waiters: ?*Waiter = null,
active_registration: ?u64 = null,
active_started: bool = false,

const Route = struct { path: []const u8, mode: Mode };
const Mode = enum { forward, stdio };
pub const Failure = struct {
    category: enum { cancelled, deadline, preparation_rejected, preparation_interrupted, resource, carrier_lost },
    phase: enum { launch, preparation, established },
    cause: anyerror,
    launch_stage: ?launch.Stage = null,
    errno: ?linux.E = null,
    detail: [192]u8 = @splat(0),
    detail_len: usize = 0,

    fn init(err: anyerror, prepared: bool) Failure {
        return .{
            .category = switch (err) {
                error.Cancelled => .cancelled,
                error.DeadlineExceeded => .deadline,
                error.OutOfMemory, error.SystemResources, error.ThreadQuotaExceeded, error.PipeFailed, error.ForkFailed, error.RelocateFailed, error.FlagsFailed, error.SignalMaskFailed => .resource,
                error.HelperNotFound, error.HelperExecFailed, error.ChildSetupFailed, error.InvalidLaunchStatus, error.IncompatibleHelper, error.InvalidHelperRoute, error.InvalidHelperReport, error.PreparationRejected, error.AuthenticationRequired => .preparation_rejected,
                else => if (prepared) .carrier_lost else .preparation_interrupted,
            },
            .phase = if (prepared) .established else .preparation,
            .cause = err,
        };
    }

    fn setDetail(self: *Failure, detail: []const u8) void {
        // Only static allowlisted text/error names enter this record.
        self.detail_len = @min(detail.len, self.detail.len);
        @memcpy(self.detail[0..self.detail_len], detail[0..self.detail_len]);
    }
};
pub const Kind = enum { confirm, secret, message };
pub const Challenge = struct {
    attachment: u64,
    registration: u64,
    serial: u64,
    kind: Kind,
    text: []u8,
    target: []u8,

    pub fn deinit(self: *Challenge, alloc: std.mem.Allocator) void {
        alloc.free(self.text);
        alloc.free(self.target);
    }
};

pub const Options = struct {
    /// One absolute preparation budget, including authentication. Null keeps
    /// the existing no-timeout policy. Established prompts have no deadline.
    startup_deadline: ?std.Io.Clock.Timestamp = null,
};

fn lockRegistry() void {
    while (!registry_mutex.tryLock()) std.Thread.yield() catch {};
}

fn onExit() callconv(.c) void {
    if (active) |tunnel| tunnel.release();
}

/// Caller holds registry_mutex. Captures all inputs and owns its Io backing;
/// neither the calling client nor its environment is borrowed by the worker.
fn shared(environ: std.process.Environ, target: []const u8, options: Options) !*SshTunnel {
    if (active) |tunnel| {
        if (tunnel.retiring) return error.CarrierClosed;
        if (!std.mem.eql(u8, target, tunnel.target)) return error.SshTargetMismatch;
        return tunnel;
    }
    if (next_identity >= std.math.maxInt(u64) - 1) return error.IdentityExhausted;
    const alloc = std.heap.page_allocator;
    const runtime = try alloc.create(std.Io.Threaded);
    errdefer alloc.destroy(runtime);
    runtime.* = .init(alloc, .{});
    errdefer runtime.deinit();
    const io = runtime.io();
    const stop = try alloc.create(StopState);
    errdefer alloc.destroy(stop);
    stop.* = try .init(io);
    errdefer stop.deinit();
    const notify_fd = try eventFd();
    errdefer _ = linux.close(notify_fd);
    var cwd: [std.fs.max_path_bytes]u8 = undefined;
    if (linux.errno(linux.getcwd(&cwd, cwd.len)) != .SUCCESS) return error.HelperDirectoryFailed;
    const tunnel = try alloc.create(SshTunnel);
    errdefer alloc.destroy(tunnel);
    tunnel.* = try init(alloc, io, environ, target, std.mem.sliceTo(&cwd, 0), next_identity, next_identity + 1, notify_fd, .{ .stop = stop, .deadline = options.startup_deadline });
    errdefer tunnel.deinit();
    if (!exit_registered) {
        if (atexit(onExit) != 0) return error.LocalResourceFailure;
        exit_registered = true;
    }
    tunnel.runtime = runtime;
    tunnel.owned_stop = stop;
    tunnel.owns_notify = true;
    tunnel.registration_live = false;
    next_identity += 2;
    active = tunnel;
    return tunnel;
}

/// Retain transport backing for authentication interaction and post-terminal
/// lifetime. Does not start the helper. Release after interaction and socket
/// borrowers end. Factory callers do not need to retain or register a Client.
pub fn retain(environ: std.process.Environ, target: []const u8, options: Options) !*SshTunnel {
    lockRegistry();
    defer registry_mutex.unlock();
    const tunnel = try shared(environ, target, options);
    if (tunnel.retained) return error.InteractionAlreadyAttached;
    tunnel.retained = true;
    tunnel.lock();
    tunnel.registration_live = true;
    tunnel.mutex.unlock();
    return tunnel;
}

/// Return a fresh caller-owned blocking Unix fd and HTTP authority. Concurrent
/// calls share one lazy helper; failure remains sticky until explicit release
/// or process exit. Authentication is delivered through the separate retained
/// interaction handle. No Client registration or caller Io storage is retained.
/// Without an interaction owner, a prompt fails with AuthenticationRequired.
pub fn connect(io: std.Io, target: []const u8) !struct { fd: linux.fd_t, host: []const u8 } {
    try io.checkCancel();
    const environment: std.process.Environ = .{ .block = .{ .slice = std.mem.span(std.c.environ) } };
    lockRegistry();
    const tunnel = shared(environment, target, .{}) catch |err| {
        registry_mutex.unlock();
        return err;
    };
    tunnel.openers += 1;
    if (!tunnel.started) {
        tunnel.started = true;
        tunnel.start();
    }
    registry_mutex.unlock();
    defer {
        lockRegistry();
        tunnel.openers -= 1;
        registry_mutex.unlock();
    }
    const context: WaitContext = .{ .stop = tunnel.startup.stop, .deadline = tunnel.startup.deadline, .caller_io = io };
    const path = try tunnel.prepare(&context);
    const fd = try dialRoute(io, path, &context);
    errdefer _ = linux.close(fd);
    try tunnel.checkReady(&context);
    return .{ .fd = fd, .host = "localhost" };
}

/// Seal acquisition, cancel preparation, collect all opens and the helper,
/// then free backing. App releases only after its actual borrowers finish.
pub fn release(self: *SshTunnel) void {
    lockRegistry();
    std.debug.assert(active == self and !self.retiring);
    self.retiring = true;
    registry_mutex.unlock();
    self.requestStop();
    while (true) {
        lockRegistry();
        const idle = self.openers == 0;
        registry_mutex.unlock();
        if (idle) break;
        var empty: [0]linux.pollfd = .{};
        _ = linux.poll(&empty, 0, 1);
    }
    self.stopAndJoin();
    lockRegistry();
    defer registry_mutex.unlock();
    self.deinit();
    self.alloc.destroy(self);
    active = null;
}

const Prompt = struct {
    serial: u64,
    kind: ?Kind,
    text: []u8,
    disposition: enum { waiting, answer, cancel, writing, sent },
    command: ?[]u8 = null,
};

const Waiter = struct { fd: linux.fd_t, next: ?*Waiter = null };

/// Creates stable backing and captures launch inputs; it does not start a child.
/// `startup.stop`, Io, and notify_fd remain live through supervisor join.
pub fn init(alloc: std.mem.Allocator, io: std.Io, environ: std.process.Environ, target: []const u8, cwd: []const u8, identity: u64, registration: u64, notify_fd: linux.fd_t, startup: WaitContext) !SshTunnel {
    std.debug.assert(identity != 0 and registration != 0 and identity != registration);
    try startup.check(io);
    if (!std.mem.startsWith(u8, target, "ssh://") or std.mem.indexOfScalar(u8, target, 0) != null) return error.InvalidEndpoint;
    var inputs = try launch.Inputs.init(alloc, environ, &.{ "rex", "__internal", "ssh-tunnel", target }, cwd);
    errdefer inputs.deinit();
    const owned_target = try alloc.dupe(u8, target);
    errdefer alloc.free(owned_target);
    const wake = try eventFd();
    errdefer _ = linux.close(wake);
    const revoke_wake = try eventFd();
    return .{ .alloc = alloc, .io = io, .inputs = inputs, .target = owned_target, .identity = identity, .registration = registration, .notify_fd = notify_fd, .control_wake = wake, .revoke_wake = revoke_wake, .startup = startup };
}

/// Must be called once on address-stable storage before admitting borrowers.
/// Thread-start failure is retained as a failed tombstone.
pub fn start(self: *SshTunnel) void {
    std.debug.assert(self.thread == null);
    self.thread = std.Thread.spawn(.{}, supervise, .{self}) catch |err| {
        self.lock();
        defer self.mutex.unlock();
        self.loseLocked(err);
        return;
    };
}

pub fn requestStop(self: *SshTunnel) void {
    if (self.owned_stop != null) self.startup.stop.request(self.io, .Cancelled);
    self.lock();
    self.stop_requested = true;
    self.wakeWaitersLocked();
    self.mutex.unlock();
    bump(self.control_wake);
    bump(self.notify_fd);
}

/// Collect the transport's supervisor after requesting shutdown.
pub fn stopAndJoin(self: *SshTunnel) void {
    self.requestStop();
    if (self.thread) |thread| thread.join();
    self.thread = null;
}

/// After worker/supervisor joins and every lookup/open/registration has ended.
pub fn deinit(self: *SshTunnel) void {
    std.debug.assert(self.thread == null and self.waiters == null and self.revoke_waiters == null);
    self.clearPrompts();
    self.prompts.deinit(self.alloc);
    if (self.route) |route| self.alloc.free(route.path);
    self.inputs.deinit();
    self.alloc.free(self.target);
    _ = linux.close(self.control_wake);
    _ = linux.close(self.revoke_wake);
    if (self.owns_notify) _ = linux.close(self.notify_fd);
    if (self.owned_stop) |stop| {
        stop.deinit();
        self.alloc.destroy(stop);
    }
    if (self.runtime) |runtime| {
        runtime.deinit();
        self.alloc.destroy(runtime);
    }
}

/// Wait for initial preparation, but never wait through known unavailability.
/// Returned route is private, immutable and borrowed through the enclosing
/// helper lifetime. Dialing must recheck eligibility before publishing its fd.
pub fn prepare(self: *SshTunnel, context: *const WaitContext) ![]const u8 {
    try context.check(self.io);
    var waiter: Waiter = .{ .fd = try eventFd() };
    defer _ = linux.close(waiter.fd);
    try self.lockContext(context);
    waiter.next = self.waiters;
    self.waiters = &waiter;
    self.mutex.unlock();
    defer {
        self.lock();
        var link = &self.waiters;
        while (link.*) |node| {
            if (node == &waiter) {
                link.* = node.next;
                break;
            }
            link = &node.next;
        }
        self.mutex.unlock();
    }
    while (true) {
        try context.check(self.io);
        try self.lockContext(context);
        const state = self.eligibilityLocked();
        const path = if (self.route) |route| route.path else null;
        const starting = self.phase == .starting;
        const stopping = self.stop_requested;
        self.mutex.unlock();
        if (stopping) return error.CarrierClosed;
        if (starting) state catch |err| {
            if (err != error.CarrierUnavailable) return err;
        };
        if (!starting) {
            try state;
            try context.check(self.io);
            return path.?;
        }
        // Each waiter owns a separate eventfd, so another opener cannot steal
        // its readiness notification. Context stop remains sticky.
        var fds = [_]std.posix.pollfd{.{ .fd = waiter.fd, .events = linux.POLL.IN, .revents = 0 }};
        try waitForActivity(self.io, context, &fds);
        drain(waiter.fd);
    }
}

pub fn checkReady(self: *SshTunnel, context: *const WaitContext) !void {
    try context.check(self.io);
    try self.lockContext(context);
    defer self.mutex.unlock();
    try self.eligibilityLocked();
    try context.check(self.io);
}

/// Returns an owned value containing only typed/static diagnostics, never raw
/// JSON, argv or stderr. Temporary route reports are not permanent failures.
pub fn failureInfo(self: *SshTunnel) ?Failure {
    self.lock();
    defer self.mutex.unlock();
    return self.failure;
}

/// Readable when authentication or helper state changes. Borrowed until release.
pub fn notificationFd(self: *const SshTunnel) linux.fd_t {
    return self.notify_fd;
}

pub fn acknowledgeNotifications(self: *SshTunnel) void {
    drain(self.notify_fd);
}

/// True only when the owner or authentication dialog cancelled initial setup.
/// Established authentication cancellation does not mean the terminal ended.
pub fn preparationCancelled(self: *SshTunnel) bool {
    self.lock();
    defer self.mutex.unlock();
    return self.route == null and self.stop_requested;
}

fn eligibilityLocked(self: *SshTunnel) !void {
    if (self.stop_requested) return error.CarrierClosed;
    switch (self.phase) {
        .lost, .collected => return if (self.failure) |failure| failure.cause else error.CarrierLost,
        .closing => return error.CarrierClosed,
        .starting => return if (self.availability == .unsupported) error.UnsupportedHelperOutput else error.CarrierUnavailable,
        .prepared => switch (self.availability) {
            .usable => {},
            .reconnecting => return error.CarrierUnavailable,
            .unsupported => return error.UnsupportedHelperOutput,
        },
    }
}

/// An owned snapshot for the originating registration only. No raw wire ID or
/// process identity leaves the helper. A live action is checked with isCurrent.
pub fn currentPrompt(self: *SshTunnel, alloc: std.mem.Allocator) !?Challenge {
    self.lock();
    defer self.mutex.unlock();
    if (!self.registration_live or self.failure != null or self.stop_requested) return null;
    if (self.phase == .starting) self.startup.check(self.io) catch return null;
    const serial = self.offered orelse return null;
    var it = self.prompts.valueIterator();
    while (it.next()) |prompt| if (prompt.serial == serial and prompt.disposition == .waiting) {
        const text = try alloc.dupe(u8, prompt.text);
        errdefer alloc.free(text);
        return .{ .attachment = self.identity, .registration = self.registration, .serial = serial, .kind = prompt.kind.?, .text = text, .target = try alloc.dupe(u8, self.target) };
    };
    return null;
}

pub fn isCurrent(self: *SshTunnel, attachment: u64, registration: u64, serial: u64) bool {
    self.lock();
    defer self.mutex.unlock();
    if (self.phase == .starting) self.startup.check(self.io) catch return false;
    return self.registration_live and self.failure == null and !self.stop_requested and self.identity == attachment and self.registration == registration and self.offered == serial;
}

/// Allocation-free failure path when the originating UI cannot copy/display.
pub fn cancelOffered(self: *SshTunnel) void {
    self.lock();
    defer self.mutex.unlock();
    self.cancelOfferedLocked();
}

fn cancelOfferedLocked(self: *SshTunnel) void {
    const serial = self.offered orelse return;
    var it = self.prompts.valueIterator();
    while (it.next()) |prompt| if (prompt.serial == serial and prompt.disposition == .waiting) {
        prompt.disposition = .cancel;
        break;
    };
    self.offered = null;
    if (self.phase == .starting) {
        self.stop_requested = true;
        self.startup.stop.request(self.io, .Cancelled);
    }
    self.wakeWaitersLocked();
    bump(self.control_wake);
    bump(self.notify_fd);
}

/// Copies a reply before return. Null means cancellation. Accepted delivery is
/// not authentication. Stale or withdrawn replies produce no command.
pub fn reply(self: *SshTunnel, attachment: u64, registration: u64, serial: u64, answer: ?[]const u8) !bool {
    self.lock();
    if (self.phase == .starting) self.startup.check(self.io) catch {
        self.mutex.unlock();
        return false;
    };
    if (!self.registration_live or self.failure != null or self.stop_requested or attachment != self.identity or registration != self.registration or self.offered != serial) {
        self.mutex.unlock();
        return false;
    }
    var wire_id: ?[]u8 = null;
    var it = self.prompts.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.serial != serial or entry.value_ptr.disposition != .waiting) continue;
        wire_id = self.alloc.dupe(u8, entry.key_ptr.*) catch |err| {
            self.cancelOfferedLocked();
            self.mutex.unlock();
            return err;
        };
        break;
    }
    self.mutex.unlock();
    const id = wire_id orelse return false;
    defer self.alloc.free(id);
    // Content-dependent counting/allocation/encoding cannot hold up loss,
    // revocation or pipe service. No second raw-answer copy is retained.
    const command = (if (answer) |text| encodeAnswer(self.alloc, id, text) else encodeCancel(self.alloc, id)) catch |err| {
        self.lock();
        if (self.identity == attachment and self.registration == registration and self.offered == serial) self.cancelOfferedLocked();
        self.mutex.unlock();
        return err;
    };
    var transferred = false;
    defer if (!transferred) wipeFree(self.alloc, command);
    self.lock();
    defer self.mutex.unlock();
    if (self.phase == .starting) self.startup.check(self.io) catch return false;
    if (!self.registration_live or self.failure != null or self.stop_requested or attachment != self.identity or registration != self.registration or self.offered != serial) return false;
    const prompt = self.prompts.getPtr(id) orelse return false;
    if (prompt.serial != serial or prompt.disposition != .waiting) return false;
    prompt.command = command;
    prompt.disposition = .answer;
    transferred = true;
    self.offered = null;
    if (answer == null and self.phase == .starting) {
        self.stop_requested = true;
        self.startup.stop.request(self.io, .Cancelled);
    }
    self.wakeWaitersLocked();
    bump(self.control_wake);
    bump(self.notify_fd);
    return true;
}

/// Revokes UI use without ending healthy independent connections. Completes
/// only after any already-started command resolves or its channel is retired.
/// The single originating App serializes calls; backing is preprovisioned so
/// teardown needs no fallible acquisition or UI dispatch.
pub fn detachPromptSink(self: *SshTunnel) void {
    var waiter: Waiter = .{ .fd = self.revoke_wake };
    self.lock();
    waiter.next = self.revoke_waiters;
    self.revoke_waiters = &waiter;
    self.registration_live = false;
    self.offered = null;
    var it = self.prompts.valueIterator();
    while (it.next()) |prompt| {
        if (prompt.disposition == .waiting or prompt.disposition == .answer or
            (prompt.disposition == .writing and !self.active_started))
        {
            if (prompt.command) |command| wipeFree(self.alloc, command);
            prompt.command = null;
            prompt.disposition = .cancel;
        }
    }
    if (self.phase == .starting) {
        self.stop_requested = true;
        self.startup.stop.request(self.io, .Cancelled);
    }
    self.mutex.unlock();
    defer {
        self.lock();
        var link = &self.revoke_waiters;
        while (link.*) |node| {
            if (node == &waiter) {
                link.* = node.next;
                break;
            }
            link = &node.next;
        }
        self.mutex.unlock();
    }
    bump(self.control_wake);
    while (true) {
        self.lock();
        const command_active = self.active_registration != null;
        self.mutex.unlock();
        if (!command_active) return;
        var fds = [_]linux.pollfd{.{ .fd = waiter.fd, .events = linux.POLL.IN }};
        _ = linux.poll(&fds, 1, -1);
        drain(waiter.fd);
    }
}

const StartupCheck = struct {
    tunnel: *SshTunnel,
    pub fn check(self: StartupCheck) !void {
        self.tunnel.startup.check(self.tunnel.io) catch |err| return self.fail(err, .status, null);
        self.tunnel.lock();
        defer self.tunnel.mutex.unlock();
        if (self.tunnel.stop_requested) {
            self.tunnel.loseLocked(error.Cancelled);
            return error.Cancelled;
        }
    }

    pub fn fail(self: StartupCheck, err: anyerror, stage: launch.Stage, errno: ?linux.E) anyerror {
        self.tunnel.lock();
        defer self.tunnel.mutex.unlock();
        if (self.tunnel.failure == null) {
            self.tunnel.loseLocked(err);
            self.tunnel.failure.?.phase = .launch;
            self.tunnel.failure.?.launch_stage = stage;
            self.tunnel.failure.?.errno = errno;
        }
        return err;
    }

    pub fn wait(self: StartupCheck, fd: linux.fd_t, events: i16, wake_fd: linux.fd_t, child: *const launch.Child) !void {
        try self.check();
        var fds = [_]std.posix.pollfd{
            .{ .fd = fd, .events = events, .revents = 0 },
            .{ .fd = wake_fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = child.pidfd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = self.tunnel.startup.stop.wake_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        var ns: i96 = if (child.pidfd < 0) 50 * std.time.ns_per_ms else std.math.maxInt(i64);
        if (self.tunnel.startup.deadline) |end| ns = @min(ns, end.raw.nanoseconds - std.Io.Clock.Timestamp.now(self.tunnel.io, .awake).raw.nanoseconds);
        if (ns <= 0) return self.check();
        const timeout: std.posix.timespec = .{ .sec = @intCast(@divTrunc(ns, std.time.ns_per_s)), .nsec = @intCast(@mod(ns, std.time.ns_per_s)) };
        _ = std.posix.ppoll(&fds, &timeout, null) catch |err| switch (err) {
            error.SignalInterrupt => return self.check(),
            else => return self.fail(error.PollFailed, .status, null),
        };
        drain(wake_fd);
        try self.check();
    }

    pub fn shutdown(self: StartupCheck, child: *launch.Child) void {
        self.tunnel.shutdown(child, null, 0);
    }
};

fn supervise(self: *SshTunnel) void {
    self.service() catch |err| {
        self.lock();
        self.loseLocked(err);
        self.mutex.unlock();
    };
}

fn service(self: *SshTunnel) !void {
    var child = try launch.start(&self.inputs, self.control_wake, StartupCheck{ .tunnel = self });
    try self.drive(&child);
}

fn drive(self: *SshTunnel, child: *launch.Child) !void {
    var command: Command = .{};
    defer if (command.bytes) |bytes| wipeFree(self.alloc, bytes);
    defer self.shutdown(child, command.bytes, command.offset);
    self.driveLoop(child, &command) catch |err| {
        self.lock();
        self.loseLocked(err);
        self.mutex.unlock();
        return err;
    };
}

const Command = struct { bytes: ?[]u8 = null, offset: usize = 0 };

fn driveLoop(self: *SshTunnel, child: *launch.Child, command: *Command) !void {
    var partial: std.ArrayList(u8) = .empty;
    defer partial.deinit(self.alloc);
    var retirement_end: ?i64 = null;
    while (true) {
        drain(self.control_wake);
        self.lock();
        const stop = self.stop_requested or self.failure != null;
        const starting = self.phase == .starting;
        var command_live = self.registration_live;
        if (self.active_registration) |serial| {
            var found = false;
            var it = self.prompts.valueIterator();
            while (it.next()) |prompt| if (prompt.serial == serial) {
                found = true;
                break;
            };
            command_live = command_live and found;
        }
        self.mutex.unlock();
        if (stop) return;
        if (starting) try self.startup.check(self.io);
        if (!command_live and command.bytes != null) {
            if (retirement_end == null) retirement_end = monotonicMs() + 250;
            if (monotonicMs() >= retirement_end.?) return error.CommandRetirementFailed;
        }
        if (command.bytes == null) {
            self.lock();
            command.bytes = self.takeCommandLocked() catch |err| {
                self.mutex.unlock();
                return err;
            };
            self.mutex.unlock();
            command.offset = 0;
        }
        var progressed = false;
        if (command.bytes) |bytes| {
            const rc = (try self.writeCommand(child.stdin, bytes, command.offset)) orelse {
                wipeFree(self.alloc, bytes);
                command.bytes = null;
                continue;
            };
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.HelperCommandFailed;
                    command.offset += rc;
                    progressed = true;
                    if (command.offset == bytes.len) {
                        wipeFree(self.alloc, bytes);
                        command.bytes = null;
                        retirement_end = null;
                        self.lock();
                        self.active_registration = null;
                        self.wakeRevokeLocked();
                        self.mutex.unlock();
                    }
                },
                .INTR, .AGAIN => {},
                else => return error.HelperCommandFailed,
            }
        }
        // One bounded chunk per turn, including after readiness. stderr is
        // drained and discarded, never retained as an accidental secret log.
        var scratch: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        const stderr_rc = linux.read(child.stderr, &scratch, scratch.len);
        if (linux.errno(stderr_rc) == .SUCCESS and stderr_rc > 0) progressed = true;
        if (linux.errno(stderr_rc) == .SUCCESS and stderr_rc == 0) launch.close(&child.stderr);
        if (std.mem.indexOfScalar(u8, partial.items, '\n')) |end| {
            const line = std.mem.trimEnd(u8, partial.items[0..end], "\r");
            try self.observe(line);
            const rest = partial.items.len - end - 1;
            std.mem.copyForwards(u8, partial.items[0..rest], partial.items[end + 1 ..]);
            partial.shrinkRetainingCapacity(rest);
            progressed = true;
        } else {
            const rc = linux.read(child.stdout, &scratch, scratch.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return if (partial.items.len == 0) error.HelperEof else error.TruncatedHelperReport;
                    try partial.appendSlice(self.alloc, scratch[0..rc]);
                    progressed = true;
                },
                .INTR, .AGAIN => {},
                else => return error.HelperReadFailed,
            }
        }
        if (child.exited()) return error.HelperExited;
        if (progressed) continue;
        var fds = [_]std.posix.pollfd{
            .{ .fd = self.control_wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = child.stdout, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = child.stderr, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = if (command.bytes != null) child.stdin else -1, .events = linux.POLL.OUT, .revents = 0 },
            .{ .fd = child.pidfd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = if (starting) self.startup.stop.wake_fd else -1, .events = linux.POLL.IN, .revents = 0 },
        };
        if (child.pidfd >= 0 and retirement_end == null) {
            try waitForActivity(self.io, if (starting) &self.startup else null, &fds);
        } else {
            // pidfd is optional. A bounded non-reaping waitid observation is
            // the fallback; startup still shares its real wake and deadline.
            var ns: i96 = 50 * std.time.ns_per_ms;
            if (starting) {
                try self.startup.check(self.io);
                if (self.startup.deadline) |end| ns = @min(ns, end.raw.nanoseconds - std.Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds);
            }
            if (retirement_end) |end| ns = @min(ns, @as(i96, @max(0, end - monotonicMs())) * std.time.ns_per_ms);
            if (ns <= 0) continue;
            const timeout: std.posix.timespec = .{ .sec = @intCast(@divTrunc(ns, std.time.ns_per_s)), .nsec = @intCast(@mod(ns, std.time.ns_per_s)) };
            _ = std.posix.ppoll(&fds, &timeout, null) catch |err| switch (err) {
                error.SignalInterrupt => continue,
                else => return error.PollFailed,
            };
        }
    }
}

fn takeCommandLocked(self: *SshTunnel) !?[]u8 {
    var it = self.prompts.iterator();
    while (it.next()) |entry| {
        const prompt = entry.value_ptr;
        switch (prompt.disposition) {
            .answer => {
                const command = prompt.command.?;
                prompt.command = null;
                prompt.disposition = .writing;
                self.active_registration = prompt.serial;
                self.active_started = false;
                return command;
            },
            .cancel => {
                const command = try encodeCancel(self.alloc, entry.key_ptr.*);
                prompt.disposition = .sent;
                return command;
            },
            else => {},
        }
    }
    return null;
}

fn writeCommand(self: *SshTunnel, fd: linux.fd_t, bytes: []const u8, offset: usize) !?usize {
    self.lock();
    defer self.mutex.unlock();
    if (self.phase == .starting) try self.startup.check(self.io);
    if (offset == 0) if (self.active_registration) |serial| {
        var eligible = false;
        if (self.registration_live and self.failure == null and !self.stop_requested) {
            var it = self.prompts.valueIterator();
            while (it.next()) |prompt| if (prompt.serial == serial and prompt.disposition == .writing) {
                eligible = true;
                break;
            };
        }
        if (!eligible) {
            self.active_registration = null;
            self.wakeRevokeLocked();
            return null;
        }
    };
    // The first nonblocking write and revoke/done arbitrate under one lock.
    // EAGAIN commits no bytes, so the next turn must revalidate again.
    const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
    if (linux.errno(rc) == .SUCCESS and rc > 0) self.active_started = true;
    return rc;
}

/// Parse only complete reports. Duplicate keys are rejected by the parser;
/// optional fields are ignored, while unknown values withhold new route use.
fn observe(self: *SshTunnel, line: []const u8) !void {
    var parsed = std.json.parseFromSlice(std.json.Value, self.alloc, line, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error" }) catch |err| return switch (err) {
        error.OutOfMemory => err,
        else => error.InvalidHelperReport,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidHelperReport;
    const value = parsed.value;
    const kind = try string(value, "type");
    self.lock();
    defer self.mutex.unlock();
    if (self.failure != null or self.stop_requested) return;
    if (std.mem.eql(u8, kind, "ready")) {
        const version = value.object.get("version") orelse return error.InvalidHelperReport;
        if (version != .integer) return error.InvalidHelperReport;
        if (version.integer != 1 or !std.mem.eql(u8, try string(value, "network"), "unix")) {
            if (self.route == null) return error.IncompatibleHelper;
            self.availability = .unsupported;
            self.wakeWaitersLocked();
            return;
        }
        const path = try string(value, "socket");
        const mode_text = try string(value, "mode");
        _ = try string(value, "host");
        _ = try string(value, "remote_socket");
        const mode = std.meta.stringToEnum(Mode, mode_text) orelse {
            self.availability = .unsupported;
            self.wakeWaitersLocked();
            return;
        };
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidHelperRoute;
        const resolved = try std.fs.path.resolve(self.alloc, &.{ self.inputs.cwd, path });
        errdefer self.alloc.free(resolved);
        _ = std.Io.net.UnixAddress.init(resolved) catch return error.InvalidHelperRoute;
        if (self.route) |route| {
            defer self.alloc.free(resolved);
            self.availability = if (mode == route.mode and std.mem.eql(u8, route.path, resolved)) .usable else .unsupported;
        } else {
            try self.startup.check(self.io);
            self.route = .{ .path = resolved, .mode = mode };
            self.phase = .prepared;
            self.availability = .usable;
        }
    } else if (std.mem.eql(u8, kind, "state")) {
        const state = try string(value, "state");
        const mode = std.meta.stringToEnum(Mode, try string(value, "mode"));
        if (std.mem.eql(u8, state, "refused")) self.refusal = try self.helperFailure(value, error.PreparationRejected);
        const route = self.route orelse {
            if (mode == null or !(std.mem.eql(u8, state, "ready") or std.mem.eql(u8, state, "reconnecting") or std.mem.eql(u8, state, "refused"))) self.availability = .unsupported;
            self.wakeWaitersLocked();
            return;
        };
        if (mode != route.mode) {
            self.availability = .unsupported;
        } else if (std.mem.eql(u8, state, "ready")) {
            self.availability = .usable;
        } else if (std.mem.eql(u8, state, "reconnecting") and route.mode == .forward) {
            self.availability = .reconnecting;
        } else if (!(std.mem.eql(u8, state, "refused") and route.mode == .stdio)) {
            self.availability = .unsupported;
        }
    } else if (std.mem.eql(u8, kind, "prompt")) {
        const id = try string(value, "id");
        const text = try string(value, "text");
        const prompt_kind = std.meta.stringToEnum(Kind, try string(value, "kind"));
        if (!self.registration_live and self.phase == .starting) return error.AuthenticationRequired;
        if (self.prompts.contains(id) or self.next_challenge == std.math.maxInt(u64)) return error.InvalidHelperReport;
        const owned_id = try self.alloc.dupe(u8, id);
        errdefer self.alloc.free(owned_id);
        const owned_text = try self.alloc.dupe(u8, text);
        errdefer self.alloc.free(owned_text);
        const serial = self.next_challenge;
        self.next_challenge += 1;
        const offer = self.registration_live and self.offered == null and prompt_kind != null;
        try self.prompts.put(self.alloc, owned_id, .{ .serial = serial, .kind = prompt_kind, .text = owned_text, .disposition = if (offer) .waiting else .cancel });
        if (offer) self.offered = serial;
        if (prompt_kind == null) self.availability = .unsupported;
        bump(self.notify_fd);
    } else if (std.mem.eql(u8, kind, "done")) {
        const id = try string(value, "id");
        _ = try string(value, "reason");
        if (self.prompts.fetchRemove(id)) |entry| {
            if (self.offered == entry.value.serial) self.offered = null;
            self.alloc.free(entry.key);
            self.disposePrompt(entry.value);
            bump(self.notify_fd);
        }
    } else if (std.mem.eql(u8, kind, "exit")) {
        if (self.failure == null) self.failure = try self.helperFailure(value, if (self.route == null) error.PreparationInterrupted else error.CarrierLost);
        self.loseLocked(self.failure.?.cause);
    } else {
        self.availability = .unsupported;
    }
    self.wakeWaitersLocked();
}

fn loseLocked(self: *SshTunnel, err: anyerror) void {
    if (self.failure == null) {
        self.failure = Failure.init(err, self.route != null);
        self.failure.?.setDetail(@errorName(err));
    }
    // A propagated service error can arrive after staged cleanup returned.
    // Its terminal cause must not undo the completed collection fact.
    if (self.phase != .collected) self.phase = .lost;
    self.offered = null;
    self.wakeWaitersLocked();
    bump(self.notify_fd);
}

fn helperFailure(self: *SshTunnel, value: std.json.Value, fallback: anyerror) !Failure {
    var failure = Failure.init(fallback, self.route != null);
    failure.setDetail("helper ended without a classified reason");
    if (value.object.get("reason") != null) _ = try string(value, "reason");
    if (value.object.get("error_kind") != null) {
        const kind = try string(value, "error_kind");
        if (std.mem.eql(u8, kind, "auth")) {
            failure.cause = if (self.route == null) error.PreparationRejected else fallback;
            failure.category = if (self.route == null) .preparation_rejected else failure.category;
            failure.setDetail("helper reported authentication refusal");
        } else failure.setDetail("helper reported an unclassified failure");
    }
    return failure;
}

fn wakeWaitersLocked(self: *SshTunnel) void {
    var waiter = self.waiters;
    while (waiter) |node| : (waiter = node.next) bump(node.fd);
}

fn wakeRevokeLocked(self: *SshTunnel) void {
    var waiter = self.revoke_waiters;
    while (waiter) |node| : (waiter = node.next) bump(node.fd);
}

fn shutdown(self: *SshTunnel, child: *launch.Child, outgoing: ?[]const u8, offset: usize) void {
    self.lock();
    const starting = self.route == null;
    if (self.failure == null) self.phase = .closing;
    self.offered = null;
    self.clearPrompts();
    self.wakeWaitersLocked();
    bump(self.notify_fd);
    self.mutex.unlock();
    var cap: ?i64 = null;
    if (starting) if (self.startup.deadline) |end| {
        const remaining = end.raw.nanoseconds - std.Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds;
        cap = monotonicMs() + @as(i64, @intCast(@divTrunc(@max(0, remaining), std.time.ns_per_ms)));
    };
    child.shutdown(outgoing, offset, cap);
    self.lock();
    self.active_registration = null;
    self.wakeRevokeLocked();
    self.phase = .collected;
    self.mutex.unlock();
}

fn clearPrompts(self: *SshTunnel) void {
    var it = self.prompts.iterator();
    while (it.next()) |entry| {
        self.alloc.free(entry.key_ptr.*);
        self.disposePrompt(entry.value_ptr.*);
    }
    self.prompts.clearRetainingCapacity();
}

fn disposePrompt(self: *SshTunnel, prompt: Prompt) void {
    self.alloc.free(prompt.text);
    if (prompt.command) |command| wipeFree(self.alloc, command);
}

fn lock(self: *SshTunnel) void {
    while (!self.mutex.tryLock()) std.Thread.yield() catch {};
}

fn lockContext(self: *SshTunnel, context: *const WaitContext) !void {
    while (!self.mutex.tryLock()) {
        try context.check(self.io);
        std.Thread.yield() catch {};
    }
    errdefer self.mutex.unlock();
    try context.check(self.io);
}

fn string(value: std.json.Value, key: []const u8) ![]const u8 {
    const field = value.object.get(key) orelse return error.InvalidHelperReport;
    if (field != .string or !std.unicode.utf8ValidateSlice(field.string)) return error.InvalidHelperReport;
    return field.string;
}

fn encodeAnswer(alloc: std.mem.Allocator, id: []const u8, answer: []const u8) ![]u8 {
    if (!std.unicode.utf8ValidateSlice(answer)) return error.InvalidAnswer;
    return encodeCommand(alloc, .{ .type = "answer", .id = id, .text = answer });
}

fn encodeCancel(alloc: std.mem.Allocator, id: []const u8) ![]u8 {
    return encodeCommand(alloc, .{ .type = "cancel", .id = id });
}

fn encodeCommand(alloc: std.mem.Allocator, value: anytype) ![]u8 {
    // Empty discard storage counts without retaining another secret copy.
    var count: std.Io.Writer.Discarding = .init(&.{});
    try std.json.Stringify.value(value, .{}, &count.writer);
    const len = count.fullCount();
    if (len >= 65536) return error.AnswerTooLarge;
    const result = try alloc.alloc(u8, @intCast(len + 1));
    errdefer wipeFree(alloc, result);
    var writer: std.Io.Writer = .fixed(result);
    try std.json.Stringify.value(value, .{}, &writer);
    try writer.writeByte('\n');
    std.debug.assert(writer.end == result.len);
    return result;
}

fn wipeFree(alloc: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    alloc.free(bytes);
}

fn eventFd() !linux.fd_t {
    const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(rc) != .SUCCESS) return error.EventFdFailed;
    return @intCast(rc);
}

fn bump(fd: linux.fd_t) void {
    const one: u64 = 1;
    _ = linux.write(fd, std.mem.asBytes(&one), @sizeOf(u64));
}

fn drain(fd: linux.fd_t) void {
    var value: u64 = undefined;
    _ = linux.read(fd, std.mem.asBytes(&value), @sizeOf(u64));
}

fn monotonicMs() i64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) @panic("monotonic clock unavailable");
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

const WaitError = error{ Cancelled, CarrierLost, DeadlineExceeded, ConnectionInterrupted, ConnectionConfigurationRejected, LocalResourceFailure, OutOfMemory };

const StopState = struct {
    reason: std.atomic.Value(enum(u8) { live, Cancelled, CarrierLost }) = .init(.live),
    wake_fd: posix.fd_t,

    fn init(_: Io) !StopState {
        const rc = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.LocalResourceFailure;
        return .{ .wake_fd = @intCast(rc) };
    }

    /// All waiters and signalers must have ended before destruction.
    fn deinit(self: *StopState) void {
        _ = linux.close(self.wake_fd);
    }

    fn request(self: *StopState, _: Io, reason: enum { Cancelled, CarrierLost }) void {
        _ = self.reason.cmpxchgStrong(.live, if (reason == .Cancelled) .Cancelled else .CarrierLost, .acq_rel, .acquire);
        const one: u64 = 1;
        while (true) {
            const rc = linux.write(self.wake_fd, std.mem.asBytes(&one), 8);
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => @panic("SSH interruption backing lost"),
            }
        }
    }

    fn check(self: *StopState, _: Io) WaitError!void {
        return switch (self.reason.load(.acquire)) {
            .live => {},
            .Cancelled => error.Cancelled,
            .CarrierLost => error.CarrierLost,
        };
    }
};

const WaitContext = struct {
    stop: *StopState,
    deadline: ?Io.Clock.Timestamp,
    caller_io: ?Io = null,

    fn check(self: *const WaitContext, io: Io) WaitError!void {
        if (self.caller_io) |caller| caller.checkCancel() catch return error.Cancelled;
        try self.stop.check(io);
        if (self.deadline) |end| {
            if (end.clock != .awake) return error.ConnectionConfigurationRejected;
            if (Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds >= end.raw.nanoseconds) return error.DeadlineExceeded;
        }
    }
};

/// The caller recomputes predicates and interests after EINTR or any wake.
fn waitForActivity(io: Io, context: ?*const WaitContext, extra: []posix.pollfd) WaitError!void {
    std.debug.assert(extra.len <= 6);
    var storage: [7]posix.pollfd = undefined;
    var end: ?i96 = null;
    const prefix: usize = @intFromBool(context != null);
    if (context) |ctx| {
        try ctx.check(io);
        storage[0] = .{ .fd = ctx.stop.wake_fd, .events = posix.POLL.IN, .revents = 0 };
        if (ctx.deadline) |value| end = value.raw.nanoseconds;
        // Io cancellation has no pollable fd. Keep only caller waits bounded;
        // the supervisor still sleeps on its own stop and helper descriptors.
        if (ctx.caller_io != null) {
            const check_at = Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds + 10 * std.time.ns_per_ms;
            end = @min(end orelse check_at, check_at);
        }
    }
    const fds = storage[0 .. prefix + extra.len];
    @memcpy(fds[prefix..], extra);
    var timeout: posix.timespec = undefined;
    if (end) |value| {
        const left = @max(0, value - Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds);
        timeout = .{ .sec = std.math.cast(isize, @divTrunc(left, std.time.ns_per_s)) orelse return error.LocalResourceFailure, .nsec = @intCast(@mod(left, std.time.ns_per_s)) };
    }
    _ = posix.ppoll(fds, if (end != null) &timeout else null, null) catch |err| switch (err) {
        error.SignalInterrupt => return,
        else => return error.LocalResourceFailure,
    };
    @memcpy(extra, fds[prefix..]);
    if (context) |ctx| try ctx.check(io);
    for (fds) |fd| if (fd.revents & posix.POLL.NVAL != 0) return error.LocalResourceFailure;
}

/// Returns a fresh owned, blocking Unix fd for the unchanged WebSocket.
/// Cancellation can retire only this unreturned descriptor.
fn dialRoute(io: Io, path: []const u8, context: *const WaitContext) !posix.fd_t {
    _ = try Io.net.UnixAddress.init(path);
    try context.check(io);
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.LocalResourceFailure;
    const fd: posix.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    var address: posix.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    @memcpy(address.path[0..path.len], path);
    const result = linux.connect(fd, @ptrCast(&address), @intCast(@offsetOf(posix.sockaddr.un, "path") + @min(path.len + 1, address.path.len)));
    switch (linux.errno(result)) {
        .SUCCESS => {},
        // A nonblocking Unix connect returns EAGAIN for a full listen queue;
        // no connection is in progress. Do not misreport POLLOUT as success.
        .AGAIN => return error.CarrierUnavailable,
        .INPROGRESS => {
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            while (true) {
                try waitForActivity(io, context, &fds);
                if (fds[0].revents == 0) continue;
                var socket_error: u32 = undefined;
                var len: posix.socklen_t = @sizeOf(u32);
                if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&socket_error), &len)) != .SUCCESS) return error.LocalResourceFailure;
                if (socket_error != 0) return error.ConnectionInterrupted;
                break;
            }
        },
        else => return error.ConnectionInterrupted,
    }
    try context.check(io);
    const flags = linux.fcntl(fd, posix.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return error.LocalResourceFailure;
    const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (linux.errno(linux.fcntl(fd, posix.F.SETFL, flags & ~nonblock)) != .SUCCESS) return error.LocalResourceFailure;
    try context.check(io);
    return fd;
}

test "factory preparation needs no Client and handles absent interaction, cancellation and expiry" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(dir);
    try tmp.dir.writeFile(io, .{
        .sub_path = "rex",
        .data = "#!/bin/sh\nprintf '%s\\n' '{\"type\":\"prompt\",\"id\":\"fixture\",\"kind\":\"secret\",\"text\":\"Disposable challenge\"}'; while IFS= read -r line; do :; done\n",
    });
    const executable = try std.fmt.allocPrintSentinel(alloc, "{s}/rex", .{dir}, 0);
    defer alloc.free(executable);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.chmod(executable, 0o700)));
    const path_env = try std.fmt.allocPrintSentinel(alloc, "PATH={s}", .{dir}, 0);
    defer alloc.free(path_env);
    const envp = [_:null]?[*:0]const u8{path_env};
    const environ: std.process.Environ = .{ .block = .{ .slice = &envp } };
    const Open = struct {
        result: ?anyerror = null,
        fn run(self: *@This()) void {
            const connection = connect(std.testing.io, "ssh://fixture") catch |err| {
                self.result = err;
                return;
            };
            _ = linux.close(connection.fd);
        }
    };
    for ([_]enum { no_interaction, owner_cancel, dialog_cancel, deadline }{ .no_interaction, .owner_cancel, .dialog_cancel, .deadline }) |scenario| {
        const tunnel = if (scenario == .no_interaction) capture: {
            // Capture a private fixture environment without attaching an
            // interaction owner. connect must not require Client registration.
            lockRegistry();
            defer registry_mutex.unlock();
            break :capture try shared(environ, "ssh://fixture", .{});
        } else try retain(environ, "ssh://fixture", .{
            .startup_deadline = if (scenario == .deadline) std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(500) }) else null,
        });
        defer tunnel.release();
        var open: Open = .{};
        const thread = try std.Thread.spawn(.{}, Open.run, .{&open});
        var joined = false;
        defer if (!joined) thread.join();
        errdefer tunnel.requestStop();
        if (scenario == .no_interaction) {
            thread.join();
            joined = true;
            try std.testing.expectEqual(error.AuthenticationRequired, open.result.?);
            try std.testing.expectEqual(null, try tunnel.currentPrompt(alloc));
            continue;
        }
        const guard = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(5) });
        var prompt: ?Challenge = null;
        while (prompt == null) {
            try std.testing.expect(std.Io.Clock.Timestamp.now(io, .awake).compare(.lt, guard));
            prompt = try tunnel.currentPrompt(alloc);
            if (prompt == null) {
                var fds = [_]std.posix.pollfd{.{ .fd = tunnel.notificationFd(), .events = linux.POLL.IN, .revents = 0 }};
                _ = try std.posix.poll(&fds, 20);
                tunnel.acknowledgeNotifications();
            }
        }
        defer prompt.?.deinit(alloc);
        try std.testing.expectEqual(Kind.secret, prompt.?.kind);
        switch (scenario) {
            .owner_cancel => tunnel.requestStop(),
            .dialog_cancel => try std.testing.expect(try tunnel.reply(prompt.?.attachment, prompt.?.registration, prompt.?.serial, null)),
            .deadline => {},
            .no_interaction => unreachable,
        }
        thread.join();
        joined = true;
        try std.testing.expectEqual(if (scenario == .deadline) error.DeadlineExceeded else error.Cancelled, open.result.?);
        try std.testing.expectEqual(scenario != .deadline, tunnel.preparationCancelled());
        try std.testing.expect(!tunnel.isCurrent(prompt.?.attachment, prompt.?.registration, prompt.?.serial));
    }
}

test "ready route stays immutable across actual state schema and loss" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stop = try StopState.init(io);
    defer stop.deinit();
    const context: WaitContext = .{ .stop = &stop, .deadline = null };
    var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/tmp", 1, 2, -1, context);
    defer tunnel.deinit();
    try tunnel.observe("{\"type\":\"state\",\"state\":\"ready\",\"mode\":\"forward\"}");
    try std.testing.expectError(error.CarrierUnavailable, tunnel.checkReady(&context));
    try tunnel.observe("{\"type\":\"state\",\"state\":\"future\",\"mode\":\"forward\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.checkReady(&context));
    try tunnel.observe("{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"/tmp/route.sock\",\"mode\":\"future\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.prepare(&context));
    const ready = "{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"route.sock\",\"mode\":\"forward\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}";
    try tunnel.observe(ready);
    try std.testing.expectEqualStrings("/tmp/route.sock", try tunnel.prepare(&context));
    try tunnel.observe("{\"type\":\"state\",\"state\":\"reconnecting\",\"mode\":\"forward\"}");
    try std.testing.expectError(error.CarrierUnavailable, tunnel.prepare(&context));
    try std.testing.expectEqual(null, tunnel.failureInfo());
    try tunnel.observe("{\"type\":\"state\",\"state\":\"future\",\"mode\":\"forward\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.prepare(&context));
    try std.testing.expectEqual(null, tunnel.failureInfo());
    try tunnel.observe("{\"type\":\"state\",\"state\":\"refused\",\"mode\":\"stdio\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.prepare(&context));
    try tunnel.observe(ready);
    try tunnel.checkReady(&context);
    try tunnel.observe("{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"/other\",\"mode\":\"future\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.prepare(&context));
    try std.testing.expectEqual(null, tunnel.failureInfo());
    try tunnel.observe("{\"type\":\"ready\",\"version\":2,\"network\":\"future\"}");
    try std.testing.expectError(error.UnsupportedHelperOutput, tunnel.prepare(&context));
    try std.testing.expectEqual(null, tunnel.failureInfo());
    try tunnel.observe(ready);
    try std.testing.expectEqualStrings("/tmp/route.sock", try tunnel.prepare(&context));
    try tunnel.observe("{\"type\":\"exit\",\"reason\":\"fixture\"}");
    try std.testing.expectEqual(.carrier_lost, tunnel.failureInfo().?.category);
    try tunnel.observe(ready);
    try std.testing.expectError(error.CarrierLost, tunnel.prepare(&context));
}

test "preparation failures retain safe owned cause after child collection" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stop = try StopState.init(io);
    defer stop.deinit();
    const context: WaitContext = .{ .stop = &stop, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromSeconds(5), .clock = .awake }) };
    const cases = [_]struct { executable: []const u8, cwd: []const u8, expected: anyerror, stage: launch.Stage }{
        .{ .executable = "/not-present-monstar-synthetic-helper", .cwd = "/", .expected = error.HelperNotFound, .stage = .exec },
        .{ .executable = "/bin/sh", .cwd = "/not-present-monstar-synthetic-cwd", .expected = error.ChildSetupFailed, .stage = .cwd },
    };
    for (cases) |case| {
        var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/", 1, 2, -1, context);
        defer tunnel.deinit();
        tunnel.inputs.deinit();
        tunnel.inputs = try launch.Inputs.init(alloc, .empty, &.{case.executable}, case.cwd);
        tunnel.start();
        try std.testing.expectError(case.expected, tunnel.prepare(&context));
        tunnel.stopAndJoin();
        if (case.stage == .exec) try std.testing.expectEqual(.collected, tunnel.phase);
        const result = tunnel.failureInfo().?;
        try std.testing.expectEqual(.preparation_rejected, result.category);
        try std.testing.expectEqual(case.stage, tunnel.failure.?.launch_stage.?);
        try std.testing.expectEqual(linux.E.NOENT, tunnel.failure.?.errno.?);
        try std.testing.expect(std.mem.indexOf(u8, result.detail[0..result.detail_len], "not-present") == null);
    }
    const reports = [_]struct { line: []const u8, expected: anyerror }{
        .{ .line = "{\"type\":\"ready\",\"version\":1,\"version\":1}", .expected = error.InvalidHelperReport },
        .{ .line = "{\"type\":", .expected = error.InvalidHelperReport },
        .{ .line = "{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"mode\":\"forward\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}", .expected = error.InvalidHelperRoute },
    };
    for (reports) |report| {
        var rejected = try init(alloc, io, .empty, "ssh://fixture", "/", 1, 2, -1, context);
        defer rejected.deinit();
        rejected.inputs.deinit();
        rejected.inputs = try launch.Inputs.init(alloc, .empty, &.{ "/bin/sh", "-c", "printf '%s\\n' \"$1\"; while IFS= read -r line; do :; done", "fixture", report.line }, "/");
        rejected.start();
        try std.testing.expectError(report.expected, rejected.prepare(&context));
        rejected.stopAndJoin();
        const result = rejected.failureInfo().?;
        try std.testing.expectEqual(.preparation_rejected, result.category);
    }
    var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/", 3, 4, -1, context);
    defer tunnel.deinit();
    try tunnel.observe("{\"type\":\"exit\",\"error_kind\":\"auth\",\"reason\":\"DO-NOT-RETAIN\\u001bsecret\"}");
    try std.testing.expectError(error.PreparationRejected, tunnel.prepare(&context));
    try tunnel.observe("{\"type\":\"exit\",\"reason\":\"later\"}");
    const result = tunnel.failureInfo().?;
    try std.testing.expectEqual(.preparation_rejected, result.category);
    try std.testing.expect(std.mem.indexOf(u8, result.detail[0..result.detail_len], "authentication refusal") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.detail[0..result.detail_len], "DO-NOT-RETAIN") == null);
}

test "prompt answers use local correlation and exact encoded line bound" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stop = try StopState.init(io);
    defer stop.deinit();
    const context: WaitContext = .{ .stop = &stop, .deadline = null };
    var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/", 17, 23, -1, context);
    defer tunnel.deinit();
    try tunnel.observe("{\"type\":\"prompt\",\"id\":\"private\",\"kind\":\"secret\",\"text\":\"Verification code\",\"pid\":123}");
    var prompt = (try tunnel.currentPrompt(alloc)).?;
    defer prompt.deinit(alloc);
    try std.testing.expectEqual(Kind.secret, prompt.kind);
    try std.testing.expect(!try tunnel.reply(18, 23, prompt.serial, "stale attachment"));
    try std.testing.expect(!try tunnel.reply(17, 24, prompt.serial, "stale registration"));
    try std.testing.expect(try tunnel.reply(17, 23, prompt.serial, "a\n\"é"));
    try std.testing.expect(!try tunnel.reply(17, 23, prompt.serial, "duplicate"));
    const command = (try tunnel.takeCommandLocked()).?;
    defer wipeFree(alloc, command);
    try std.testing.expectEqualStrings("{\"type\":\"answer\",\"id\":\"private\",\"text\":\"a\\n\\\"é\"}\n", command);
    // 37 framing bytes for id=x, including LF. Inputs on opposite sides
    // distinguish encoded-byte length from a character/password quota.
    const text = try alloc.alloc(u8, 65500);
    defer alloc.free(text);
    @memset(text, 'a');
    const accepted = try encodeAnswer(alloc, "x", text[0..65499]);
    defer wipeFree(alloc, accepted);
    try std.testing.expectEqual(@as(usize, 65536), accepted.len);
    try std.testing.expectError(error.AnswerTooLarge, encodeAnswer(alloc, "x", text));

    try tunnel.observe("{\"type\":\"prompt\",\"id\":\"expiry\",\"kind\":\"secret\",\"text\":\"Code\"}");
    var expiring = (try tunnel.currentPrompt(alloc)).?;
    defer expiring.deinit(alloc);
    const expired = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(-1) });
    tunnel.startup.deadline = expired;
    try std.testing.expectEqual(null, try tunnel.currentPrompt(alloc));
    try std.testing.expect(!tunnel.isCurrent(expiring.attachment, expiring.registration, expiring.serial));
    try std.testing.expect(!try tunnel.reply(expiring.attachment, expiring.registration, expiring.serial, "too late"));
    tunnel.startup.deadline = null;
    try std.testing.expect(try tunnel.reply(expiring.attachment, expiring.registration, expiring.serial, "queued"));
    tunnel.startup.deadline = expired;
    try std.testing.expectError(error.DeadlineExceeded, tunnel.writeCommand(-1, "queued", 0));
    tunnel.startup.deadline = null;
    try tunnel.observe("{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"/tmp/fixture.sock\",\"mode\":\"forward\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}");
    // An expired startup budget must not reject later established prompts.
    tunnel.startup.deadline = expired;
    try tunnel.observe("{\"type\":\"prompt\",\"id\":\"established\",\"kind\":\"message\",\"text\":\"Touch key\"}");
    var established = (try tunnel.currentPrompt(alloc)).?;
    defer established.deinit(alloc);
    try std.testing.expect(tunnel.isCurrent(established.attachment, established.registration, established.serial));
    try std.testing.expect(try tunnel.reply(established.attachment, established.registration, established.serial, ""));
}

test "done retracts an EAGAIN answer before its first byte" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stop = try StopState.init(io);
    defer stop.deinit();
    const context: WaitContext = .{ .stop = &stop, .deadline = null };
    var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/", 1, 2, -1, context);
    defer tunnel.deinit();
    var pipe: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true, .NONBLOCK = true })));
    defer _ = linux.close(pipe[0]);
    defer _ = linux.close(pipe[1]);
    var filler: [4096]u8 = @splat('x');
    while (true) {
        const rc = linux.write(pipe[1], &filler, filler.len);
        if (linux.errno(rc) == .AGAIN) break;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    }
    try tunnel.observe("{\"type\":\"prompt\",\"id\":\"p\",\"kind\":\"secret\",\"text\":\"Code\"}");
    var prompt = (try tunnel.currentPrompt(alloc)).?;
    defer prompt.deinit(alloc);
    try std.testing.expect(try tunnel.reply(prompt.attachment, prompt.registration, prompt.serial, "DO-NOT-DELIVER"));
    const bytes = (try tunnel.takeCommandLocked()).?;
    defer wipeFree(alloc, bytes);
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno((try tunnel.writeCommand(pipe[1], bytes, 0)).?));
    try tunnel.observe("{\"type\":\"done\",\"id\":\"p\",\"reason\":\"withdrawn\"}");
    while (linux.errno(linux.read(pipe[0], &filler, filler.len)) != .AGAIN) {}
    try std.testing.expectEqual(@as(?usize, null), try tunnel.writeCommand(pipe[1], bytes, 0));
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno(linux.read(pipe[0], &filler, filler.len)));
}

test "supervisor services reports after ready and collects its child" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stop = try StopState.init(io);
    defer stop.deinit();
    const context: WaitContext = .{ .stop = &stop, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromSeconds(10), .clock = .awake }) };
    var tunnel = try init(alloc, io, .empty, "ssh://fixture", "/", 1, 2, -1, context);
    defer tunnel.deinit();
    tunnel.inputs.deinit();
    tunnel.inputs = try launch.Inputs.init(alloc, .empty, &.{ "/bin/sh", "-c", "printf '%s\\n' '{\"type\":\"ready\",\"version\":1,\"network\":\"unix\",\"socket\":\"/tmp/fixture.sock\",\"mode\":\"forward\",\"host\":\"fixture\",\"remote_socket\":\"/remote\"}'; " ++
        "i=0; while [ $i -lt 2048 ]; do printf '%s\\n' '{\"type\":\"state\",\"state\":\"ready\",\"mode\":\"forward\"}'; printf '%0100d' 0 >&2; i=$((i+1)); done; " ++
        "exec 2>&-; printf '%s\\n' '{\"type\":\"prompt\",\"kind\":\"message\",\"id\":\"after-flood\",\"text\":\"Touch your key\",\"pid\":1}'; while IFS= read -r cmd; do :; done" }, "/");
    tunnel.start();
    defer tunnel.stopAndJoin();
    try std.testing.expectEqualStrings("/tmp/fixture.sock", try tunnel.prepare(&context));
    while (true) {
        try context.check(io);
        if (try tunnel.currentPrompt(alloc)) |value| {
            var prompt = value;
            defer prompt.deinit(alloc);
            try std.testing.expectEqual(Kind.message, prompt.kind);
            try std.testing.expect(try tunnel.reply(prompt.attachment, prompt.registration, prompt.serial, ""));
            break;
        }
        var fds = [_]linux.pollfd{.{ .fd = -1, .events = 0 }};
        _ = linux.poll(&fds, 1, 1);
    }
}
