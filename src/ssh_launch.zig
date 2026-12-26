//! Private Linux acquisition boundary for the Rex SSH helper. Every pipe and
//! the exact forked PID enter the ledger before child setup can fail. The child
//! cannot exec until the parent has acknowledged its isolated process group.
const std = @import("std");
const linux = std.os.linux;

pub const Stage = enum(u32) { prepared = 1, group, cwd, dup, gate, exec, pipes, fork, flags, mask, status };
const Record = extern struct { stage: u32, errno: u32 };

pub const Child = struct {
    pid: linux.pid_t,
    group_owned: bool = false,
    stdin: linux.fd_t = -1,
    stdout: linux.fd_t = -1,
    stderr: linux.fd_t = -1,
    pidfd: linux.fd_t = -1,

    /// Only signal while the unreaped leader still reserves this identity.
    pub fn signal(self: *const Child, sig: linux.SIG) void {
        std.debug.assert(self.pid > 0);
        _ = linux.kill(if (self.group_owned) -self.pid else self.pid, sig);
    }

    /// Observe without releasing the PID needed for later group escalation.
    pub fn exited(self: *const Child) bool {
        var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
        while (true) {
            const rc = linux.waitid(.PID, self.pid, &info, linux.W.EXITED | linux.W.NOHANG | linux.W.NOWAIT, null);
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => return info.fields.common.first.piduid.pid == self.pid,
                else => @panic("SSH child wait ownership lost"),
            }
        }
    }

    /// Consume the exact child's observed status after all intended signals.
    /// Final observation retains the frozen exceptional-exit qualification.
    pub fn collect(self: *Child) void {
        std.debug.assert(self.pid > 0);
        var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
        while (true) {
            if (!self.exited()) {
                var fds = [_]linux.pollfd{.{ .fd = self.pidfd, .events = linux.POLL.IN }};
                _ = linux.poll(&fds, 1, 50);
                continue;
            }
            info = std.mem.zeroes(linux.siginfo_t);
            const rc = linux.waitid(.PID, self.pid, &info, linux.W.EXITED | linux.W.NOHANG, null);
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => if (info.fields.common.first.piduid.pid == self.pid) break,
                else => @panic("SSH child collection failed"),
            }
        }
        std.debug.assert(info.fields.common.first.piduid.pid == self.pid);
        self.pid = 0;
        close(&self.pidfd);
        close(&self.stdin);
        close(&self.stdout);
        close(&self.stderr);
    }

    /// Retire an already-started line before stop; never concatenate JSON.
    /// `cap` may shorten politeness, never renew an expired startup deadline.
    pub fn shutdown(self: *Child, pending: ?[]const u8, written: usize, cap: ?i64) void {
        std.debug.assert(self.group_owned and self.pid > 0);
        const protocol_end = @min(monotonicMs() + 250, cap orelse std.math.maxInt(i64));
        const stop = "{\"type\":\"stop\"}\n";
        var line = if (pending != null and written != 0) pending.? else stop;
        var offset: usize = if (pending != null and written != 0) written else 0;
        var retiring = pending != null and written != 0;
        std.debug.assert(offset <= line.len);
        while (monotonicMs() < protocol_end) {
            if (self.stdin >= 0) {
                const rc = linux.write(self.stdin, line[offset..].ptr, line.len - offset);
                switch (linux.errno(rc)) {
                    .SUCCESS => {
                        offset += rc;
                        if (offset == line.len) {
                            if (retiring) {
                                line = stop;
                                offset = 0;
                                retiring = false;
                            } else close(&self.stdin);
                        }
                    },
                    .INTR, .AGAIN => {},
                    else => close(&self.stdin),
                }
            }
            if (self.exited()) break;
            self.drainTurn(protocol_end);
        }
        close(&self.stdin);
        self.signal(.TERM);
        const term_end = @min(monotonicMs() + 250, cap orelse std.math.maxInt(i64));
        while (monotonicMs() < term_end) {
            if (self.exited()) break;
            self.drainTurn(term_end);
        }
        // Even an exited leader may have in-group descendants holding pipes.
        // Its unreaped PID reserves the group identity through this last signal.
        self.signal(.KILL);
        self.collect();
    }

    fn drainTurn(self: *Child, end: i64) void {
        var buf: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        _ = linux.read(self.stdout, &buf, buf.len);
        _ = linux.read(self.stderr, &buf, buf.len);
        var fds = [_]linux.pollfd{.{ .fd = self.pidfd, .events = linux.POLL.IN }};
        _ = linux.poll(&fds, 1, @intCast(@min(10, @max(0, end - monotonicMs()))));
    }
};

fn monotonicMs() i64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) @panic("monotonic clock failed");
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

pub const Inputs = struct {
    arena: std.heap.ArenaAllocator,
    argv: [:null]?[*:0]const u8,
    env: [:null]const ?[*:0]const u8,
    cwd: [:0]const u8,
    candidates: []const [:0]const u8,

    /// Captures all child inputs before fork. PATH lookup follows the captured
    /// parent environment, skipping empty entries like pinned posixExec.
    pub fn init(alloc: std.mem.Allocator, environ: std.process.Environ, argv: []const []const u8, cwd: []const u8) !Inputs {
        std.debug.assert(argv.len > 0);
        var arena: std.heap.ArenaAllocator = .init(alloc);
        errdefer arena.deinit();
        const a = arena.allocator();
        const args = try a.allocSentinel(?[*:0]const u8, argv.len, null);
        for (argv, args) |arg, *dst| {
            if (std.mem.indexOfScalar(u8, arg, 0) != null) return error.InvalidArgument;
            dst.* = (try a.dupeSentinel(u8, arg, 0)).ptr;
        }
        const env = try a.allocSentinel(?[*:0]const u8, environ.block.slice.len, null);
        for (environ.block.slice, env) |entry, *dst| dst.* = (try a.dupeSentinel(u8, std.mem.span(entry.?), 0)).ptr;
        if (std.mem.indexOfScalar(u8, cwd, 0) != null or !std.fs.path.isAbsolute(cwd)) return error.InvalidDirectory;
        var candidates: std.ArrayList([:0]const u8) = .empty;
        if (std.mem.indexOfScalar(u8, argv[0], '/') != null) {
            try candidates.append(a, try a.dupeSentinel(u8, argv[0], 0));
        } else {
            var paths = std.mem.tokenizeScalar(u8, environ.getPosix("PATH") orelse "/usr/local/bin:/bin:/usr/bin", ':');
            while (paths.next()) |path| try candidates.append(a, try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ path, argv[0] }, 0));
        }
        return .{ .arena = arena, .argv = args, .env = env, .cwd = try a.dupeSentinel(u8, cwd, 0), .candidates = candidates.items };
    }

    pub fn deinit(self: *Inputs) void {
        self.arena.deinit();
    }
};

/// Runs only on the subordinate supervisor. `check` checks the original
/// startup stop/deadline; `wake_fd` is live through return. Returns an owned
/// child, or collects every acquired resource including an unreturned child.
pub fn start(inputs: *const Inputs, wake_fd: linux.fd_t, context: anytype) !Child {
    var pipes: [5][2]linux.fd_t = @splat(.{ -1, -1 });
    defer for (&pipes) |*pipe| for (pipe) |*fd| close(fd);
    for (&pipes) |*pipe| {
        try context.check();
        const pipe_rc = linux.pipe2(pipe, .{ .CLOEXEC = true });
        if (linux.errno(pipe_rc) != .SUCCESS) return context.fail(error.PipeFailed, .pipes, linux.errno(pipe_rc));
        for (pipe) |*fd| if (fd.* < 3) {
            const rc = linux.fcntl(fd.*, std.posix.F.DUPFD_CLOEXEC, 3);
            if (linux.errno(rc) != .SUCCESS) return context.fail(error.RelocateFailed, .pipes, linux.errno(rc));
            close(fd);
            fd.* = @intCast(rc);
        };
    }
    try context.check();
    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return context.fail(error.ForkFailed, .fork, linux.errno(rc));
    if (rc == 0) childRun(pipes, inputs);
    var child: Child = .{ .pid = @intCast(rc) };
    var go_sent = false;
    errdefer {
        close(&pipes[4][1]);
        if (go_sent) {
            child.stdin = take(&pipes[0][1]);
            child.stdout = take(&pipes[1][0]);
            child.stderr = take(&pipes[2][0]);
            context.shutdown(&child);
        } else {
            // The closed gate prevents this pre-exec child making descendants.
            child.signal(.KILL);
            child.collect();
        }
    }
    const pidfd = linux.syscall2(.pidfd_open, @intCast(child.pid), 0);
    if (linux.errno(pidfd) == .SUCCESS) child.pidfd = @intCast(pidfd);
    close(&pipes[0][0]);
    close(&pipes[1][1]);
    close(&pipes[2][1]);
    close(&pipes[3][1]);
    close(&pipes[4][0]);
    var mask = linux.sigemptyset();
    linux.sigaddset(&mask, .PIPE);
    const mask_rc = linux.sigprocmask(linux.SIG.BLOCK, &mask, null);
    if (linux.errno(mask_rc) != .SUCCESS) return context.fail(error.SignalMaskFailed, .mask, linux.errno(mask_rc));
    for ([_]linux.fd_t{ pipes[0][1], pipes[1][0], pipes[2][0], pipes[3][0], pipes[4][1] }) |fd| {
        const flags = linux.fcntl(fd, std.posix.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS) return context.fail(error.FlagsFailed, .flags, linux.errno(flags));
        const set = linux.fcntl(fd, std.posix.F.SETFL, flags | @as(u32, @bitCast(linux.O{ .NONBLOCK = true })));
        if (linux.errno(set) != .SUCCESS) return context.fail(error.FlagsFailed, .flags, linux.errno(set));
    }
    const prepared = (try readRecord(pipes[3][0], wake_fd, &child, context)) orelse return context.fail(error.MissingPrepared, .status, null);
    if (prepared.stage != @backingInt(Stage.prepared) or prepared.errno != 0) {
        const stage = std.enums.fromInt(Stage, prepared.stage) orelse return context.fail(error.InvalidLaunchStatus, .status, null);
        const err = std.enums.fromInt(linux.E, prepared.errno) orelse return context.fail(error.InvalidLaunchStatus, .status, null);
        return context.fail(error.ChildSetupFailed, stage, err);
    }
    child.group_owned = true;
    try context.check();
    while (true) {
        const go = "G";
        const written = linux.write(pipes[4][1], go.ptr, 1);
        switch (linux.errno(written)) {
            .SUCCESS => if (written == 1) {
                go_sent = true;
                break;
            } else return context.fail(error.GateFailed, .gate, null),
            .INTR => try context.check(),
            .AGAIN => try context.wait(pipes[4][1], linux.POLL.OUT, wake_fd, &child),
            else => |err| return context.fail(error.GateFailed, .gate, err),
        }
    }
    close(&pipes[4][1]);
    if (try readRecord(pipes[3][0], wake_fd, &child, context)) |failure| {
        if (failure.stage != @backingInt(Stage.exec)) return context.fail(error.InvalidLaunchStatus, .status, null);
        const err = std.enums.fromInt(linux.E, failure.errno) orelse return context.fail(error.InvalidLaunchStatus, .status, null);
        return context.fail(if (err == .NOENT) error.HelperNotFound else error.HelperExecFailed, .exec, err);
    }
    try context.check();
    child.stdin = take(&pipes[0][1]);
    child.stdout = take(&pipes[1][0]);
    child.stderr = take(&pipes[2][0]);
    return child;
}

fn readRecord(fd: linux.fd_t, wake_fd: linux.fd_t, child: *const Child, context: anytype) !?Record {
    var bytes: [8]u8 = undefined;
    var offset: usize = 0;
    while (offset < bytes.len) {
        try context.check();
        const rc = linux.read(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return if (offset == 0) null else context.fail(error.TruncatedLaunchStatus, .status, null);
                offset += rc;
            },
            .INTR => continue,
            .AGAIN => {
                if (child.exited()) return context.fail(error.HelperExited, .status, null);
                try context.wait(fd, linux.POLL.IN, wake_fd, child);
            },
            else => |err| return context.fail(error.LaunchReadFailed, .status, err),
        }
    }
    return std.mem.bytesToValue(Record, &bytes);
}

pub fn nonblocking(fd: linux.fd_t) !void {
    const flags = linux.fcntl(fd, std.posix.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return error.FlagsFailed;
    const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (linux.errno(linux.fcntl(fd, std.posix.F.SETFL, flags | nonblock)) != .SUCCESS) return error.FlagsFailed;
}

pub fn close(fd: *linux.fd_t) void {
    if (fd.* >= 0) _ = linux.close(take(fd));
}

fn take(fd: *linux.fd_t) linux.fd_t {
    const value = fd.*;
    fd.* = -1;
    return value;
}

// This branch runs after fork with no allocator, locks, libc or Io. Inputs
// and pipe arrays are complete before fork. Runtime safety is disabled here
// to exclude panic machinery from this allocation-free syscall path.
fn childRun(pipes: [5][2]linux.fd_t, inputs: *const Inputs) noreturn {
    @setRuntimeSafety(false);
    const status = pipes[3][1];
    _ = linux.close(pipes[3][0]);
    _ = linux.close(pipes[4][1]);
    const group = linux.setpgid(0, 0);
    if (childErrno(group) != .SUCCESS) bail(status, .group, childErrno(group));
    const cwd = linux.chdir(inputs.cwd.ptr);
    if (childErrno(cwd) != .SUCCESS) bail(status, .cwd, childErrno(cwd));
    const sources = [_]linux.fd_t{ pipes[0][0], pipes[1][1], pipes[2][1] };
    for (sources, 0..) |source, destination| {
        const rc = linux.dup3(source, @intCast(destination), 0);
        if (childErrno(rc) != .SUCCESS) bail(status, .dup, childErrno(rc));
    }
    for (pipes[0..3]) |pipe| for (pipe) |fd| {
        _ = linux.close(fd);
    };
    sendRecord(status, .prepared, .SUCCESS);
    var go: [1]u8 = undefined;
    while (true) {
        const rc = linux.read(pipes[4][0], &go, 1);
        if (childErrno(rc) == .INTR) continue;
        if (childErrno(rc) != .SUCCESS or rc != 1 or go[0] != 'G') bail(status, .gate, .PIPE);
        break;
    }
    _ = linux.close(pipes[4][0]);
    var access_denied = false;
    for (inputs.candidates) |candidate| {
        const rc = linux.execve(candidate.ptr, inputs.argv.ptr, inputs.env.ptr);
        switch (childErrno(rc)) {
            .NOENT, .NOTDIR => {},
            .ACCES => access_denied = true,
            else => |err| bail(status, .exec, err),
        }
    }
    bail(status, .exec, if (access_denied) .ACCES else .NOENT);
}

fn bail(fd: linux.fd_t, stage: Stage, err: linux.E) noreturn {
    @setRuntimeSafety(false);
    sendRecord(fd, stage, err);
    childExit();
}

// The standard errno/exit wrappers carry Debug panic paths. Keep these two
// child-only operations free of panic machinery even before optimization.
inline fn childErrno(rc: usize) linux.E {
    @setRuntimeSafety(false);
    const signed: isize = @bitCast(rc);
    return @fromBackingInt(@intCast(if (signed > -4096 and signed < 0) -signed else 0));
}

inline fn childExit() noreturn {
    @setRuntimeSafety(false);
    _ = linux.syscall1(.exit_group, 127);
    unreachable;
}

// Both callers never return. Inlining avoids a stack-protector epilogue
// that could call libc's failure machinery in the post-fork child.
inline fn sendRecord(fd: linux.fd_t, stage: Stage, err: linux.E) void {
    @setRuntimeSafety(false);
    const record: Record = .{ .stage = @backingInt(stage), .errno = @backingInt(err) };
    const bytes = std.mem.asBytes(&record);
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes.ptr + offset, bytes.len - offset);
        switch (childErrno(rc)) {
            .SUCCESS => if (rc == 0) childExit() else {
                offset += rc;
            },
            .INTR => continue,
            else => childExit(),
        }
    }
}

test "launcher collects failed exec and setup, with successful PATH control" {
    const Check = struct {
        pub fn check(_: @This()) !void {}
        pub fn fail(_: @This(), err: anyerror, _: Stage, _: ?linux.E) anyerror {
            return err;
        }
        pub fn wait(_: @This(), fd: linux.fd_t, events: i16, _: linux.fd_t, child: *const Child) !void {
            var fds = [_]linux.pollfd{ .{ .fd = fd, .events = events }, .{ .fd = child.pidfd, .events = linux.POLL.IN } };
            const rc = linux.poll(&fds, 2, 50);
            if (linux.errno(rc) != .SUCCESS and linux.errno(rc) != .INTR) return error.PollFailed;
        }
        pub fn shutdown(_: @This(), child: *Child) void {
            child.shutdown(null, 0, null);
        }
    };
    const Runner = struct {
        fn run() !void {
            var before: [256]bool = undefined;
            for (&before, 0..) |*present, fd| present.* = linux.errno(linux.fcntl(@intCast(fd), std.posix.F.GETFD, 0)) == .SUCCESS;
            const wake = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(wake));
            const wake_fd: linux.fd_t = @intCast(wake);
            {
                var inputs = try Inputs.init(std.testing.allocator, .empty, &.{"/definitely-not-present-monstar-review-helper"}, "/");
                defer inputs.deinit();
                try std.testing.expectError(error.HelperNotFound, start(&inputs, wake_fd, Check{}));
            }
            {
                var inputs = try Inputs.init(std.testing.allocator, .empty, &.{ "/bin/sh", "-c", "exit 0" }, "/definitely-missing-monstar-launch-cwd");
                defer inputs.deinit();
                try std.testing.expectError(error.ChildSetupFailed, start(&inputs, wake_fd, Check{}));
            }
            {
                const entries = [_:null]?[*:0]const u8{"PATH=/definitely-missing-monstar-path:/bin"};
                const environ: std.process.Environ = .{ .block = .{ .slice = &entries } };
                var inputs = try Inputs.init(std.testing.allocator, environ, &.{ "sh", "-c", "exit 0" }, "/");
                defer inputs.deinit();
                var child = try start(&inputs, wake_fd, Check{});
                const pid = child.pid;
                try std.testing.expect(child.group_owned);
                child.collect();
                var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
                try std.testing.expectEqual(linux.E.CHILD, linux.errno(linux.waitid(.PID, pid, &info, linux.W.EXITED | linux.W.NOHANG, null)));
            }
            {
                var tmp = std.testing.tmpDir(.{});
                defer tmp.cleanup();
                const dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
                defer std.testing.allocator.free(dir);
                var inputs = try Inputs.init(std.testing.allocator, .empty, &.{
                    "/bin/sh", "-c", "IFS= read -r answer; IFS= read -r stop; printf '%s\\n%s\\n' \"$answer\" \"$stop\" > result",
                }, dir);
                defer inputs.deinit();
                var child = try start(&inputs, wake_fd, Check{});
                const answer = "{\"type\":\"answer\",\"id\":\"synthetic\",\"text\":\"test-only\"}\n";
                try std.testing.expectEqual(@as(usize, 7), linux.write(child.stdin, answer.ptr, 7));
                // Exercise actual collection without relying on pidfd support.
                close(&child.pidfd);
                child.shutdown(answer, 7, null);
                const bytes = try tmp.dir.readFileAlloc(std.testing.io, "result", std.testing.allocator, .limited(4096));
                defer std.testing.allocator.free(bytes);
                try std.testing.expectEqualStrings(answer ++ "{\"type\":\"stop\"}\n", bytes);
            }
            {
                // Both leader and in-group pipe holder ignore TERM. This
                // checks actual close completion, not just stop admission.
                var inputs = try Inputs.init(std.testing.allocator, .empty, &.{
                    "/bin/sh", "-c", "trap '' TERM; (while :; do :; done) & printf R; while :; do :; done",
                }, "/");
                defer inputs.deinit();
                var child = try start(&inputs, wake_fd, Check{});
                var ready: [1]u8 = undefined;
                const end = monotonicMs() + 2000;
                while (linux.errno(linux.read(child.stdout, &ready, 1)) == .AGAIN) {
                    try std.testing.expect(monotonicMs() < end);
                    (Check{}).wait(child.stdout, linux.POLL.IN, wake_fd, &child) catch {};
                }
                const begin = monotonicMs();
                child.shutdown(null, 0, null);
                try std.testing.expect(monotonicMs() - begin < 2000);
                try std.testing.expectEqual(@as(linux.pid_t, 0), child.pid);
            }
            _ = linux.close(wake_fd);
            for (before, 0..) |present, fd| try std.testing.expectEqual(present, linux.errno(linux.fcntl(@intCast(fd), std.posix.F.GETFD, 0)) == .SUCCESS);
        }
        fn entry(result: *?anyerror) void {
            run() catch |err| {
                result.* = err;
            };
        }
    };
    // The launcher's post-fork SIGPIPE mask belongs only to its supervisor.
    var failure: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, Runner.entry, .{&failure});
    thread.join();
    if (failure) |err| return err;
}
