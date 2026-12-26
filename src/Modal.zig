//! A keyboard-driven dialog drawn over the terminal: a title, an optional
//! detail shown exactly (such as a link target), a message, and a row of
//! choices. While a modal is open the terminal behind it gets no input.
//!
//! A modal owns copies of its text, so callers may build one from borrowed
//! strings and a raster job can render a clone while the App keeps handling
//! input. The App decides what each choice means; the modal only tracks the
//! focused control and reports the choice picked. Optional secret answers live
//! outside the text arena and are capacity-wiped; raster clones own only scalar
//! mask geometry. Optional detail paging never gates approval.

const Modal = @This();

const std = @import("std");
const vt = @import("ghostty-vt");

pub const Choice = struct {
    label: []const u8,
    /// Lower-case ASCII letter that picks this choice directly.
    key: ?u8 = null,
};

pub const Content = struct {
    title: []const u8,
    /// Control, invisible and bidirectional characters, and invalid UTF-8,
    /// are escaped. Paged prose preserves newlines; literal targets escape
    /// them too, so a URL cannot hide part of itself on another line.
    detail: ?[]const u8 = null,
    /// Explanation wrapped at spaces.
    message: []const u8 = "",
    choices: []const Choice,
    /// Choice focused when the modal opens.
    focused: usize,
    /// Choice Escape picks.
    cancel: usize,
    entry_mode: enum { none, secret } = .none,
    /// Required for secret entry; Enter in the entry picks this choice.
    submit_choice: ?usize = null,
    /// Literal targets hard-wrap and truncate. Paged prose word-wraps and
    /// grows within the window; navigation appears only on overflow.
    detail_mode: enum { literal, paged } = .literal,
};

pub const Focus = union(enum) { entry, choice: usize };

/// Scalar counts only; never contains answer bytes.
pub const Mask = struct {
    len: usize = 0,
    cursor: usize = 0,
    anchor: usize = 0,
};

pub const KeyResult = union(enum) {
    ignored,
    /// Visible editing, page or focus state changed; redraw the modal.
    moved,
    /// The choice at this index was picked; the caller closes the modal.
    picked: usize,
};

/// One laid-out line: a prefix of the source text that fits the box. With
/// `ellipsis` the text was cut short and leaves one cell for the mark.
pub const Line = struct {
    text: []const u8 = "",
    ellipsis: bool = false,
};

pub const max_detail_rows = 6;
const max_paged_detail_rows = 32;
pub const max_message_rows = 6;
/// Blank cells on each side of a button label.
pub const button_padding = 2;
/// Blank cells between buttons.
pub const button_gap = 2;

const padding_x = 2;
const padding_y = 1;
const min_inner_width = 36;
const max_inner_width = 60;

/// Where everything goes, in grid cells. Rows and columns are absolute.
pub const Layout = struct {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
    inner_x: u16,
    inner_width: u16,
    title_y: u16,
    title: Line,
    detail_y: u16,
    detail: [max_paged_detail_rows]Line = @splat(.{}),
    detail_len: u8 = 0,
    message_y: u16,
    message: [max_message_rows]Line = @splat(.{}),
    message_len: u8 = 0,
    buttons_y: u16,
    buttons_x: u16,
    entry_y: u16 = 0,
    entry_start: usize = 0,
    entry_len: usize = 0,
    page_y: u16 = 0,
    page_first: usize = 0,
    page_last: usize = 0,
    page_total: usize = 0,
    usable: bool = true,
};

arena: std.heap.ArenaAllocator,
content: Content,
focused: Focus,
gpa: std.mem.Allocator,
secret: []u8 = &.{},
secret_len: usize = 0,
cursor: usize = 0,
anchor: usize = 0,
presentation_only: bool = false,
mask: Mask = .{},
/// First visible mask scalar; updated by edits and resize, never answer bytes.
entry_view_start: usize = 0,
/// Byte anchor in escaped ordinary detail, independent of wrap width.
detail_anchor: usize = 0,
cols: u16 = 120,
rows: u16 = 40,

pub fn init(gpa: std.mem.Allocator, content: Content) !Modal {
    std.debug.assert(content.choices.len > 0);
    std.debug.assert(content.focused < content.choices.len);
    std.debug.assert(content.cancel < content.choices.len);
    std.debug.assert(content.submit_choice == null or content.submit_choice.? < content.choices.len);
    std.debug.assert(content.entry_mode == .none or content.submit_choice != null);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const choices = try a.alloc(Choice, content.choices.len);
    for (choices, content.choices) |*dst, src| {
        std.debug.assert(src.key == null or std.ascii.isLower(src.key.?));
        dst.* = .{ .label = try a.dupe(u8, src.label), .key = src.key };
    }
    const title = try a.dupe(u8, content.title);
    const detail = if (content.detail) |detail| try escapeDetail(a, detail, content.detail_mode == .paged) else null;
    const message = try a.dupe(u8, content.message);
    return .{
        .arena = arena,
        .content = .{
            .title = title,
            .detail = detail,
            .message = message,
            .choices = choices,
            .focused = content.focused,
            .cancel = content.cancel,
            .entry_mode = content.entry_mode,
            .submit_choice = content.submit_choice,
            .detail_mode = content.detail_mode,
        },
        .focused = .{ .choice = content.focused },
        .gpa = gpa,
    };
}

pub fn deinit(self: *Modal) void {
    self.clearAnswer();
    self.arena.deinit();
}

/// Independent presentation only. It cannot edit or retrieve an answer.
pub fn clone(self: *const Modal, gpa: std.mem.Allocator) !Modal {
    // Printable escapes and permitted prose newlines survive another pass.
    var copy = try init(gpa, self.content);
    copy.focused = self.focused;
    copy.presentation_only = true;
    copy.mask = self.mask;
    copy.entry_view_start = self.entry_view_start;
    copy.detail_anchor = self.detail_anchor;
    copy.cols = self.cols;
    copy.rows = self.rows;
    return copy;
}

pub fn eql(a: *const Modal, b: *const Modal) bool {
    if (!std.meta.eql(a.focused, b.focused) or a.content.cancel != b.content.cancel) return false;
    if (!std.meta.eql(a.mask, b.mask) or a.detail_anchor != b.detail_anchor) return false;
    if (a.entry_view_start != b.entry_view_start) return false;
    if (a.cols != b.cols or a.rows != b.rows) return false;
    if (a.content.entry_mode != b.content.entry_mode or a.content.detail_mode != b.content.detail_mode or a.content.submit_choice != b.content.submit_choice) return false;
    if (!std.mem.eql(u8, a.content.title, b.content.title)) return false;
    if (!std.mem.eql(u8, a.content.message, b.content.message)) return false;
    if ((a.content.detail == null) != (b.content.detail == null)) return false;
    if (a.content.detail) |detail| if (!std.mem.eql(u8, detail, b.content.detail.?)) return false;
    if (a.content.choices.len != b.content.choices.len) return false;
    for (a.content.choices, b.content.choices) |x, y| {
        if (x.key != y.key or !std.mem.eql(u8, x.label, y.label)) return false;
    }
    return true;
}

pub fn entryFocused(self: *const Modal) bool {
    return self.content.entry_mode == .secret and self.focused == .entry;
}

/// Borrow valid until the next edit, clear or destruction. Clones return null.
pub fn answer(self: *const Modal) ?[]const u8 {
    if (self.presentation_only or self.content.entry_mode != .secret) return null;
    return self.secret[0..self.secret_len];
}

/// Wipes the entire allocation, including unused capacity, then releases it.
/// The caller reads/submits the borrowed answer before clearing or destroying.
pub fn clearAnswer(self: *Modal) void {
    std.crypto.secureZero(u8, self.secret);
    self.gpa.free(self.secret);
    self.secret = &.{};
    self.secret_len = 0;
    self.cursor = 0;
    self.anchor = 0;
    self.mask = .{};
    self.entry_view_start = 0;
}

/// Atomically replaces selection with exact UTF-8, including control/newline
/// bytes. Allocation/encoding failure preserves the complete previous answer.
/// Call only for matching, armed entry input; no terminal-paste fallback.
/// `text` must not alias the borrowed answer.
pub fn insertText(self: *Modal, text: []const u8) !void {
    if (self.presentation_only or !self.entryFocused() or !self.layout(self.cols, self.rows).usable) return error.NotEditable;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
    const lo = @min(self.cursor, self.anchor);
    const hi = @max(self.cursor, self.anchor);
    const needed = try std.math.add(usize, self.secret_len - (hi - lo), text.len);
    if (needed > self.secret.len) {
        const capacity = @max(needed, self.secret.len +| @max(self.secret.len / 2, 32));
        const fresh = try self.gpa.alloc(u8, capacity);
        @memset(fresh, 0);
        @memcpy(fresh[0..lo], self.secret[0..lo]);
        @memcpy(fresh[lo..][0..text.len], text);
        @memcpy(fresh[lo + text.len ..][0 .. self.secret_len - hi], self.secret[hi..self.secret_len]);
        std.crypto.secureZero(u8, self.secret);
        self.gpa.free(self.secret);
        self.secret = fresh;
    } else {
        if (lo + text.len > hi) {
            std.mem.copyBackwards(u8, self.secret[lo + text.len .. needed], self.secret[hi..self.secret_len]);
        } else {
            std.mem.copyForwards(u8, self.secret[lo + text.len .. needed], self.secret[hi..self.secret_len]);
        }
        @memcpy(self.secret[lo..][0..text.len], text);
        if (needed < self.secret_len) std.crypto.secureZero(u8, self.secret[needed..self.secret_len]);
    }
    self.secret_len = needed;
    self.cursor = lo + text.len;
    self.anchor = self.cursor;
    self.updateMask();
}

fn scalarCount(text: []const u8) usize {
    var count: usize = 0;
    for (text) |byte| if (byte & 0xc0 != 0x80) {
        count += 1;
    };
    return count;
}

fn updateMask(self: *Modal) void {
    self.mask = .{
        .len = scalarCount(self.secret[0..self.secret_len]),
        .cursor = scalarCount(self.secret[0..self.cursor]),
        .anchor = scalarCount(self.secret[0..self.anchor]),
    };
    self.entry_view_start = self.layout(self.cols, self.rows).entry_start;
}

fn previous(self: *const Modal, pos: usize) usize {
    var p = pos -| 1;
    while (p > 0 and self.secret[p] & 0xc0 == 0x80) p -= 1;
    return p;
}

fn next(self: *const Modal, pos: usize) usize {
    if (pos == self.secret_len) return pos;
    return pos + (std.unicode.utf8ByteSequenceLength(self.secret[pos]) catch unreachable);
}

/// App calls on open/resize before handling keys, so invisible controls cannot
/// approve. Layout itself is immutable and safe on presentation clones.
pub fn resize(self: *Modal, cols: u16, rows: u16) void {
    self.cols = cols;
    self.rows = rows;
    self.entry_view_start = self.layout(cols, rows).entry_start;
}

/// Escape/Ctrl+C/Ctrl+G cancel; Tab cycles controls. Entry arrows select/edit
/// at scalar boundaries and Enter picks submit_choice. App inserts translated
/// text separately. Buttons retain arrow/Space/Enter behavior; letter shortcuts
/// are disabled for secret dialogs. Until armed or in unusable geometry only
/// cancellation works. Presentation clones ignore all keys.
pub fn handleKey(self: *Modal, event: vt.input.KeyEvent, armed: bool) KeyResult {
    if (self.presentation_only) return .ignored;
    if (event.action == .release) return .ignored;
    const mods = event.mods;
    if (mods.alt or mods.super) return .ignored;
    if (mods.ctrl) return switch (event.unshifted_codepoint) {
        'c', 'g' => .{ .picked = self.content.cancel },
        else => .ignored,
    };
    if (event.key == .escape) return .{ .picked = self.content.cancel };
    if (!armed or !self.layout(self.cols, self.rows).usable) return .ignored;
    if (self.content.detail_mode == .paged and (event.key == .page_up or event.key == .page_down)) {
        self.page(event.key == .page_up);
        return .moved;
    }
    if (event.key == .tab) return self.move(mods.shift);
    if (self.entryFocused()) {
        switch (event.key) {
            .enter, .numpad_enter => return .{ .picked = self.content.submit_choice.? },
            .arrow_left => self.cursor = if (!mods.shift and self.cursor != self.anchor) @min(self.cursor, self.anchor) else self.previous(self.cursor),
            .arrow_right => self.cursor = if (!mods.shift and self.cursor != self.anchor) @max(self.cursor, self.anchor) else self.next(self.cursor),
            .home => self.cursor = 0,
            .end => self.cursor = self.secret_len,
            .backspace, .delete => {
                if (self.cursor == self.anchor) self.anchor = if (event.key == .backspace) self.previous(self.cursor) else self.next(self.cursor);
                self.insertText("") catch unreachable;
                return .moved;
            },
            else => return .ignored, // App inserts translated/composed UTF-8.
        }
        if (!mods.shift) self.anchor = self.cursor;
        self.updateMask();
        return .moved;
    }
    switch (event.key) {
        .enter, .numpad_enter, .space => return .{ .picked = self.focused.choice },
        .tab => return self.move(mods.shift),
        .arrow_left => return self.move(true),
        .arrow_right => return self.move(false),
        else => {},
    }
    if (self.content.entry_mode == .secret) return .ignored;
    const cp = event.unshifted_codepoint;
    if (cp == 0 or cp > 0x7f) return .ignored;
    const letter = std.ascii.toLower(@intCast(cp));
    for (self.content.choices, 0..) |choice, i| {
        if (choice.key == letter) return .{ .picked = i };
    }
    return .ignored;
}

fn move(self: *Modal, backward: bool) KeyResult {
    const choices = self.content.choices.len;
    const n = choices + @intFromBool(self.content.entry_mode == .secret);
    const current = switch (self.focused) {
        .entry => choices,
        .choice => |i| i,
    };
    const target = if (backward) (current + n - 1) % n else (current + 1) % n;
    self.focused = if (target == choices) .entry else .{ .choice = target };
    return .moved;
}

/// One prose line and the bytes it consumes, including a newline or soft-wrap
/// spaces. Keep explicit blank lines, and split long words only as a fallback.
fn promptLine(text: []const u8, width: usize) struct { text: []const u8, consumed: usize } {
    const newline = std.mem.indexOfScalar(u8, text, '\n');
    const line = text[0 .. newline orelse text.len];
    var len = fit(line, width);
    if (len == 0 and line.len > 0) len = std.unicode.utf8ByteSequenceLength(line[0]) catch 1;
    if (len < line.len) {
        if (std.mem.lastIndexOfAny(u8, line[0..len], " /")) |boundary| {
            if (boundary > 0) len = boundary + 1;
        }
    }
    var consumed = len;
    while (consumed < line.len and line[consumed] == ' ') consumed += 1;
    if (consumed == line.len and newline != null) consumed += 1;
    return .{ .text = std.mem.trimEnd(u8, line[0..len], " "), .consumed = consumed };
}

fn page(self: *Modal, backward: bool) void {
    const l = self.layout(self.cols, self.rows);
    const detail = self.content.detail orelse return;
    if (detail.len == 0 or (!backward and l.page_last == l.page_total)) return;
    // A short final page still moves back by a full viewport, not one row.
    var first = self.*;
    first.detail_anchor = 0;
    const page_size = first.layout(self.cols, self.rows).detail_len;
    const target = if (backward) l.page_first -| @max(page_size, 1) else l.page_last;
    var offset: usize = 0;
    for (0..target) |_| offset += promptLine(detail[offset..], l.inner_width).consumed;
    self.detail_anchor = offset;
}

/// Total width of the button row in cells.
pub fn buttonsWidth(choices: []const Choice) u16 {
    var total: usize = 0;
    for (choices, 0..) |choice, i| {
        if (i > 0) total += button_gap;
        total += textWidth(choice.label) + 2 * button_padding;
    }
    return @intCast(@min(total, std.math.maxInt(u16)));
}

/// Center the box in a `cols`×`rows` grid, a little above the middle.
/// Long text wraps; the message loses rows before detail. Literal mode cuts
/// with ellipses; paged mode exposes the full current page. Entry/buttons and
/// a detail row are reserved first. Unrepresentable controls set usable=false.
pub fn layout(self: *const Modal, cols: u16, rows: u16) Layout {
    const content = &self.content;
    const buttons_width = buttonsWidth(content.choices);
    const detail = content.detail orelse "";

    const cap: usize = @min(max_inner_width, cols -| (2 * padding_x + 2));
    var inner: usize = @max(
        min_inner_width,
        textWidth(content.title),
        textWidth(detail),
        textWidth(content.message),
        buttons_width,
    );
    inner = @max(1, @min(inner, cap));

    var result: Layout = .{
        .x = 0,
        .y = 0,
        .width = @intCast(inner + 2 * padding_x),
        .height = 0,
        .inner_x = 0,
        .inner_width = @intCast(inner),
        .title_y = 0,
        .title = fitLine(content.title, inner),
        .detail_y = 0,
        .message_y = 0,
        .buttons_y = 0,
        .buttons_x = 0,
    };
    const paged = content.detail_mode == .paged and detail.len > 0;
    var extra: usize = if (content.entry_mode == .secret) 2 else 0;
    var detail_start: usize = 0;
    if (paged) {
        var offset: usize = 0;
        while (offset < detail.len) {
            if (offset <= self.detail_anchor) {
                detail_start = offset;
                result.page_first = result.page_total;
            }
            result.page_total += 1;
            offset += promptLine(detail[offset..], inner).consumed;
        }
    }
    // Give prose the available height before introducing navigation. Literal
    // targets retain the existing six-row presentation and truncation policy.
    const page_visible = paged and result.page_total > @min(max_paged_detail_rows, rows -| (heightFor(1, 0) - 1 + extra));
    extra += @intFromBool(page_visible);
    var detail_len = if (paged) @min(result.page_total, max_paged_detail_rows) else hardWrap(detail, inner, result.detail[0..max_detail_rows]);
    var message_len = wordWrap(content.message, inner, &result.message);

    var height = heightFor(detail_len, message_len) + extra;
    while (height > rows) {
        if (message_len > 0) {
            message_len -= 1;
            if (message_len > 0) result.message[message_len - 1] = cut(result.message[message_len - 1].text, inner);
        } else if (detail_len > 1) {
            detail_len -= 1;
            result.detail[detail_len - 1] = cut(result.detail[detail_len - 1].text, inner);
        } else break;
        height = heightFor(detail_len, message_len) + extra;
    }
    if (paged) {
        if (!page_visible) {
            detail_start = 0;
            result.page_first = 0;
        }
        detail_len = @min(detail_len, result.page_total - result.page_first);
        var offset = detail_start;
        for (result.detail[0..detail_len]) |*line| {
            const wrapped = promptLine(detail[offset..], inner);
            line.* = .{ .text = wrapped.text };
            offset += wrapped.consumed;
        }
        result.page_last = result.page_first + detail_len;
        height = heightFor(detail_len, message_len) + extra;
    }
    result.detail_len = @intCast(detail_len);
    result.message_len = @intCast(message_len);
    result.height = @intCast(height);

    result.x = (cols -| result.width) / 2;
    result.y = @intCast((@as(u32, rows -| result.height) * 2) / 5);
    result.inner_x = result.x + padding_x;
    var y = result.y + padding_y;
    result.title_y = y;
    y += 1;
    if (detail_len > 0) {
        result.detail_y = y + 1;
        y += 1 + @as(u16, @intCast(detail_len));
    }
    if (page_visible) {
        result.page_y = y;
        y += 1;
    }
    if (message_len > 0) {
        result.message_y = y + 1;
        y += 1 + @as(u16, @intCast(message_len));
    }
    if (content.entry_mode == .secret) {
        result.entry_y = y + 1;
        y += 2;
        result.entry_start = @min(self.entry_view_start, self.mask.cursor);
        if (self.mask.cursor - result.entry_start >= inner) result.entry_start = self.mask.cursor - (inner - 1);
        result.entry_len = @min(self.mask.len -| result.entry_start, inner);
    }
    result.buttons_y = y + 1;
    result.buttons_x = result.inner_x + @as(u16, @intCast(inner -| buttons_width));
    // Preserve the existing button-only layout contract. New entry/paged
    // consent must keep all controls representable before approval works.
    result.usable = if (content.entry_mode == .none and content.detail_mode == .literal) true else height <= rows and result.width <= cols and buttons_width <= inner;
    return result;
}

fn heightFor(detail_len: usize, message_len: usize) usize {
    var height: usize = 2 * padding_y + 1 + 2; // title, blank, buttons
    if (detail_len > 0) height += 1 + detail_len;
    if (message_len > 0) height += 1 + message_len;
    return height;
}

/// Display width in cells, one codepoint at a time.
pub fn textWidth(text: []const u8) usize {
    var width: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    while (it.nextCodepoint()) |cp| width += vt.unicode.codepointWidth(cp);
    return width;
}

/// Byte length of the longest prefix of `text` at most `width` cells wide,
/// keeping zero-width codepoints with the one before them.
fn fit(text: []const u8, width: usize) usize {
    var used: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    var end: usize = 0;
    while (it.nextCodepointSlice()) |slice| {
        const cp = std.unicode.utf8Decode(slice) catch unreachable;
        used += vt.unicode.codepointWidth(cp);
        if (used > width) break;
        end = it.i;
    }
    return end;
}

fn fitLine(text: []const u8, width: usize) Line {
    if (fit(text, width) == text.len) return .{ .text = text };
    return cut(text, width);
}

fn cut(text: []const u8, width: usize) Line {
    return .{ .text = text[0..fit(text, width -| 1)], .ellipsis = true };
}

fn hardWrap(text: []const u8, width: usize, out: []Line) usize {
    var rest = text;
    var n: usize = 0;
    while (rest.len > 0 and n < out.len) : (n += 1) {
        var len = fit(rest, width);
        // A codepoint wider than the box still takes a line of its own.
        if (len == 0) len = std.unicode.utf8ByteSequenceLength(rest[0]) catch 1;
        out[n] = .{ .text = rest[0..len] };
        rest = rest[len..];
    }
    if (rest.len > 0) out[n - 1] = cut(out[n - 1].text, width);
    return n;
}

fn wordWrap(text: []const u8, width: usize, out: []Line) usize {
    var rest = std.mem.trimStart(u8, text, " ");
    var n: usize = 0;
    while (rest.len > 0 and n < out.len) : (n += 1) {
        var len = fit(rest, width);
        if (len == 0) len = std.unicode.utf8ByteSequenceLength(rest[0]) catch 1;
        if (len < rest.len and rest[len] != ' ') {
            if (std.mem.lastIndexOfScalar(u8, rest[0..len], ' ')) |space| {
                if (space > 0) len = space;
            }
        }
        out[n] = .{ .text = std.mem.trimEnd(u8, rest[0..len], " ") };
        rest = std.mem.trimStart(u8, rest[len..], " ");
    }
    if (rest.len > 0) out[n - 1] = cut(out[n - 1].text, width);
    return n;
}

fn escapeDetail(a: std.mem.Allocator, text: []const u8, allow_newlines: bool) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(a, text.len);
    var i: usize = 0;
    while (i < text.len) {
        const len = std.unicode.utf8ByteSequenceLength(text[i]) catch 0;
        const cp: ?u21 = if (len != 0 and i + len <= text.len)
            std.unicode.utf8Decode(text[i..][0..len]) catch null
        else
            null;
        if (cp) |value| {
            if (hidesText(value) and !(allow_newlines and value == '\n')) {
                try out.print(a, "\\u{{{X}}}", .{value});
            } else {
                try out.appendSlice(a, text[i..][0..len]);
            }
            i += len;
        } else {
            try out.print(a, "\\x{{{X:0>2}}}", .{text[i]});
            i += 1;
        }
    }
    return out.items;
}

/// Characters that render as nothing, break lines, or reorder the text
/// around them.
fn hidesText(cp: u21) bool {
    return switch (cp) {
        0...0x1f, 0x7f...0x9f => true,
        0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b...0x180f => true,
        0x200b...0x200f, 0x2028...0x202e, 0x2060...0x206f => true,
        0x3164, 0xfe00...0xfe0f, 0xfeff, 0xffa0, 0xfff0...0xfffb => true,
        0xe0000...0xe0fff => true,
        else => false,
    };
}

fn testModal(detail: ?[]const u8, message: []const u8) !Modal {
    return init(std.testing.allocator, .{
        .title = "Open this link?",
        .detail = detail,
        .message = message,
        .choices = &.{ .{ .label = "Open", .key = 'o' }, .{ .label = "Copy", .key = 'c' }, .{ .label = "Cancel" } },
        .focused = 2,
        .cancel = 2,
    });
}

fn testKey(key: vt.input.Key, codepoint: u21, mods: vt.input.KeyMods) vt.input.KeyEvent {
    return .{ .action = .press, .key = key, .mods = mods, .unshifted_codepoint = codepoint };
}

test "modal detail escapes characters that hide or reorder text" {
    var modal = try testModal("https://a.example/\u{202e}gpj.exe\x1b[0m\xff", "");
    defer modal.deinit();
    try std.testing.expectEqualStrings(
        "https://a.example/\\u{202E}gpj.exe\\u{1B}[0m\\x{FF}",
        modal.content.detail.?,
    );
    var copy = try modal.clone(std.testing.allocator);
    defer copy.deinit();
    try std.testing.expect(copy.eql(&modal));
}

test "modal keys move focus, pick by letter, and cancel" {
    var modal = try testModal(null, "");
    defer modal.deinit();
    // Before arming, only cancelling works.
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.tab, '\t', .{}), false));
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.key_o, 'o', .{}), false));
    try std.testing.expectEqual(@as(usize, 2), modal.focused.choice);
    try std.testing.expectEqual(KeyResult{ .picked = 2 }, modal.handleKey(testKey(.escape, 0, .{}), false));
    try std.testing.expectEqual(KeyResult{ .picked = 2 }, modal.handleKey(testKey(.enter, 0, .{}), true));
    try std.testing.expectEqual(KeyResult.moved, modal.handleKey(testKey(.tab, '\t', .{}), true));
    try std.testing.expectEqual(@as(usize, 0), modal.focused.choice);
    try std.testing.expectEqual(KeyResult.moved, modal.handleKey(testKey(.tab, '\t', .{ .shift = true }), true));
    try std.testing.expectEqual(KeyResult.moved, modal.handleKey(testKey(.arrow_left, 0, .{}), true));
    try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.space, ' ', .{}), true));
    try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.key_c, 'c', .{ .shift = true }), true));
    // Ctrl+C cancels rather than picking Copy, and Ctrl+O does nothing.
    try std.testing.expectEqual(KeyResult{ .picked = 2 }, modal.handleKey(testKey(.key_c, 'c', .{ .ctrl = true }), true));
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.key_o, 'o', .{ .ctrl = true }), true));
    try std.testing.expectEqual(KeyResult{ .picked = 2 }, modal.handleKey(testKey(.escape, 0, .{}), true));
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.key_x, 'x', .{}), true));
}

test "modal layout wraps the detail and gives up message rows first" {
    const uri = "steam://run/440//-novid%20-console%20+connect%20203.0.113.7:27015%20+password%20hunter2";
    const message = "Links like this open in whichever app handles them, and the text on screen can differ from where they go.";
    var modal = try testModal(uri, message);
    defer modal.deinit();

    const roomy = modal.layout(120, 40);
    try std.testing.expectEqual(@as(u16, 60), roomy.inner_width);
    try std.testing.expectEqual(@as(u8, 2), roomy.detail_len);
    try std.testing.expectEqualStrings(uri[0..60], roomy.detail[0].text);
    try std.testing.expectEqualStrings(uri[60..], roomy.detail[1].text);
    try std.testing.expectEqual(@as(u8, 2), roomy.message_len);
    try std.testing.expectEqualStrings("Links like this open in whichever app handles them, and the", roomy.message[0].text);
    try std.testing.expect(!roomy.message[1].ellipsis);
    try std.testing.expectEqual(@as(u16, (120 - 64) / 2), roomy.x);
    // Buttons end at the inner right edge.
    try std.testing.expectEqual(roomy.inner_x + roomy.inner_width, roomy.buttons_x + buttonsWidth(modal.content.choices));

    // Narrow and short: the detail wraps more, then rows are cut from the
    // message before the detail, each cut row ending in an ellipsis.
    const tight = modal.layout(30, 9);
    try std.testing.expectEqual(@as(u16, 24), tight.inner_width);
    try std.testing.expectEqual(@as(u8, 0), tight.message_len);
    try std.testing.expectEqual(@as(u8, 3), tight.detail_len);
    try std.testing.expectEqualStrings(uri[24..48], tight.detail[1].text);
    try std.testing.expectEqualStrings(uri[48..71], tight.detail[2].text);
    try std.testing.expect(tight.detail[2].ellipsis);
    try std.testing.expectEqual(@as(u16, 9), tight.height);
}

fn testSecret(gpa: std.mem.Allocator, detail: ?[]const u8) !Modal {
    return init(gpa, .{
        .title = "Unlock document",
        .detail = detail,
        .choices = &.{ .{ .label = "Unlock", .key = 'u' }, .{ .label = "Cancel" } },
        .focused = 1,
        .cancel = 1,
        .entry_mode = .secret,
        .submit_choice = 0,
        .detail_mode = .paged,
    });
}

test "secret entry edits scalar selection and preserves exact pasted bytes" {
    var modal = try testSecret(std.testing.allocator, null);
    defer modal.deinit();
    try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.enter, 0, .{}), true));
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    try std.testing.expect(modal.entryFocused());
    try modal.insertText("aé界z");
    _ = modal.handleKey(testKey(.arrow_left, 0, .{}), true);
    _ = modal.handleKey(testKey(.arrow_left, 0, .{ .shift = true }), true);
    try modal.insertText(" \n\x00");
    try std.testing.expectEqualStrings("aé \n\x00z", modal.answer().?);
    _ = modal.handleKey(testKey(.backspace, 0, .{}), true);
    _ = modal.handleKey(testKey(.delete, 0, .{}), true);
    try std.testing.expectEqualStrings("aé \n", modal.answer().?);
    _ = modal.handleKey(testKey(.home, 0, .{}), true);
    _ = modal.handleKey(testKey(.arrow_right, 0, .{}), true);
    _ = modal.handleKey(testKey(.delete, 0, .{}), true);
    try std.testing.expectEqualStrings("a \n", modal.answer().?);
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.space, ' ', .{}), true));
    try modal.insertText(" "); // translated Space, not approval
    try std.testing.expectEqual(KeyResult{ .picked = 0 }, modal.handleKey(testKey(.enter, 0, .{}), true));
    try std.testing.expectError(error.InvalidUtf8, modal.insertText("\xff"));
    var release = testKey(.backspace, 0, .{});
    release.action = .release;
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(release, true));
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.end, 0, .{}), false));
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.key_u, 'u', .{}), true));
}

test "secret presentation clone has only masks and survives answer destruction" {
    var modal = try testSecret(std.testing.allocator, "ordinary detail");
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    try modal.insertText("secret");
    var copy = try modal.clone(std.testing.allocator);
    defer copy.deinit();
    try std.testing.expect(modal.eql(&copy));
    try std.testing.expect(copy.answer() == null);
    try std.testing.expectEqual(@as(usize, 0), copy.secret.len);
    try std.testing.expectError(error.NotEditable, copy.insertText("other"));
    _ = modal.handleKey(testKey(.home, 0, .{}), true);
    _ = modal.handleKey(testKey(.end, 0, .{ .shift = true }), true);
    try modal.insertText("xxxxxx");
    try std.testing.expect(modal.eql(&copy)); // equality never compares answers
    modal.deinit();
    try std.testing.expectEqual(@as(usize, 6), copy.mask.len);
    try std.testing.expectEqualStrings("ordinary detail", copy.content.detail.?);
}

test "entry growth failure is atomic and deletion wipes the live allocation tail" {
    var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{});
    var modal = try testSecret(failing.allocator(), null);
    defer modal.deinit();
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    try modal.insertText("original");
    failing.fail_index = failing.alloc_index;
    const long: [100]u8 = @splat('x');
    try std.testing.expectError(error.OutOfMemory, modal.insertText(&long));
    try std.testing.expectEqualStrings("original", modal.answer().?);
    _ = modal.handleKey(testKey(.backspace, 0, .{}), true);
    for (modal.secret[modal.secret_len..]) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    failing.fail_index = std.math.maxInt(usize);
    try modal.insertText(&long);
    try std.testing.expectEqual(@as(usize, 107), modal.answer().?.len);
    modal.clearAnswer();
    try std.testing.expectEqualStrings("", modal.answer().?);
    try std.testing.expectEqual(@as(usize, 0), modal.secret.len);
    // Capacity wiping at growth/clear is source-audited: secureZero precedes
    // ordinary allocator.free. Debug free then poisons memory with undefined;
    // inspecting freed storage cannot prove the earlier zeroing operation.
}

test "paged prompts retain readable lines and only page on overflow" {
    const detail = "Host: example.org\n\nThe authenticity of this host can't be established.\nED25519 fingerprint: SHA256:abc123\nThis key is not known by any other names.\nDo you want to continue connecting?\n(yes/no/[fingerprint])?";
    var modal = try testSecret(std.testing.allocator, detail);
    defer modal.deinit();
    const roomy = modal.layout(120, 40);
    try std.testing.expectEqual(@as(u8, 7), roomy.detail_len);
    try std.testing.expectEqualStrings("Host: example.org", roomy.detail[0].text);
    try std.testing.expectEqualStrings("", roomy.detail[1].text);
    try std.testing.expectEqualStrings("The authenticity of this host can't be established.", roomy.detail[2].text);
    try std.testing.expectEqualStrings("(yes/no/[fingerprint])?", roomy.detail[roomy.detail_len - 1].text);
    try std.testing.expectEqual(@as(u16, 0), roomy.page_y);

    var safe = try testSecret(std.testing.allocator, "Host: test\nWarning: \u{202e}x\x1b[0m\xff");
    defer safe.deinit();
    try std.testing.expectEqualStrings("Host: test\nWarning: \\u{202E}x\\u{1B}[0m\\x{FF}", safe.content.detail.?);
    var copy = try safe.clone(std.testing.allocator);
    defer copy.deinit();
    try std.testing.expect(safe.eql(&copy));

    // A narrow, short window still exposes every line through paging.
    modal.resize(36, 12);
    const narrow = modal.layout(36, 12);
    try std.testing.expect(narrow.page_last < narrow.page_total);
    try std.testing.expect(narrow.page_y > 0);
    try std.testing.expectEqualStrings("The authenticity of this host", narrow.detail[2].text);
    var covered: usize = 0;
    while (true) {
        const l = modal.layout(36, 12);
        try std.testing.expectEqual(covered, l.page_first);
        for (l.detail[0..l.detail_len]) |line| try std.testing.expect(!line.ellipsis);
        covered = l.page_last;
        if (covered == l.page_total) break;
        _ = modal.handleKey(testKey(.page_down, 0, .{}), true);
    }
    modal.resize(120, 40);
    const expanded = modal.layout(120, 40);
    try std.testing.expectEqual(@as(usize, 0), expanded.page_first);
    try std.testing.expectEqual(@as(u16, 0), expanded.page_y);
    try std.testing.expectEqualStrings("Host: example.org", expanded.detail[0].text);
}

test "optional paging exposes all detail without gating approval and preserves focus on resize" {
    const detail: [1000]u8 = @splat('d');
    var modal = try testSecret(std.testing.allocator, &detail);
    defer modal.deinit();
    modal.resize(40, 12);
    const first = modal.layout(40, 12);
    try std.testing.expect(first.usable);
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    const long: [100]u8 = @splat('x');
    try modal.insertText(&long);
    try std.testing.expectEqual(KeyResult{ .picked = 0 }, modal.handleKey(testKey(.enter, 0, .{}), true));
    var covered: usize = 0;
    while (true) {
        const l = modal.layout(40, 12);
        try std.testing.expectEqual(covered, l.page_first);
        for (l.detail[0..l.detail_len]) |line| try std.testing.expect(!line.ellipsis);
        covered = l.page_last;
        if (covered == l.page_total) break;
        _ = modal.handleKey(testKey(.page_down, 0, .{}), true);
    }
    const anchor = modal.detail_anchor;
    modal.resize(80, 30);
    try std.testing.expect(modal.entryFocused());
    try std.testing.expectEqual(anchor, modal.detail_anchor);
    const wide = modal.layout(80, 30);
    try std.testing.expect(wide.entry_start <= modal.mask.cursor);
    try std.testing.expect(modal.mask.cursor - wide.entry_start < wide.inner_width);
    modal.resize(0, 0);
    try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.enter, 0, .{}), true));
    try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.escape, 0, .{}), true));
    modal.resize(80, 30);
    try std.testing.expect(modal.entryFocused());
}

test "paged button-only consent retains focus shortcuts and first-page approval" {
    const detail: [1000]u8 = @splat('d');
    var modal = try init(std.testing.allocator, .{
        .title = "Allow access?",
        .detail = &detail,
        .choices = &.{ .{ .label = "Allow", .key = 'a' }, .{ .label = "Cancel" } },
        .focused = 1,
        .cancel = 1,
        .detail_mode = .paged,
    });
    defer modal.deinit();
    modal.resize(40, 12);
    try std.testing.expectEqual(KeyResult{ .picked = 0 }, modal.handleKey(testKey(.key_a, 'a', .{}), true));
    _ = modal.handleKey(testKey(.arrow_left, 0, .{}), true);
    const focus = modal.focused;
    _ = modal.handleKey(testKey(.page_down, 0, .{}), true);
    const second = modal.detail_anchor;
    try std.testing.expect(second > 0);
    _ = modal.handleKey(testKey(.page_up, 0, .{}), true);
    try std.testing.expectEqual(@as(usize, 0), modal.detail_anchor);
    try std.testing.expect(std.meta.eql(focus, modal.focused));
    modal.resize(80, 30);
    try std.testing.expect(std.meta.eql(focus, modal.focused));
    try std.testing.expectEqual(KeyResult{ .picked = 0 }, modal.handleKey(testKey(.enter, 0, .{}), true));
}

test "unusable geometry permits only cancellation without losing selected control" {
    var modal = try testSecret(std.testing.allocator, "Security detail");
    defer modal.deinit();
    _ = modal.handleKey(testKey(.tab, 0, .{}), true);
    try modal.insertText("abcdef");
    _ = modal.handleKey(testKey(.arrow_left, 0, .{ .shift = true }), true);
    const mask = modal.mask;
    for ([_]u16{ 0, 1, 8, 20, 30, 40, 80 }) |cols| {
        for ([_]u16{ 0, 1, 4, 7, 9, 12, 40 }) |rows| {
            modal.resize(cols, rows);
            const l = modal.layout(cols, rows);
            if (!l.usable) {
                try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.enter, 0, .{}), true));
                try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.tab, 0, .{}), true));
                try std.testing.expectEqual(KeyResult.ignored, modal.handleKey(testKey(.backspace, 0, .{}), true));
                try std.testing.expectError(error.NotEditable, modal.insertText("blocked"));
            } else {
                try std.testing.expect(l.buttons_y < rows);
                try std.testing.expect(l.entry_y < rows);
                try std.testing.expect(l.buttons_x + buttonsWidth(modal.content.choices) <= cols);
            }
            try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.key_c, 'c', .{ .ctrl = true }), true));
            try std.testing.expectEqual(KeyResult{ .picked = 1 }, modal.handleKey(testKey(.key_g, 'g', .{ .ctrl = true }), false));
            try std.testing.expect(modal.entryFocused());
            try std.testing.expect(std.meta.eql(mask, modal.mask));
        }
    }
}
