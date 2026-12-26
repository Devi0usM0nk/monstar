# SSH transport

Monstar passes `ssh://` targets unchanged to `rex __internal ssh-tunnel TARGET`.
Rex owns SSH configuration, destination discovery and the choice between its
forward and stdio modes. Monstar does not launch OpenSSH directly, synthesize a
remote command, or implement reconnect, transfers or forwarding features.

## The transport owns one lazy helper

`rex.zig` parses the endpoint and dispatches to `SshTunnel.connect`. The Rex
Client has no SSH state, registration, prompt or cleanup methods. `SshTunnel`
owns the module-level helper registry and its independent I/O runtime. The first
factory open starts the helper; concurrent matching opens join preparation.
Only a compatible protocol-1 `ready` report with a supported mode and valid
Unix socket path establishes the route. A file at that path alone is insufficient.
Each control or terminal-data open returns a fresh fd and `localhost` authority.
`Connection { fd, host }` and WebSocket's consume-on-handshake-entry ownership
remain unchanged. A failed helper stays registered until final release and cannot be
replaced by a later open.

Factory callers do not need to construct a terminal Client or register an App.
App separately retains an authentication/lifetime handle before starting its
Client. Retaining captures environment and launch inputs without starting the
helper. The handle exposes prompts and a dedicated notification fd, never Rex
snapshot notifications. Without an interaction handle, authentication-free opens
work; a helper prompt fails with `AuthenticationRequired` instead of hanging or
reading credentials from terminal input. Unretained factory backing lives until
process exit; an explicit retained owner releases it after its borrowers finish.

The supervisor continues reading stdout and draining stderr after readiness.
Forward-mode `reconnecting` temporarily prevents new opens; unknown reports or
incompatible route/mode reports prevent new use without replacing the accepted
route. Exit, EOF and service failure make loss permanent and wake preparation
waiters and the interaction handle. Established sockets observe their helper
route closing. The supervisor never closes a borrowed network
fd to signal loss. Diagnostics retain typed, allowlisted information rather than
helper stderr, raw target credentials or arbitrary remote failure text.

Terminal EOF closes the output channel but leaves the provider owned. App retires
authentication, requests transport shutdown, stops its input/output pipeline and
closes its output fd, then joins its Client before releasing the transport.
The transport waits for pending factory opens, joins its supervisor and frees
its registry and interruption backing. Partial startup uses the
same release sequence. A gated, syscall-only Linux child launch records every
pipe and the exact PID before failures can occur; shutdown tries the helper
protocol, TERM and process-group KILL before exact child collection.

## Authentication never enters terminal input

The helper's confirm, secret and message metadata selects the dialog. Raw helper
IDs and process identities stay private; App receives owned text and local
attachment/registration/challenge identities. Replies revalidate those identities
both before encoding and before queueing. Withdrawal or revocation can retract
an unstarted answer; a partially written line must finish or retire the helper
channel before another command. Commands and secret capacities are erased on
release, and the helper's encoded answer-line bound is 65,536 bytes including LF.

Cancel starts focused. Non-cancel actions and text entry wait 600 ms; cancellation
does not. Tab and arrow keys move control focus, Enter selects the focused choice,
and Escape or Ctrl+C/Ctrl+G cancels. Secret entry accepts UTF-8 edits, selection,
and clipboard/primary-selection paste. Raster clones contain mask geometry only.
App routes paste to the destination selected when the request starts. Closing
the dialog or moving focus discards its pending paste through the existing Clipboard
transfer lifecycle. Clipboard and Window retain their upstream APIs unchanged.
App uses Window's existing API to disable compositor IME for secret dialogs and
clears transient compose and pending IME state when dialog focus changes.

Security text preserves line breaks and wraps at word or path boundaries.
Other controls, invisible characters, invalid UTF-8 and bidirectional formatting
use printable escapes. The dialog grows to fit the text within the window;
PgUp/PgDn and the paging hint appear only when the full detail does not fit.
Approval does not depend on reading every page. When the current geometry cannot
show the controls safely, only cancellation works.
Acknowledging a message does not assert authentication success.

## Shutdown and interoperability evidence

Production startup preserves the existing **no-timeout default**. An internal
caller may supply one absolute awake-clock `SshTunnel.Options.startup_deadline`.
It is shared by launch, preparation, authentication and Unix acquisition, is
never renewed, and no longer constrains established authentication prompts.
Expired startup challenges cannot accept or start writing answers.

Window close requests helper shutdown before joining Client. Closing the helper's
route unblocks the existing WebSocket operations without adding SSH state to
Client or WebSocket. Native window-close tests forced a silent SSH server,
three stalled HTTP upgrades, three stalled Rex welcomes and an established socket
write blocked by a stopped Rex server. Each close exited successfully and
collected the helper in about 16 ms. The blocked-write case confirmed an actual
Linux `write` sleeping in `sock_alloc_send_pskb` after five 512 KiB pastes.
Three further runs stopped the helper's process group so neither protocol stop
nor TERM could complete; existing KILL escalation collected it in about 515 ms.
The two shutdown grace periods, retained from the archived helper launcher, allow
up to 250 ms for the protocol stop and another 250 ms after TERM. Both waits end
early if the child exits. A syscall trace of the stopped-helper case measured
TERM 250.8 ms after the stop write, KILL at 501.5 ms and exact-child collection at
502.3 ms. The cooperative trace collected the already-exited child at 8.9 ms.
End-to-end timings also include native close dispatch and test-harness overhead;
16 ms is not a fixed application delay. These are measured close/cleanup results,
not a new connection timeout policy.
The optional preparation timestamp is not a deadline for later WebSocket I/O.

The tested baseline is Rex `1.0.0-preview.1`, commit
`011a9bdf320fa186361db5cc134ff0aa5bf9bd83`, helper protocol 1, server API 31
(support 0–31). Monstar still sends hello/minimum API revision 19. The tested
Linux/amd64 executable was adapted for NixOS; its SHA-256 is
`efc7957a795699571abd22154069c67c149209d81b877c8befd40c5fa5ed9c2f`, not the
hash of an unmodified release download.
The internal helper protocol is version-sensitive; a newer installed Rex is not
silently treated as this baseline.

Local integration used a private unprivileged OpenSSH server and that pinned Rex
binary. It exercised actual control plus terminal-data setup and shell input/output,
host confirmation, encrypted-key passphrase authentication, concurrent distinct
factory fds from one helper without constructing a Client or App, fresh control
connections after both previous sockets closed, terminal-EOF provider survival,
permanent helper loss and explicit/process-exit collection. Direct Unix and TCP
controls exercised shell input/output without starting an SSH helper.
Controlled protocol tests cover post-ready state distinctions, unsupported and
malformed reports, stderr/stdout flooding, stale/retracted answers, launch failures,
explicit finite startup expiry and default no-deadline cancellation. Controlled
tests are not evidence of remote interoperability.

Real forwarding-denied tests used OpenSSH 10.6p2 with both
`AllowStreamLocalForwarding no` and `DisableForwarding yes`. With the normal SSH
`LogLevel INFO`, the pinned helper returned `mode=stdio` for both restrictions.
Native Monstar completed control plus terminal-data setup and shell input/output
through each stdio route, then closed and collected its helper. The
forwarding-allowed control returned `mode=forward` and completed shell I/O.

Rex needs SSH channel-refusal diagnostics to select this fallback. A paired test
with `LogLevel ERROR` suppressed those messages and exited before `ready` with a
WebSocket reset and `error_kind=other`, even without Monstar. At INFO, the helper
received `channel ... open failed: connect failed: open failed`, checked that the
remote server was running and selected its built-in `dial-stdio` route. Quiet SSH
logging can therefore prevent this pinned helper from recognizing a forwarding
restriction. Monstar neither rewrites SSH diagnostics nor substitutes its own
fallback. These results do not mark Linear milestones or user acceptance complete.

The real fixture used loopback connections on one machine. Separate-host,
password-only, SSH-agent, config-alias, changed-host-key and destination-discovery
acceptance remain unverified. The full App-initialization fault matrix and every
launch-barrier, revocation and IME race have not been exercised.
