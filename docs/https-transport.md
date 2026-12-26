# HTTPS transport

Rex HTTPS connections use Zig calling native OpenSSL 3 directly, one in-process
TLS worker and one private Unix listener. `HttpsBridge.zig` owns the forwarding
state machine; `c.h` imports library headers only. There is no project-owned C
engine or private C bridge API. The existing WebSocket implementation receives
an ordinary blocking plaintext fd and the original remote HTTP authority.
It neither owns TLS state nor sees the bridge's private admission bytes.

## Endpoint and trust

`https://host[:port]` defaults to 443. An empty path or `/` is accepted;
credentials, other paths, queries, fragments, controls and scoped IP literals
are rejected. Brackets are required for IPv6. The certificate identity is
the unbracketed DNS name or IP address, without the port. Only DNS names
receive SNI. The HTTP Host value preserves brackets and an explicit port.
Unix, HTTP, bare-host, `local` and `REX_SERVER` selection retain their
existing behavior. There is no insecure mode, downgrade or redirect.

HTTPS and TCP endpoints both store only `{ host, port }`. The Client-owned
HTTPS provider retains the original HTTP Host text. The TLS bridge detects
IP addresses and makes its own NUL-terminated host copy for OpenSSL.

Client captures the effective endpoint, `XDG_RUNTIME_DIR`, `SSL_CERT_FILE`
and `SSL_CERT_DIR` before starting its application thread. The provider
resolves DNS on first use and retains those addresses for its lifetime.
The native context loads the selected CA file once; an OpenSSL CA directory
uses OpenSSL's hashed-directory lookup. Unset trust inputs select the compiled
OpenSSL locations; empty inputs disable the corresponding source. A missing
compiled default is not evidence that usable roots exist. An explicit file
that cannot be loaded fails initialization.

Nix wraps the one installed executable used by CLI, `nix run` and the desktop
entry. It supplies the packaged CA bundle only when `SSL_CERT_FILE` is unset,
preserving empty values and `SSL_CERT_DIR`. Arch packages depend on OpenSSL 3
and CA certificates. Debian/Ubuntu builds need `libssl-dev` and
`ca-certificates`. Binary tarballs dynamically depend on the distribution's
OpenSSL 3 libraries and root installation; they bundle neither.

## Ownership and admission

The module binding in `rex.zig` references the actual originating Client.
App owns that Client. Endpoint equality does not authorize a different
Client, and a failed or stopped binding cannot silently restart. Registration
precedes the application thread, and spawn rollback removes only its own
registration.

First use reserves startup under the module mutex. The sole TLS worker
resolves DNS, loads trust and creates its listener outside the mutex, then
rechecks stop before publication. Concurrent openers wait on a persistent
eventfd latch. They never drain another waiter's notification. Canceling a
waiter leaves a surviving opener's initialization intact.

The listener lives in an unpredictable 0700 directory under the captured
runtime directory, or `/tmp` when unset. Its socket is 0600. Both ends check
same-process/same-UID peer credentials; dial checks directory/socket type,
permissions, ownership and inode identity. Runtime paths must be absolute
and short enough for a Unix address.

Each control or data open independently dials that listener. Each accepted
connection has its own remote TCP socket, SSL object, BIO pair, retry buffers
and staging. A local connection remains factory-owned while TLS verifies the
chain and DNS/IP identity. The worker reports a private four-byte result only
after verification and handshake ciphertext drain. The factory consumes that
result, rechecks caller cancellation/deadline and module stop, then commits
the fd handoff under the mutex. WebSocket consumes the fd on handshake entry,
including a failed HTTP upgrade. The worker never closes that application fd.

## Collection is separate from terminal return

Closing either or both WebSockets, or returning from the terminal thread,
does not stop the provider. The retained Client owns its backing until App
destroys it. Existing App rollback and final destruction close the frontend
before Client collection; they need no new App ownership field.

Client publishes actual thread completion through its mailbox and ready
notification. Destruction gives exact block cleanup a fixed 2.2-second budget,
then seals the provider and signals stop if needed to unblock raw-fd calls.
It joins the application thread before joining the TLS worker, destroying
native backing, clearing the registration and freeing captured inputs.
The session's data-close, exact-block-cleanup, control-close order is unchanged.
There are no other HTTPS borrowers or future-job collectors in this change.

Acquisition has a 15-second caller budget, including shared-startup waiting.
Each accepted remote setup also has a finite worker deadline. DNS cancellation
uses the existing Zig I/O implementation and collects its tasks before the
worker exits. Native root loading, filesystem, crypto and kernel calls remain
cooperative: the cleanup budget triggers transport abort, not a universal
wall-clock bound on joining those calls.

## Forwarding and remaining contracts

Each channel has two 65,536-byte BIO capacities, 16,384-byte plaintext read
and write buffers and a 4,096-byte ciphertext buffer. A worker visit performs
finite network moves and at most one application SSL read and write; WANT
alone is not progress. TLS retries retain their original pointer, length and
bytes. Errors are checked independently of staging credit, and terminal
readiness is latched to avoid permanently ready HUP loops. These are explicit
staging bounds, not a bound on OpenSSL internals, certificates or kernel queues.

Application send acceptance means bytes reached a local socket. It does not
mean ciphertext drained or the remote application received them. Local close,
provider stop and errors may discard staged bytes; they do not promise a
graceful TLS shutdown. Clean remote TLS EOF preserves preceding plaintext.

This implements the scoped two-channel transport and current App/Client
lifetime. It does not complete the broader C4/C5/C6 contracts: application
send/event scheduling, ciphertext-drained completion, whole HTTP-upgrade
cancellation and classified diagnostics remain separate work. There are no
WebSocket changes, pinned-Zig changes, reconnect, file transfer or forwarding
features in this implementation.
