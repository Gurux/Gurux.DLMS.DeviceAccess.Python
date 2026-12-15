# Gurux.DLMS.DeviceAccess.Python

Reusable Python port of `Gurux.DLMS.DeviceAccess.Net`. The library owns meter
session coordination; applications supply a Gurux DLMS client and an
`IGXAsyncMedia` transport. Python 3.10 or later is required.

## Usage

The reader uses the PyPI package `gurux-compression` for V.44 compression and
decompression when requested by the DLMS client. Configure compression through
`client.compression_options.v44`. The reader uses the configured codeword and
ordinal widths, dictionary size, maximum string length and history limit for
each packet. Packet mode ignores the Stream history limit. An existing client compression handler takes
precedence. Disposing the reader detaches its own handler.

```python
from gurux_dlms.secure import GXDLMSSecureClient
from gurux_dlms.enums import Authentication, InterfaceType
from gurux_dlms_device_access import (
    GXDLMSReader, GXDLMSReaderOptions, GXDLMSConnectOptions,
)

async def read_meter(media):
    # media implements gurux_common.IGXAsyncMedia.
    client = GXDLMSSecureClient(
        True, 16, 1, Authentication.NONE, None, InterfaceType.WRAPPER
    )
    async with GXDLMSReader(client, media, GXDLMSReaderOptions()) as reader:
        await reader.connect_async(GXDLMSConnectOptions())
        target = client.objects.find_by_ln(0, "1.0.1.8.0.255")
        return await reader.read_async(target, 2)
```

## Behavior

- Native `await media.open()/send()/receive()/close()` and
  `async with media.begin_synchronous()`. No synchronous transport adapter.
- One reader per client/connection and event loop. Whole operations, including
  request builders and invoke/block counters, are serialized.
- Cancel asyncio tasks to cancel operations. A cancelled active exchange closes
  media so a late reply cannot contaminate the next operation. Cancelling a task
  waiting for the session gate leaves the active exchange intact.
- Each complete packet has one deadline, including fragmented receives.
  Explicitly rejected packets have bounded retries; timed-out requests are never
  resent automatically because writes/actions may already have executed.
- `connect_async` opens/authenticates/discovers; `initialize_connection_async`
  omits discovery. Adding objects manually does not imply discovery is complete.
  `association_view_loaded=True` marks a caller-provided previously read view.
- Reader options and connection options are copied. Handshake settings are
  retained for reconnects; operation defaults resume before discovery.
- Local rights checks can be disabled globally or per operation. Meter rights
  still apply. Legacy and version 3 masks are checked. Lists preflight all rights.
- `write_async(target, index)` writes the current value;
  `write_async(target, index, None)` writes a null candidate. Candidates are
  committed only after acceptance. Failed profile reads restore the old buffer.
- `close_async` allows reconnect. `dispose_async` is terminal, closes media and
  detaches callbacks. Neither disposes the caller-owned client/media objects.
- Blocking methods omit `_async`, e.g. `reader.connect()` and `reader.read()`.
  They share a persistent loop, must be used on one thread, and cannot be called
  inside a running event loop. Do not mix blocking/async ownership on one reader.
- `on_trace`, `on_packet_trace`, `on_notification_received`, `on_notification`,
  and firmware `on_progress` callbacks run inline. Diagnostic/progress observer
  exceptions are isolated. Other callback exceptions propagate. Do not call
  another reader operation from a callback. No implicit console or file logging.
- `on_mode_e(media, operation, baud_rate)` lets the host configure optical serial
  settings. It may return an awaitable. Common has no serial-specific contract.
  A media initializer replaces built-in optical negotiation.
- Key selection is host-owned through `on_key_path_requested`; the reader does
  not attach key callbacks to the client or cache selected paths.

Firmware supports transfer, missing-block retries, identity-checked resume,
bounded verification/status polling, activation and reconnect after activation.
It never repeats the activation action during recovery. Durations in reader and
connection options are milliseconds, except certificate HTTP timeout and
firmware polling/deadline values, which are seconds.

Certificate workflows generate client/meter CSRs, submit a Gurux-compatible
HTTP request, check returned public keys, import and verify exported DER, and
write PEM beneath an explicit output root. Service requests are bounded by
complete-request time and body size (including chunked bodies). The public
`GXCertificateService` accepts a caller-owned aiohttp session for pooling.
Crypto/XML/PEM dependency calls are synchronous; network I/O is asynchronous.
`generate_certificates_async` contacts its configured signing endpoint only when
called explicitly.


## License

GPL-2.0-only OR LicenseRef-Gurux-Commercial. See `LICENSE` for GPL version 2 and
`LICENSES/LicenseRef-Gurux-Commercial` for commercial licensing contact information.
Gurux: <https://www.gurux.fi/>.