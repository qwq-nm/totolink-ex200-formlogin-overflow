# TOTOLINK EX200 — Pre-Authentication Stack Buffer Overflow in `formLoginAuth.htm`

## Summary

The TOTOLINK EX200 Wi-Fi range extender (firmware `V5.2.3c.7200_B20190524`) runs a
lighttpd-based web management service. Its authentication hook dispatches requests
whose URI path contains `formLoginAuth.htm` to `Form_Login()` **before** the
`/tmp/loginAuth` session check is performed. `Form_Login()` copies the `flag` query
parameter into a short stack buffer with an unbounded string copy. A 16-byte value
already overwrites the saved frame pointer and saved return address, and the
function returns into attacker-controlled data, crashing the root-owned `httpd`.

- **Class:** Stack-based buffer overflow (CWE-121)
- **CVSS 3.1:** `6.5` — `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`
- **Authentication:** none (pre-authentication)
- **Impact:** denial of service of the web management service; saved program-counter
  control demonstrated with a marker address. Full code execution was **not**
  constructed and is not claimed.

## Affected product

| Field | Value |
|---|---|
| Vendor | TOTOLINK |
| Product | EX200 300Mbps Wi-Fi Range Extender |
| Firmware | `V5.2.3c.7200_B20190524` |
| Firmware SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Component | `lighttpd` management service, `Form_Login` (`userloginAuth` hook) |

The firmware image is the official vendor release
(`TOTOLINK_CS133E-EN_EX200_WX005_8196E_SPI_4M32M_V5.2.3c.7200_B20190524_ALL.web`).

## Technical details

1. The lighttpd auth hook (`userloginAuth`) matches `formLoginAuth.htm` in
   `uri.path` and calls `Form_Login()` directly, before the session-state file
   check.
2. `Form_Login()` parses the query string and copies the `flag` value with a
   `strcpy`-family call into a stack buffer at `fp+0xa70` that is only 4 bytes
   initialized. The saved frame pointer is at `fp+0xa78` (8 bytes past the buffer)
   and the saved return address at `fp+0xa7c` (12 bytes past the buffer).
3. The query parser accepts values up to 127 bytes, so a 16-byte value is enough to
   overwrite the saved frame pointer and return address.
4. On function return the program counter becomes the overwritten value
   (`0x41414141` when using `A` bytes), and the process dies with `SIGSEGV`
   (exit code 139). Values of 128/256/512/1024 bytes are truncated to 127 bytes by
   the parser and crash later in the formatted-write path.

The management service runs as `root`; a single unauthenticated request therefore
takes down the device's web management plane.

## Proof of concept

Trigger (the device must be reachable on the LAN-side management interface):

```http
GET /formLoginAuth.htm?flag=AAAAAAAAAAAAAAAA HTTP/1.1
Host: <device>
Connection: close
```

Control: `flag=short` — the handler returns normally, saved return address keeps its
original value, no crash.

The overflow was reproduced in a local QEMU MIPS user-mode emulation of the official
firmware (`qemu-mips-static` + `chroot` + the firmware's own `lighttpd`), not on a
physical device. Control and trigger runs shared the same emulated `httpd` and
network namespace; the run protocol and raw logs are retained by the authors.

## Impact

- Unauthenticated remote denial of service of the web management service.
- Corruption of the saved control flow: the saved program counter is controllable
  (demonstrated with a non-mapped marker address).
- No address leak, no ROP chain and no code execution were demonstrated.

## Mitigation

- Restrict the web management interface to a trusted LAN and block WAN-side access
  to the management port.
- Do not expose the device's management UI to untrusted networks.
- Vendor fix pending. Suggested fix: bound the copy into the `fp+0xa70` buffer,
  validate the `flag` parameter length before copying, and move the
  `formLoginAuth.htm` branch behind the session check.

## Timeline

- 2026-11-27 — vulnerability discovered and statically traced.
- 2026-11-30 / 2026-12-01 — reproduced in local emulation (control, 16-byte
  boundary, 128/256/512/1024-byte groups; 70/70 checks passed).
- 2026-12-01 — public advisory.

## Credits

Liu Puzhennan (@qwq-nm), Chen Hui.

## Disclaimer

This advisory is published for defensive purposes. The proof of concept only
demonstrates a denial of service against a device you own or are authorized to test.
Do not use it against third-party systems.

## Figures

Official vendor / product / version pages (captured 2026-11-30):

![Figure 1](evidence/vendor-01-global-home.png)

*Figure 1 — TOTOLINK官网-全球首页.*

![Figure 2](evidence/vendor-02-ex200-product.png)

*Figure 2 — TOTOLINK越南官网-EX200产品页.*

![Figure 3](evidence/vendor-03-support-download.png)

*Figure 3 — TOTOLINK越南官网-EX200支持下载页-版本VN_V5.*

![Figure 4](evidence/vendor-04-download-center.png)

*Figure 4 — TOTOLINK越南官网-下载中心-EX200.*

