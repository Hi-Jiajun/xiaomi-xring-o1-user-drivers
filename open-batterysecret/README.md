**English** | [简体中文](README.zh-CN.md)

# open-batterysecret

Independent, pure C11, zero-dependency open-source charging authentication and
USB-PD PPS safety daemon for Xiaomi XRING O1 (`dijun`) platforms running
generic Linux or HarmonyOS (`aarch64-linux-ohos` musl).

License: `Apache-2.0` (strictly 0 bytes of OEM secret material in this repository).

## Why This Daemon Exists

`open-batterysecret` replaces the proprietary Android/Sidecar `batterysecret`
binary and eliminates all four verified flaws of legacy periodic-polling
kernel workarounds:

1. **Fuelgauge battery authentication (`authentic = 1`)**:
   Writes `/sys/class/xm_power/fuelgauge/strategy_fg/authentic = 1` at startup
   (unblocking wired quick-charge and 50W wireless charging), supporting either
   optional runtime-loaded RFC 2104 HMAC-SHA256 32B challenge-response keys or
   pure software flag release (`--fg-mode auto|soft|strict`).
2. **Pure event-driven `poll(-1)` architecture (zero periodic polling)**:
   Uses `NETLINK_KOBJECT_UEVENT` + `poll(-1)` + state-edge debounce instead of
   a 1000ms timer, eliminating `ex_pd_protocol.ko` `mca_log_err` spam and
   preventing periodic deep-sleep I2C wakeups. Routine fuelgauge SOC change
   ticks (`POWER_SUPPLY_NAME=battery` `ACTION=change`) are filtered out.
3. **Xiaomi 90W original adapter (`adapter_svid == 0x2717`) UVDM handshake**:
   Implements the complete verified one-way UVDM state machine
   (`cmd=1,2,3 -> cmd=4 -> cmd=5 -> skip cmd=8 on dijun -> "7,01000000" ->
   "6,01000000" -> verify_process=0 before verified=1`), supporting both an
   optional user-supplied external keyfile and zero-key one-way probe mode for
   single-shot live verification.
4. **Third-party generic PPS full-speed unlock and OCP safety guardrails**:
   - Strictly isolates `adapter_svid != 0x2717` and defers when `verify_process != 0`.
   - Reads `/sys/class/tcpc/type_c_port0/caps_info` directly (zero `ex_pd_protocol` log spam).
   - 100W/140W 5A-class (`>= 4200mA`, `>= 18V`) generic PPS: unlocks uncapped `DIV_4`.
   - 45W-80W (`3000-4199mA`, `>= 18V`) generic PPS: applies `-800mA` FCC cap via
     `/sys/class/xm_power/charger/charger_thermal/wired_chg_curr` **before**
     `verified = 1` (preserving any stricter existing thermal cap and restoring
     on unplug) to prevent `ibus_compensation=200mA` OCP disconnects.
   - 11V/5A `DIV_2`-only generic PPS: actively writes `verify_process = 0`
     (keeping `verified = 0`) to trigger `MCA_EVENT_CHARGE_VERIFY_PROCESS_END`
     and prevent 18W Buck deadlock.

## Runtime Security Hardening

- Calls `umask(0022)` on entry; **zero** `fchmod`, `fchmodat`, or `chmod` calls.
- PIE + `GNU_RELRO` + `BIND_NOW` + `PT_GNU_STACK` non-exec + `TEXTREL = 0`.
- HarmonyOS AArch64 target builds with `-mbranch-protection=pac-ret+b-key+bti`,
  `-Wl,-z,force-bti`, `-fno-emulated-tls`, and `DT_NEEDED = [libc.so]` only.
- Optional key material is loaded into bounded heap/stack buffers and wiped via
  volatile `obs_secure_zero()` immediately after parsing and on exit.

## Optional External Keyfile Format

This repository contains **zero** vendor keys. If an end user extracts keys from
their own device offline, they may pass `--key-file /path/to/local.keys` (chmod
`0600` owned by root, stored outside this repository):

```ini
# Optional 32-byte (64-hex) fuelgauge HMAC-SHA256 keys (up to 3 slots)
fg_key.0 = <64 hex chars>

# Optional Xiaomi 0x2717 PD auth slot (0..9): 16-byte seed + 32-byte HMAC key
pd_slot.0.seed = <32 hex chars>
pd_slot.0.key  = <64 hex chars>
```

Without `--key-file`:
- Fuelgauge auth (`--fg-mode auto`, default) uses software release (`authentic = 1`).
- Xiaomi `0x2717` adapters use zero-key one-way probe mode (`--probe-zero-key`,
  default) unless `--strict-mi-key` is passed.

## Quick Build and Verification

```sh
# Standalone host build + L1 unit test
make -C open-batterysecret host test

# Full L1 + L2 + L3 verification pipeline from repository root
python3 scripts/build_and_verify.py --out-dir .build_tmp/out
```

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the complete independent sysfs and
wire protocol specification.
