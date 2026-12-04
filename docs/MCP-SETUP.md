# Runtime analysis MCP — uiautomator2-mcp

Dynamic/runtime analysis needs to **drive the app on a device**: launch it, dump the UI tree,
tap through flows, type input, and reach the screen that triggers the code you're testing (e.g.
open the QR scanner so a crafted image hits the native recognizer you're fuzzing, or walk an
auth flow while a Frida script is attached).

This repo's runtime workflow uses **[uiautomator2-mcp](https://github.com/fdciabdul/uiautomator2-mcp)**
by [@fdciabdul](https://github.com/fdciabdul) — an MCP server that exposes Android device
automation (via [openatx/uiautomator2](https://github.com/openatx/uiautomator2)) to Claude
Code, Cursor, and other MCP clients.

## What it gives the agent

| Category | Tools |
|---|---|
| Screen | `screenshot`, `screen_on/off`, `unlock`, `screen_rotation` |
| UI inspection | `dump_hierarchy`, `dump_hierarchy_summary`, `find_element(s)`, `xpath_query` |
| Interaction | `click`, `click_element`, `long_click`, `double_click`, `swipe`, `scroll_to`, `drag`, `pinch_*` |
| Text / keys | `input_text`, `clear_text`, `get/set_clipboard`, `press_key` |
| Apps | `app_start`, `app_stop`, `app_current`, `app_list` |
| Device | `connect_device`, `device_info`, `shell_command`, `open_notification`, `open_quick_settings` |
| Automation | `set_watcher`, `remove_watcher`, `wait_for_element`, `get_toast` |

## Prerequisites

- Python **3.10+**
- Android device or emulator with **USB/ADB debugging**; `adb devices` must list it
- ADB on `PATH`

## Install

```bash
git clone https://github.com/fdciabdul/uiautomator2-mcp.git
cd uiautomator2-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt        # mcp, uiautomator2, Pillow
```

## Register with your agent

**Claude Code:**
```bash
claude mcp add --transport stdio uiautomator2 -- \
  /path/to/uiautomator2-mcp/.venv/bin/python \
  /path/to/uiautomator2-mcp/server.py
```

**Generic MCP client (`mcpServers` config):**
```json
{
  "mcpServers": {
    "uiautomator2": {
      "command": "/path/to/uiautomator2-mcp/.venv/bin/python",
      "args": ["/path/to/uiautomator2-mcp/server.py"]
    }
  }
}
```

On first use, call `connect_device` (uiautomator2 pushes its on-device agent), then
`app_start <package>` and `dump_hierarchy_summary` to see the screen.

## How it fits the workflow here

- **`reverse-engineer`** → after static analysis, drive the app to confirm which endpoints/flows
  are live and reachable.
- **`runtime/` Frida scripts** → spawn the app with a TLS-unpinning / bypass script attached,
  then use the MCP to walk the UI and generate the traffic/behaviour you want to observe.
- **`afl-fuzzing`** → navigate to the feature that feeds the native parser (e.g. the QR/barcode
  scanner) to validate reachability of your fuzz target in the real app.

> **Authorized use only.** Automate only devices you own and apps you're permitted to test.

## Credit

MCP server: **[fdciabdul/uiautomator2-mcp](https://github.com/fdciabdul/uiautomator2-mcp)**
(built on [openatx/uiautomator2](https://github.com/openatx/uiautomator2)). Not vendored here —
install from upstream; it keeps its own license.

## Burp CA on Android 14+ (alternatives to KernelSU mount-ca)
The `/setup` flow trusts the proxy CA via `mount-ca.sh` (KernelSU, conscrypt/APEX). For
**Magisk / rootAVD (x86_64)** users, a Magisk module is easier:
- **BurpCA-AutoTrust** (github.com/Hrishikesh7665/BurpCA-AutoTrust) or **AlwaysTrustUserCerts /
  conscrypt-trust-user-certs** (fox-it) — bind-mount the user CA into the system/APEX trust store
  on every boot. Install the module, push the Burp CA to the user store, reboot.
- Manual (root): convert Burp DER→PEM, `subject_hash_old` rename, copy to
  `/system/etc/security/cacerts/<hash>.0` (chmod 644) via an overlay/remount.

---

# Intercept-request MCP backends — Burp + Gori

Two interchangeable "intercept the app's HTTP(S)" backends are wired as MCP servers in the repo's
`.mcp.json` (project scope), so the agent can read/replay captured traffic through either one:

| Backend | Proxy listen | Emulator proxy | MCP transport | Tools |
|---|---|---|---|---|
| **Burp Suite** | `127.0.0.1:8080` | `10.0.2.2:8080` | SSE `http://127.0.0.1:9876/` (MCP extension) | `mcp__burp__*` (`get_proxy_http_history[_regex]`, `send_http1/2_request`, `set_proxy_intercept_state`, repeater/intruder, …) |
| **Gori** ([hahwul/gori](https://github.com/hahwul/gori)) | `127.0.0.1:8070` | `10.0.2.2:8070` | stdio `gori mcp --tools '@recon,create_repeater'` | `mcp__gori__*` (41 tools: `intercept_get/list`, `list_history`, `get_flow`, `compare_flows`, `send_request`, `create_repeater`, `decode`, `jwt_decode`, `probe_scan`, `list_js_endpoints`, issues/notes, …) |

`.mcp.json` (committed with the toolkit):
```json
{ "mcpServers": {
  "gori": { "type": "stdio", "command": "gori", "args": ["mcp", "--tools", "@recon,create_repeater"], "env": {} },
  "burp": { "type": "sse", "url": "http://127.0.0.1:9876/" }
} }
```
- A **project-scoped stdio** server (gori) shows `⏸ Pending approval` until you approve it once
  (run `claude`, approve the prompt). Burp (SSE) connects immediately while Burp is running.
- Re-add from scratch: `claude mcp add gori --scope project -- gori mcp --tools '@recon,create_repeater'`
  (or `--tools '*'` for every tool) and
  `claude mcp add burp --scope project --transport sse http://127.0.0.1:9876/`.

## Pick a backend at runtime
Only the **emulator proxy** differs; the CA-trust step is identical (see below).
```bash
adb shell settings put global http_proxy 10.0.2.2:8080   # -> Burp
adb shell settings put global http_proxy 10.0.2.2:8070   # -> Gori
adb shell settings put global http_proxy :0              # off
```
Start the capturing proxy for whichever you chose: **Burp** = open Burp (proxy 8080 + MCP
extension on 9876); **Gori** = `gori` (TUI, proxy 8070) — `gori mcp` itself does *not* start a
proxy, it reads the shared project DB that the TUI/CLI fills. Gori paths-binds its MCP project to
the git workspace, so run both from this repo dir (or pass `--use-active-project`).

## Trust the proxy CA (needed for both; pinning already handled by de-pin patch)
Each proxy has its own CA. Export it, then install into the emulator **system** store with the
no-reboot tmpfs bind-mount (rooted AVD, `/system` not `-writable-system`):
```bash
# Burp CA:  curl -s -x http://127.0.0.1:8080 http://burp/cert -o ca.der && openssl x509 -inform DER -in ca.der -out ca.pem
# Gori CA:  cp "$(gori ca)" ca.pem            # gori ca prints its root CA path
HASH=$(openssl x509 -subject_hash_old -in ca.pem -noout | head -1); cp ca.pem "$HASH.0"
adb push "$HASH.0" /data/local/tmp/
adb shell 'su 0 sh -c "
  mkdir -p /data/local/tmp/cacerts; cp /system/etc/security/cacerts/* /data/local/tmp/cacerts/ 2>/dev/null
  cp /data/local/tmp/'$HASH'.0 /data/local/tmp/cacerts/
  mount -t tmpfs tmpfs /system/etc/security/cacerts
  cp /data/local/tmp/cacerts/* /system/etc/security/cacerts/
  chown root:root /system/etc/security/cacerts/*; chmod 644 /system/etc/security/cacerts/*
  chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts/* "'
```
For apps with pinning, de-pin first (`/patch-apk`: null the OkHttp `CertificatePinner.check`),
since a user/system CA alone does not defeat certificate pinning.

> `gori mcp --read-only` serves read-only tools for an untrusted agent; `--insecure-upstream`
> skips upstream TLS verification for `send_request`/fuzz when targeting intercepted hosts.

