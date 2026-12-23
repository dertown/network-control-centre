# Network Control Centre (NCC)

A self-hosted web control centre for a home or small-office network. It talks to your
routers, switches and DNS servers, keeps their credentials and your certificates in a vault,
and draws the network as a live map.

This first release (the MVP) covers:

- **Dashboard**: one screen for a quick look at the whole network. A status tile per area (internet
  link and live throughput, network devices, clients, virtual machines, storage, smart home, the
  next certificate to expire, and how many ports are open to the internet), then **Needs attention**:
  every problem from every area in one list, critical first (internet down, switching loops,
  offline devices or VM hosts, NAS disk and volume alerts, smart home alerts, expiring
  certificates, connections NCC can't read), each linking to the page that fixes it.
- **UniFi discovery (read-only).** Connects to a UniFi OS console such as the Dream Router 7
  and lists every gateway, switch and access point with **make, model, firmware, IP, ports,
  PoE, uplinks and clients**. Switches are found three ways:
  1. Switches adopted by UniFi report their own model code (for example `USL16LP` is shown as
     "Switch Lite 16 PoE"). Codes NCC does not recognise are still shown as the raw code.
  2. Switches from other vendors that speak **LLDP** are identified from their LLDP system
     name and description (for example "NETGEAR GS308E").
  3. When several wired clients share one UniFi switch port, NCC adds an **inferred unmanaged
     switch** on that port, so dumb switches still appear on the map.
- **Topology map** built from uplinks, LLDP and client tables, with live updates.
- **VLANs and firewall zones on the map**: networks, port VLAN profiles (untagged and tagged), Wi-Fi to VLAN mapping and zone-based firewall zones (Internal, Guest, DMZ, custom) from UniFi. Clients are coloured by VLAN, DMZ hosts are ringed in red, "Group by VLAN" boxes each network, and clicking a network highlights the links that carry it. Consoles without zone-based firewall get zones guessed from network purpose and name.
- **Switching loop detection**: finds switch ports that loop back to each other and names the
  exact switch and ports, on the Topology map (looping cables drawn in red or amber) and as a
  Dashboard alert. NCC spots a switch hearing its own LLDP (two of its ports cabled together,
  directly or through a dumb switch), duplicate cables between two devices, rings of cables
  through several devices, ports spanning tree is blocking, and UniFi's own loop-protection,
  STP and MAC-flapping events from the last 24 hours. LAGs are not counted as loops. A loop
  with an STP-blocked port is shown as contained (amber); one with nothing blocking it is red.
  Try it with `go run ./cmd/ncc-mock -loops`.
- **VLANs and clients** (VLANs page): create VLAN networks on the UniFi router (name, VLAN ID,
  subnet, DHCP range, isolation, internet access) and move clients between networks by drag and
  drop, one at a time or as a selection ("Select likely IoT" picks smart-home gear by vendor and
  name). Wi-Fi clients move with UniFi's per-client network override, so they keep the same SSID
  and password; wired clients move by changing the untagged VLAN of their switch port (everything
  on that port moves together, and ports leading to other switches or access points are never
  changed). Moved devices get an address in the new network straight away: Wi-Fi devices are
  disconnected and rejoin, PoE ports are power-cycled and other ports are switched off for about
  10 seconds. A fixed IP moves with the device, keeping its last number in the new subnet when
  free. Devices still on an old address are flagged, with a button to reconnect them. Every
  change is previewed first and audited. Changes need a UniFi account with a
  Network role that can change settings (Site Admin or Full Management), not View Only.
- **Firewall rules, zone policies and port forwards**: the **Firewall** tab (Monitor → Traffic & Firewall) lists the router's
  zone-based firewall policies (UniFi Network 9+) or older rule sets (WAN_IN, LAN_IN...), with
  zones, networks, address and port groups and clients named, and every port forward with where it
  lands and who may reach it. On a zone-based firewall a **zone policy matrix** shows, for every
  source zone and destination zone, how many of your policies allow or block and what the router's
  built-in policy does; click a cell to list its policies. Admins can **edit** (name, description,
  action, on/off, logging), **delete** and, on zone-based firewalls, **add** policies between two
  zones, and change a policy's protocol, zones, addresses and ports. Admins can also add, edit and
  delete **port forwards**, **address and port objects** and **static routes**, and delete networks on the VLANs
  board; each change is previewed with warnings first and audited. UniFi's built-in policies stay
  read-only. The **assistant** can propose the same changes as plan steps, which are checked with the
  same rules and applied only when an admin picks and confirms them. "Enabled only" is on by default and built-in policies are hidden
  unless you ask for them. Reading needs only a View Only account; changing needs a Network role
  that can change settings.
- **Identity & directory servers** (Services → Identity): connect NCC to **Microsoft Active Directory**, **FreeIPA**,
  **OpenLDAP** and **JumpCloud** (LDAP over LDAPS or StartTLS), **Microsoft Entra ID** (Graph, app registration),
  **Okta** (API token), **Keycloak** (service-account client) and **Google Workspace** (service account with
  domain-wide delegation). NCC uses a read-only account kept in the vault, checks the connection on every poll and
  lists users (with disabled accounts) and groups, searchable. It never changes the directory.
  **Signing in to NCC with directory accounts:** turn on *Let this directory's people sign in to NCC* in a connection's
  settings and list the groups that map to the admin, operator and viewer roles (the highest match wins; "Everyone
  else" can give a default viewer or operator role, otherwise people in no listed group cannot sign in). LDAP
  directories (AD, FreeIPA, OpenLDAP, JumpCloud) check the password typed on the normal login form, by binding as the
  person; Entra ID, Okta, Keycloak and Google Workspace add a *Sign in with …* button and use OpenID Connect (register
  a web application with the provider, give NCC its client id and secret, and register the redirect address the
  Identity page shows). Roles follow the groups at every sign-in. NCC's own accounts are always checked first and
  alone, and the last local admin cannot be deleted, so a directory outage can never lock you out.
- **DHCP** (Services → DNS & DHCP → DHCP): every scope of your **Windows DHCP Server** (WinRM), **ISC Kea** (control
  API, with the `lease_cmds` hook) and **Pi-hole v6**, with its pools, exclusions, leases and reservations,
  and the **free addresses** in each pool (not leased, not reserved, not excluded and not used by any
  device the network reports). Addresses used inside a pool without a lease (a static address DHCP could
  hand out twice) are flagged. **Release leases** one at a time or in bulk, after a preview that warns
  about devices still online; reservations are never touched and every release is audited. A UniFi
  router's own DHCP is listed read-only (its API has no lease table to release from).
- **IP scanner and rogue-device hunt** (Monitor → Devices → IP scanner): every device NCC has seen, by MAC, from the
  routers, switches and DHCP servers it reads, with its address, the addresses it used, **how long it has
  been on the network** (first seen) and when it was last seen. Approve the devices you know; the
  **rogue device hunt** flags devices online that nobody approved, devices new in the last 24 hours,
  several MACs on one address (a conflict or ARP spoofing), addresses outside their network (a static
  address or a rogue DHCP server) and private (randomised) MACs. A device never seen before raises a
  **new-device alert** on the page and the Dashboard, and a `network.new_device` event for your SIEM.
  Admins can **sweep a subnet** (private, up to a /22) from the NCC server to find addresses nothing else
  reports.
- **PowerDNS**: browse zones and records; add, edit and delete records with a preview step;
  matching **PTR records are created and removed automatically** in your reverse zone.
- **DNS zones and VLANs** (DNS → Zones & VLANs): create zones and **subdomains** (e.g. `iot.home.lan`,
  `dmz.home.lan`, delegated from the parent with NS records) and **assign a zone to each VLAN**. NCC can
  also create the VLAN's reverse zone and make the router hand out the zone as the network's DHCP domain
  name (UniFi `domain_name`), so clients resolve short names in it. A check lists every router network
  with its zone and flags what's off: no zone, a zone the DNS server doesn't have, a zone named for another
  VLAN (IoT put in `dmz.home.lan`), one zone shared by several VLANs, the router handing out another domain,
  no reverse zone for the subnet, and assignments to networks that no longer exist. Missing zones are
  suggested under your main domain, and **Create suggested zones** plans them all in one preview. Every step
  is previewed and audited; admins only. Zones on each DNS server are shown as a tree, and unused ones can
  be deleted. The planner (`internal/dnszones`, `POST /api/dns/zoneplan`) takes the same request from
  anything that proposes changes. PowerDNS can create zones today; BIND comes with its provider.
- **Virtual machines**: every VM and container on **Proxmox VE** (API token or user login) and
  **VMware vCenter or standalone ESXi** in one list, with state, host or node, vCPUs and CPU use,
  memory, disk, guest IP addresses (QEMU guest agent / VMware Tools), guest OS and uptime, plus
  per-host CPU and memory load. Operators can start, shut down, restart and power off machines;
  admins can edit name, vCPUs, memory and notes, and delete stopped machines (typing the name to
  confirm). Every change is in the audit log. Changes need a login with write rights (Proxmox:
  e.g. PVEVMAdmin, or a token with privilege separation off; VMware: not the Read-only role).
  Saved connections can be edited in Settings (address, certificate pin, login).
- **Storage** (Monitor → Storage): NAS and file servers in one place. **QNAP** (QTS and QuTS hero) is read
  through its own HTTP API: model, firmware, CPU, memory, system and CPU temperature, fans, network ports,
  volumes with capacity, every disk's SMART health and temperature, shared folders with their size, and
  firmware updates. QNAP's API doesn't report RAID or volume state, so a QNAP connection can also read
  QNAP's NAS-MIB over **SNMP** (v2c or v3) for degraded or rebuilding volumes. **Synology DSM** shows
  pools, volumes, disks, shares and Btrfs share snapshots. Any **SMB** server (Windows, Samba, a router's USB
  share) shows its shares with size and free space, any **NFS** server its versions and export list (and
  warns about exports open to everyone), and anything else that speaks **SNMP** (TrueNAS, Unraid, ASUSTOR...)
  its disks and file systems. Alerts are raised for failing or warm disks, degraded volumes, volumes over
  85% / 95% full, hot systems, stopped fans and new firmware, and each volume shows its growth per day
  and when it will be full. Management, each one audited: create a folder in a share (QNAP, Synology, SMB;
  operators), take a snapshot (Synology; operators), delete a snapshot (Synology; admins; snapshots kept by
  retention can't be deleted), create a shared folder (Synology; admins), and restart or shut down the NAS
  (QNAP, Synology; admins, typing the connection name to confirm). QNAP's public API has no share or
  snapshot calls, so those stay in QTS. Use a dedicated admin account without two-step verification for
  QNAP and Synology. Try it with `go run ./cmd/ncc-mock` (QNAP on :9050, Synology on :9051).
- **Wi-Fi** (Configure → Wi-Fi): the router's Wi-Fi networks (name, on/off, security, bands, network/VLAN,
  guest, hidden, clients), every access point's radios (channel, width, transmit power, clients, channel use;
  a Dream Router's built-in Wi-Fi counts as an access point) and the wireless clients with the weakest signal.
  NCC flags weak settings: open networks, WEP, WPA1 or WPA/WPA2 mixed mode, TKIP, passphrases under 12 characters,
  an IoT Wi-Fi that isn't on an IoT VLAN, a guest Wi-Fi on your LAN, 40 MHz or overlapping channels on 2.4 GHz,
  busy channels and access points sharing a channel; critical ones also show on the Dashboard. Admins can rename an
  SSID, switch it on or off, hide it, put it on another network (VLAN), set WPA2, WPA2/WPA3 or WPA3 and change its
  passphrase (or generate one), always through a preview that says what changes, which flags it fixes and who gets
  disconnected. NCC never makes a network open or weaker than WPA2. Passphrases NCC sets, or reads from the router
  with "Show current passphrase", are kept in the vault under `wifi/<connection>/<ssid id>`; the audit log records
  the change without the passphrase. Needs a UniFi account that can change settings.
  Each SSID's bands (2.4, 5 and 6 GHz) can be changed too; 6 GHz needs WPA3.
  **Access point settings**: per access point and per radio, admins set the channel (auto or fixed), channel
  width and transmit power (auto, high, medium, low or a custom dBm), switch a band's broadcasting off, and pick
  which Wi-Fi networks that access point broadcasts on each band. NCC suggests the quietest channel for every radio
  (the "→ try N" links and finding "Fix" buttons) from your own access points' channels and channel use and the
  neighbouring networks they hear; suggestions are worked out together, busiest radio first, so two access points are
  never sent to the same channel. The preview warns who drops off and for how long, and about DFS (radar) channels,
  12/13 on 2.4 GHz, 40 MHz on 2.4 GHz and lower power. NCC refuses changes that would cut off your own connection or
  NCC's when either is on Wi-Fi through that access point, a fixed 5 GHz channel on a mesh access point other than its
  parent's, and switching 5 GHz off on a mesh access point or its parent. "Off" for a band switches every network off
  there for that access point (UniFi's per-AP WLAN overrides). Changes are audited as `wifi.ap.update`.
- **IoT devices** (Configure → IoT devices): an inventory of the company's IoT gear, found among the router's
  clients by vendor and name: IP cameras and NVRs, door and badge controllers, printers, desk and conference
  phones, meeting-room systems, displays and signage, building (HVAC/BMS) controllers, UPSs, PDUs, sensors,
  lighting and speakers. Each device records its site, building, floor, room, owner and notes (edit one, or select
  many and set them together), with its network, VLAN, switch port or access point, IP, last seen and, when Home
  Assistant knows it, model and firmware. Choose which networks are IoT networks (NCC guesses from names like IoT,
  Cameras, BMS, OT until an admin does): devices elsewhere are flagged, with a link that preselects them on the VLANs
  page to move, or an exception with a reason. Devices NCC missed are added by hand; ones that aren't IoT are marked
  so they stay out. Export to CSV. Operators edit, admins choose the networks and remove devices; every change is
  in the audit log. Try it with `go run ./cmd/ncc-mock -office`, which adds an office's IoT devices to the pretend network.
- **AI assistant** (Configure → AI assistant): asks a model for a plan for the whole network (VLANs, every
  client, the IoT inventory, port forwards and DNS zones): which IoT devices move to which VLAN (creating an IoT or
  Security VLAN when needed), which internet-facing devices belong in a DMZ, and which DNS zones to create and hand out
  on each VLAN. Every step is checked against the network by NCC (unknown devices are dropped, VLAN and subnet clashes,
  switch ports shared with other devices and ports to other switches are flagged, exactly as on the VLANs page) and
  shown with the reason for it. Before deploying you can talk about the plan with the model: ask why a step is there or
  what could go wrong, or ask for changes ("leave out the DMZ"); the steps are replaced in place and re-checked, and a
  deploy only applies the latest revision you confirmed. Nothing changes until an admin picks the steps and confirms; deploys reuse the VLAN
  create and move code and are audited. **No API keys**: models are reached through subscriptions you already have,
  by running each vendor's own command-line tool on the NCC server: **Claude Code** (Claude Pro/Max/Team/Enterprise),
  **GitHub Copilot CLI** (any Copilot plan), **Gemini CLI** (Login with Google) and **OpenAI Codex CLI** (ChatGPT
  plans), or a local **Ollama** model that needs no account. Sign-in runs the tool's own sign-in (device code or
  browser link) in a terminal shown on the page; the result goes into the vault and is only written to a private,
  temporary home folder while the tool runs. Without a connected model, NCC's own rules make the plan.
- **Smart home** (the IoT page's Smart home controls tab): lights, plugs, fans, thermostats, locks, garage doors, speakers,
  robot vacuums, cameras, sensors and scenes from **Google Home, Alexa, Matter, Google Nest, Cast, Hue, TP-Link** and
  anything else **Home Assistant** controls, grouped by room or by type. Google Home and Alexa have no open control
  API, so NCC talks to Home Assistant (WebSocket and REST API, long-lived token in the vault). Operators switch,
  dim, set temperatures, lock and run scenes; unlocking doors, opening garage doors and gates and disarming alarms
  need an admin and a confirmation. Offline devices and low batteries are flagged. **Add Matter device** shares a
  device from Google Home, Alexa or Apple Home with a pairing code (checked before pairing: format and check digit)
  so it stays in those apps too. Every change is audited. Setup: [deploy/homeassistant](deploy/homeassistant/README.md).
  Try it with `go run ./cmd/ncc-mock` (Home Assistant on :9123, token `demo-ha-token`).
- **Adding connections** (Settings → Add connection): a wizard asks what you are connecting
  (**Virtualization**, **DNS**, **Routers & Gateways**, **Firewalls**, **Switches & Access Points**,
  **Storage**, **Smart Home**, **SIEM**), then which platform, then shows that platform's setup steps and form. The
  Virtual Machines, Storage and Smart Home pages open the same wizard at their own group.
- **More platforms**:
  - **DNS: BIND 9** (and Knot or any RFC 2136 server): zones are read with a TSIG-signed zone transfer
    and changed with signed dynamic updates, all changes of one save in one update.
  - **DNS: Active Directory / Windows Server DNS**: AD-integrated and file-backed zones on a domain
    controller, read and changed with the DnsServer cmdlets over WinRM (HTTPS); creating and deleting
    zones from **Zones & VLANs** works too.
  - **DNS: Microsoft Entra ID (Azure DNS)**: Azure DNS and Azure Private DNS zones, signed in with an
    Entra ID app registration (client credentials). Entra ID holds no DNS records itself; it is how NCC is
    allowed to change your Azure zones. Sovereign clouds work by changing the two endpoints.
  - **Virtualization: Microsoft Hyper-V**: VMs, host load, guest addresses and power, settings and delete
    actions, over WinRM.
  - **Routers, firewalls and switches of any vendor over SNMP**: name, model, ports and their state, LLDP
    neighbours (drawn on the topology map, next to UniFi's), the MAC table (wired clients and the port they
    are on) and the ARP table (their addresses). The wizard has entries with setup steps for Cisco, Juniper,
    HPE Aruba, MikroTik, Fortinet, Palo Alto, pfSense/OPNsense, SonicWall, Sophos, Netgear, TP-Link, Dell and
    Arista. Read only.
- **Vault**: a built-in encrypted vault (AES-256-GCM envelope encryption, Argon2id-derived
  master key) or **HashiCorp Vault** (KV v2, token or AppRole). All device and DNS credentials
  live there; values never reach the browser unless an admin reveals them.
- **Certificates**: import certificates and keys (keys go into the vault) with an optional **CA bundle**
  (intermediates and root, in any order; NCC orders them and drops ones that did not issue the certificate),
  add or replace the CA bundle of a stored certificate later, and track expiry.
- **Internal certificate authority**: create your network's own root CA (and an issuing intermediate) with a
  wizard; the private keys are generated on the server, kept in the vault and never revealed or exported. Issue
  server and client certificates (host names, IP addresses, wildcards; NCC suggests names from your DNS records
  and skips ones already covered), renew and revoke them, and serve the CRL. Download the root as .crt, .pem or an
  Apple profile, follow per-platform install steps, or push it to Linux and Windows trust stores. See
  [Internal certificate authority](#internal-certificate-authority).
- **Certificate deployment**: push a certificate from the vault to your servers: **nginx**, **Apache**,
  **Tomcat** (PKCS#12 keystore or PEM), **Splunk Enterprise** (Splunk Web and/or splunkd, web.conf and
  server.conf updated), **Splunk SOAR**, **Foundry VTT** (options.json updated), any **other Linux service**
  (HAProxy, Caddy...) over SSH, and **IIS** over WinRM (PFX import and HTTPS binding). Each server's login
  lives in the vault. Every deployment shows a preview of each file, edit and command first, keeps the old
  files as `.ncc-bak`, then checks that the server now serves the new certificate. See
  [Deploying certificates](#deploying-certificates).
- **SIEM forwarding** (Administration → Audit & SIEM → SIEM forwarding; add a connection under the **SIEM** group): NCC
  sends its audit log (sign-ins, failed sign-ins, every change and export) and the network events it notices
  while polling (a connection going down and coming back, switching loops, storage health changes) to
  **Splunk Enterprise Security** (HTTP Event Collector; the optional REST API shows the Splunk version and
  whether Enterprise Security is installed; CIM-style fields, sourcetypes `ncc:audit` and `ncc:network`),
  **Microsoft Sentinel** (Azure Monitor Logs Ingestion API with an Entra ID app), **Elastic Security**
  (bulk API, Elastic Common Schema in `logs-ncc.events-default`), **IBM QRadar** (LEEF over syslog, optional
  API check), **Graylog** (GELF HTTP), **OpenText ArcSight** (CEF over syslog) and any other SIEM over
  syslog (UDP, TCP or TLS; CEF, LEEF or JSON). Each connection chooses what to send and the lowest
  severity, can back-fill the existing audit log, and is tested on every poll without writing into the SIEM;
  **Send Test Event** writes one. Delivery keeps a cursor per connection and retries with back-off until the
  SIEM accepts the events (at least once). Tokens and secrets live in the vault; delivery counters and
  backlog are also Prometheus metrics.
- **Security**: HTTPS by default, Argon2id passwords, TOTP two-factor sign-in, roles
  (viewer, operator, admin), CSRF protection, login rate limiting, and a hash-chained audit log
  that admins can export as CSV or JSON Lines for a SIEM.
- **Operations**: `/api/health` (liveness) and `/api/ready` (readiness), JSON logs with a request id
  per request, optional Prometheus metrics, configuration checked at startup (`ncc -check-config`),
  secrets from files, and correct client addresses behind a reverse proxy. See
  [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
- **Accounts**: anyone can change their own password under **Settings** (it asks for the current
  one and logs out every other browser). Admins can reset another user's password, which logs
  that user out everywhere, and delete users. The last admin cannot be deleted.

How NCC is built is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Port profile editing, ACME / Let's Encrypt, single sign-on and more vendors come in later phases.

## Quick start

Requires Go 1.26+ and Node 22+ (or just Docker).

```sh
make build
cp config.example.yaml config.yaml
./bin/ncc -config config.yaml
```

Open `https://<host>:8443`. The browser warns about the self-signed certificate on first visit;
set `tls_cert`/`tls_key` to use your own. The first page asks you to create the admin account
and the **vault passphrase**. Keep the passphrase safe: without it, stored credentials cannot be
decrypted. After a restart the vault is sealed until an admin unseals it in the UI (or set
`passphrase_file` / `NCC_VAULT_PASSPHRASE` for unattended starts).

### Proxmox VE

[`deploy/proxmox`](deploy/proxmox) has Terraform that creates an Ubuntu VM on Proxmox and
deploys NCC on it as a systemd service. See its README.

### Docker

```sh
cd deploy && docker compose up -d --build
```

## Connecting your network

### AI assistant

Open **Configure → AI assistant**, press **Install** on the card for the subscription you have, then
**Sign in** and follow the link and code it shows.

**Install** (admins only) shows the exact commands first and runs them only once you confirm. NCC installs
the tool's official npm package from `registry.npmjs.org` into its own data folder (`<data_dir>/ai-tools`), as
the NCC service user: no root, nothing else on the server changes, and the output streams into the page. It
uses the server's Node.js 20+ (including `/usr/local/node` from the Proxmox installer); when there is none it
downloads the current Node.js LTS from `nodejs.org` into the same folder, after checking it against the
`SHASUMS256.txt` published with it. At the end it runs `<tool> --version` and shows the result. **Settings →
Update** gets the latest version the same way. NCC's own copy is used before one on the `PATH`; a path set in
the card's settings wins over both. The Docker image has no system libraries for Node.js, so there install the
tools in a derived image or run NCC on a VM. You can also install them by hand:

| Provider | Install by hand | Account |
|---|---|---|
| Claude | `npm install -g @anthropic-ai/claude-code` | Claude Pro, Max, Team or Enterprise (`claude setup-token`) |
| GitHub Copilot | `npm install -g @github/copilot` | GitHub with any Copilot plan (device code) |
| Gemini | `npm install -g @google/gemini-cli` | Google account, Login with Google |
| ChatGPT | `npm install -g @openai/codex` | ChatGPT Plus, Pro, Business or Enterprise (device code) |
| Ollama | https://ollama.com | none; set its address and model in the card's settings |

Each card can instead take a sign-in made on another computer (**Paste sign-in**): the `claude setup-token`
output, a `gh auth token`, `~/.gemini/oauth_creds.json` or `~/.codex/auth.json`. API keys are refused.
Anthropic's terms allow a Claude subscription to be used through the unmodified Claude Code tool for your own
use, not to serve other people: connect only your own account, for your own network. **What is sent?** on the
page shows exactly what the model receives (no passwords, keys or certificates). DNS zone steps use the same planner
as the DNS page's Zones & VLANs tab: new zones are delegated from their parent, assigned to the VLAN, and the
router hands them out as that network's DHCP domain.

### Dream Router 7 (or any UniFi OS console)

1. In UniFi OS, go to **Admins & Users** and add an admin with **Restrict to local access only**
   and Network role **View Only**. View-only is enough for everything NCC shows; give it **Site Admin**
   instead if you want to change VLANs or Wi-Fi from NCC.
2. In NCC, **Settings → Add UniFi console**: address `https://<router LAN IP>`, site `default`,
   that username and password. Leave **Certificate** on "Pin on first use": the console's
   self-signed certificate is pinned on the first connection, and NCC refuses to connect if it
   ever changes.
3. NCC polls every 30 seconds and reuses its login session, so it will not trip UniFi's login
   rate limit.

An API key (UniFi Network 9+) also works. If the console only accepts it on the official
Integration API, NCC falls back to that, which gives devices and clients but no uplink or LLDP
detail, so the map is less complete.

### PowerDNS

Enable the API in `pdns.conf`:

```
api=yes
api-key=<a long random key>
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=<NCC host>/32
```

Then **Settings → Add PowerDNS server** with `http://<pdns host>:8081` and the key. To get
automatic PTR records, create the reverse zone (for example `1.168.192.in-addr.arpa.`) on the
same server.

### Router DNS check

The **DNS** page (and the Dashboard's *Needs attention* list) checks the DNS chain:

```
clients ──DHCP DNS──► internal DNS server ──forwarders──► your ISP's DNS servers
```

- **Every router network hands out the internal DNS server.** NCC reads each network's DHCP DNS
  setting from the UniFi console. A network on *Auto* hands out the router itself, which sends
  queries straight to the ISP and bypasses the internal server (fail); handing out a public
  server as a backup (e.g. `8.8.8.8`) is a warning. Guest networks and networks without DHCP on
  the router are not checked.
- **The internal DNS server forwards internet queries to the ISP.** The PowerDNS Authoritative
  server never forwards, so NCC reads the forward zone for `.` from the **PowerDNS Recursor**
  your clients use. Turn on its API in `recursor.conf` (`webserver=yes`, `api-key=…`) and fill in
  **Recursor API URL** (e.g. `http://192.168.1.10:8082`) on the PowerDNS connection in Settings.
  The Recursor should have `forward-zones-recurse=.=<ISP DNS 1>;<ISP DNS 2>`.

The ISP's DNS servers are what the router learned on its WAN (WAN DNS on *Auto*). If you set the
router's WAN DNS by hand, type the ISP's servers into **ISP DNS servers** on the connection. The
address clients should get defaults to the Recursor's address; set **Address clients use** when
that differs (or when NCC reaches it on `localhost`).

### Traffic: top clients, traffic types and sites

The **Traffic** page ranks clients by how much data they moved (last hour, 24 hours, 7 days, or
since each client connected), shows live download and upload rates, and breaks traffic down by
type. It uses three sources, each optional beyond the first:

1. **Per-client totals and live rates** come from the UniFi console you already added. Nothing
   to set up. NCC samples the counters every 5 minutes, so the hour/day/week totals fill in
   after it has been running for a while.
2. **Traffic types** (streaming, gaming, social networks, file transfer, VoIP and so on) come from
   the gateway's deep packet inspection. In UniFi Network turn on **Settings → Traffic & Security
   → Traffic Identification**. The UniFi API reports these as category numbers; NCC names the
   categories, and applications show as "category (app N)" because the API does not send names.
3. **Sites each client looks up** (for example YouTube, Netflix, instagram.com) come from DNS
   query logs. HTTPS hides what is on a page, so this is as close to "what they are viewing" as
   the network can see. It needs a PowerDNS **Recursor** or **dnsdist** that your clients use
   as their resolver (the Authoritative server alone cannot log client lookups). Turn on NCC's
   receiver in `config.yaml`:

   ```yaml
   dns_log:
     listen: ":4242"
     allow: ["192.168.1.70"]   # the resolver's address; other senders are refused
   ```

   If you deployed NCC with `deploy/proxmox`, set this in `terraform.tfvars` instead and run
   `terraform apply`; it writes the section and opens the port on the VM firewall to the
   resolver only: `ncc_dns_log = { allow = ["192.168.1.70"] }`.

   Then point the resolver at it. For a PowerDNS Recursor NCC can do this itself: on the DNS
   page the router DNS check gets a "query log" line per DNS server, and its **Fix** logs in over
   SSH, previews the change (a `logging.protobuf_servers` entry in the YAML settings, or a
   `protobufServer` line in the Lua config file for old-style settings), backs the files up,
   restarts the Recursor and puts everything back if it doesn't come up. By hand, PowerDNS
   Recursor 5 (`recursor.yml`, or `recursor.conf` when it holds YAML):

   ```yaml
   logging:
     protobuf_servers:
       - servers: ["<NCC host>:4242"]
         logQueries: true
         logResponses: false
   ```

   (older Recursors: `protobufServer("<NCC host>:4242", {logQueries=true, logResponses=false})`
   in the Lua config file). dnsdist:

   ```lua
   rl = newRemoteLogger("<NCC host>:4242")
   addAction(AllRule(), RemoteLogAction(rl))
   ```

   NCC keeps hourly counts per client address and site for 7 days (`dns_log.retain`), not
   individual queries. Lookups are matched to clients by IP address. If your clients use the
   router as their DNS server and the router forwards to PowerDNS, every lookup looks like it
   came from the router; hand out the resolver's address in DHCP instead. The receiver is plain
   TCP with no authentication, so keep `allow` set and the port off the internet.

### Deploying certificates

Open **Certificate deployment**, choose **Add server**, pick the type, and enter the host, the login and
where the files go (sensible defaults are filled in; `{cert}` in a path is the certificate's name). Then
**Deploy**: NCC builds the preview, logs in to test it, and on the first connection shows the server's SSH
host key (or WinRM certificate) for you to confirm. It is pinned from then on, and a changed key stops the
deployment. Deployments run in the background, so closing the browser does not stop one, and they are listed
with every step's output under **Recent deployments** and in the audit log. A **Deploy** link on each
certificate in **Vault & certificates** jumps here with that certificate chosen.

- **Linux servers (SSH)**: log in with a password and/or a private key. File writes and restarts run as root
  through `sudo` (the login password, or a separate sudo password, is passed on stdin), or log in as root.
  Files are uploaded to a private temp file and moved into place; existing files keep their owner and a
  `.ncc-bak` copy. Splunk's default restart is `systemctl restart Splunkd` and it can take a couple of
  minutes to come back; SOAR, Foundry and the generic type can run their restart as a service user.
- **CA bundles**: every server type gets the leaf plus intermediates (never the root, which servers should not
  send). Set the optional **CA bundle file** on a server to also write the intermediates and root to one file
  (for nginx `ssl_trusted_certificate`, Apache `SSLCACertificateFile`, HAProxy `ca-file`...). On Splunk with
  splunkd included it is also set as `sslRootCAPath`. Tomcat keystores and IIS PFX files carry the whole
  bundle; on IIS, **Trust the root CA** adds the root to Trusted Root Certification Authorities.
- **Tomcat**: with the PKCS#12 format NCC makes a keystore password on the first deploy and keeps it in the
  vault, so `server.xml` (`certificateKeystoreFile`, `certificateKeystorePassword`) never has to change.
  The preview shows the `<Certificate>` element to use.
- **IIS (Windows)**: NCC uses WinRM over **HTTPS (port 5986)** with NTLM (local or domain accounts) or Basic.
  If the server has no HTTPS listener yet, run this in an elevated PowerShell on it:

  ```powershell
  $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
  New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
  New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
  ```

  The certificate goes into Local Machine\Personal with its intermediates in the Intermediate store, and is
  bound to the site's HTTPS binding (added if missing; tick **Require SNI** for host-name bindings). The
  previous certificate stays in the store so you can switch back in IIS Manager.

### Internal certificate authority

Open **Certificate Authority** and choose **Create Internal CA**. The wizard asks for:

1. **Root CA**: name, organisation, key type (RSA 4096 by default, for old devices) and lifetime (10 years).
   Optionally limit it to your own domains (`home.arpa, lan`): X.509 name constraints then stop it from ever
   signing for any other name, even if its key leaked. Optionally publish a CRL address in certificates.
2. **Intermediate** (recommended): an issuing CA signed by the root, so the root key is used once.
3. **Create**: both keys are generated on the NCC server and go straight into the vault under `ca/`. The vault
   API refuses to reveal, replace or delete anything there; every action is in the audit log.
4. **First certificates**: tick names read from your DNS servers' A, AAAA and CNAME records (names already
   covered by a valid certificate are marked), or type names and IP addresses. One certificate per name, or one
   with all of them. Up to 825 days (Apple's limit for server certificates).
5. **Trust & deploy**: download the root and deploy the new certificates.

Later, **New Certificate** (on the CA page, or **New Internal Certificate** on Vault & Certificates) issues more
without rerunning the wizard. **Renew** signs a fresh certificate under the same name, so servers set up for it
get the new one on their next deploy; **Revoke** puts it on the CA's CRL.

Every device must trust the root once. The page has steps for Windows (including `certutil -dspublish` for a
whole AD domain), macOS, iPhone and iPad (an Apple profile), Android, Linux, Firefox, Java and network gear.
The root and the CRLs are public, with no login, so you can hand out the link:

```
https://ncc.example/pki/ca/1.crt            root, DER (Windows, Android)
https://ncc.example/pki/ca/1.pem            root, PEM (Linux, apps)
https://ncc.example/pki/ca/1.mobileconfig   Apple profile
https://ncc.example/pki/ca/2.crl            CRL of CA 2
https://ncc.example/pki/ca/1-install.txt    the install steps as text
```

For servers NCC can log in to, **Certificate Deployment** has two more server types: **Linux trust store**
(SSH: Debian, Ubuntu, Alpine, Fedora, RHEL, SUSE and Arch; checks the rebuilt system bundle holds the root) and
**Windows trust store** (WinRM: Local Machine\Trusted Root Certification Authorities). Deploy the CA's entry
(named after the CA) to them.

## Try it without touching your network

```sh
go run ./cmd/ncc-mock      # pretend UniFi :9443, PowerDNS :9081, Proxmox VE :9006, vCenter :9007, Pi-hole :9180, Kea :9800
./bin/ncc -config config.example.yaml
```

To fill the Traffic page's site lists and the Topology map's **Data flow** view (lookups per device, and which
devices call which servers by name), uncomment `dns_log` in the config and run
`go run ./cmd/ncc-mock -homelab -dnslog localhost:4242`. Add `-loops` to cable two switching loops into the
pretend network.

For the DHCP and IP Scanner pages, add a Pi-hole at `http://localhost:9180` (password `demo-password`)
and an ISC Kea at `http://localhost:9800` (user `ncc`, password `demo-password`).

Add a UniFi console at `https://localhost:9443` (user `ncc`, password `demo-password`) and a
PowerDNS server at `http://localhost:9081` (API key `demo-pdns-key`, Recursor API URL
`http://localhost:9082`, address clients use `192.168.1.10`). On the **Virtual machines**
page, add Proxmox VE at `https://localhost:9006` (token `ncc@pve!monitor`, secret
`demo-token-secret`) and VMware at `https://localhost:9007` (user `ncc`, password `demo-password`).

## Development

```sh
make test                  # go vet, go test, TypeScript check
make licenses              # after changing Go or npm dependencies: refresh the About page's list
cd web && npm run dev      # UI dev server on :5173, proxies /api to a local NCC
```

The UI dev proxy expects NCC on plain HTTP at `localhost:8080`. Run NCC with `plain_http: true`
and `listen: ":8080"` while you work on the UI.

### Layout

How the pieces fit together (polling, live updates, the vault, the UI's conventions) is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
cmd/ncc/                 server entry point
cmd/ncc-mock/            pretend UniFi, PowerDNS, Proxmox VE, vCenter, QNAP, Synology, Home Assistant, Pi-hole and Kea
internal/api/            HTTP API, auth middleware, static UI
internal/auth/           users, Argon2id, TOTP, sessions, roles
internal/audit/          hash-chained audit log
internal/config/         config.yaml loading and defaults
internal/core/           connections (targets), poller, snapshots, topology, VLAN moves, traffic
internal/inventory/      vendor-neutral network model that device drivers produce
internal/store/          SQLite database and migrations
internal/drivers/        device driver interface; unifi/, snmpnet/
internal/catalog/        what the Add connection wizard offers: groups, vendors, form fields
internal/dns/            DNS provider interface; powerdns/, bind/, windowsdns/, azuredns/
internal/hypervisor/     virtual machine provider interface; proxmox/, vmware/, hyperv/
internal/winps/          PowerShell over WinRM for the Windows providers
internal/storage/        NAS provider interface; qnap/, synology/, smb/, nfs/, snmpnas/
internal/siem/           SIEM provider interface and formats (CEF, LEEF, ECS, GELF, syslog); splunk/, sentinel/, elastic/, graylog/, syslog/
internal/iot/            IoT inventory: device classification, locations, IoT network policy
internal/smarthome/      smart home provider interface and Matter codes; homeassistant/
internal/dnslog/         PowerDNS Recursor / dnsdist protobuf query-log receiver
internal/vault/          secret store interface; local and HashiCorp backends
internal/pki/            certificate inventory
internal/ca/             internal certificate authority: root, intermediate, issue, renew, revoke, CRL
internal/certdeploy/     certificate deployment over SSH and WinRM
internal/netutil/        shared HTTP client helpers (certificate pinning)
internal/mocklab/        recorded and emulated devices, used by tests and the demo
web/                     React + TypeScript UI (Vite, Cytoscape.js), embedded into the binary
deploy/                  Docker Compose, Proxmox Terraform, Home Assistant setup
```

### Adding a device driver or provider

Implement the interface for the category (`drivers.Driver`, `dns.Provider`,
`hypervisor.Provider`, `storage.Provider`, `smarthome.Provider` or `siem.Provider`), call `Register` from
`init()` with its `catalog.Vendor` entry (label, wizard group, setup help, form fields), and
import the package in `cmd/ncc/main.go`. The Add connection wizard and the edit form are built
from the entry, so no UI code is needed. Details in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#adding-a-new-kind-of-connection).

## License

NCC is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for
attribution. Unless required by applicable law or agreed to in writing, NCC is distributed on
an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
