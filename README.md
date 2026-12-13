[![hacs_badge](https://img.shields.io/badge/HACS-Default-orange.svg)](https://github.com/hacs/integration)
[![GitHub Release](https://img.shields.io/github/v/release/akinin/ha_keenetic?style=flat&color=%23A349A4)](https://github.com/akinin/ha_keenetic)

# Keenetic Router Integration for Home Assistant

[Russian ver.](README_RU.md)

Home Assistant custom integration for Keenetic routers. It talks to the local Keenetic REST API and exposes router status, clients, interfaces, Wi-Fi, mesh nodes, USB/media state, firmware updates, and basic controls.

## Features

- Router diagnostics: CPU load, memory usage, uptime, hostname, domain name, WAN IP.
- Interface monitoring: WAN/VPN connectivity, traffic statistics, Ethernet ports, Wi-Fi interfaces.
- Wi-Fi radio diagnostics: channel, channel width, bitrate, and temperature when available.
- Wi-Fi control: enable/disable Wi-Fi interfaces and configure client idle timeout.
- Client management: device trackers and client policy selectors for selected or all known clients.
- Port forwarding controls: optional switches for configured forwarding rules.
- Mesh monitoring: mesh node status and diagnostic attributes.
- USB/media monitoring: USB power switches, media connectivity, and storage usage sensors when supported by the router.
- Firmware update entity with optional backup before install.
- Services for direct Keenetic API calls and router backup.

## Installation

### HACS

1. Open HACS.
2. Go to "Integrations".
3. Search for "Keenetic Router".
4. Install the integration.
5. Restart Home Assistant.

### Manual Installation

1. Download the latest release archive.
2. Copy the `ha_keenetic` folder to `custom_components`.
3. Restart Home Assistant.

## Keenetic Access

The integration connects to the router web API over HTTP or HTTPS using the host, port, and credentials configured in Home Assistant. Use a local router address whenever possible and avoid exposing the router interface outside your trusted network.

Security note: Wi-Fi QR code entities include the Wi-Fi password by design. Do not use the same password for Wi-Fi networks and the Keenetic administrator account.

For automatic discovery, enable UPnP in the Keenetic web interface:

![UPnP setting](images/0-1.png)

## Setup

If UPnP is enabled, Home Assistant can discover the router automatically.

![Discovered integration](images/1.png)

For manual setup:

1. Go to "Settings" > "Devices & services".
2. Click "+ ADD INTEGRATION".
3. Search for "Keenetic Router".
4. Enter the router IP address or host name. Use `https://` to select HTTPS. For new addresses without a scheme, token authentication defaults to HTTPS and password authentication to HTTP. Explicit HTTP sends the token in clear text. Leave **Port** blank to use 80 for HTTP or 443 for HTTPS, or specify a port in the URL or the port field.
5. Under **Authentication method**, choose **API token** or **Username and password**, then enter the corresponding credentials.

In KeeneticOS 5.2 and later, open **Management → Users and Access → Access Tokens** to generate a token. Copy it into Home Assistant while Keenetic still displays it. The API token and password fields mask input. Re-enter your credentials when editing a connection. [Keenetic access tokens](https://support.keenetic.com/peak/kn-2710/en/145107-access-tokens.html)

If the router has a KeenDNS or CrazeDNS name, use that name with `https://` and port **443** (the default for HTTPS). Leave certificate verification enabled. This setup successfully added a Keenetic Peak KN-2710 running KeeneticOS 5.2.1 to Home Assistant with an API token. On that router, token requests over HTTP to the IP returned 403, and HTTPS to the IP stopped during the TLS handshake. [Connection test results](docs/KEENETIC_API.md#токенный-доступ-на-kn-2710)

Direct access by IP depends on the router's firmware and access settings. For HTTPS by IP, a SHA-256 fingerprint from a trusted copy can verify a certificate the router presents. The router must complete the TLS handshake and present its certificate.

![Integration search](images/1-1.png)

![Successful connection](images/3.png)

## Options

After setup, open integration options. The options are split into sections:

- **Connection** edits the address, port, authentication method, and TLS verification. Open this section to rotate a token or update the address of a token-authenticated router.
- General: polling interval and current router diagnostics.
- Sensors: diagnostic sensor groups to create or remove.
- Wi-Fi: QR code image entities for all or selected Wi-Fi networks.
- Clients: client policy selectors and device trackers for selected clients or all clients.
- Features and backups: port forwarding switches and backup file types.

Open each section you need, adjust the values, then choose "Save" in the options menu.

## Entities

### Sensors

- CPU load, memory usage, uptime.
- Hostname and domain name.
- WAN IP address.
- Wi-Fi client count.
- Mesh node status.
- Ethernet, Wi-Fi, USB/storage, and VPN diagnostic sensors when available.

### Binary Sensors

- Router connection status.
- WAN/VPN interface connectivity.
- Ping Check status per monitored interface.
- USB/media connection status.

### Switches

- Wi-Fi interfaces.
- WAN/VPN and other controllable interfaces.
- Port forwarding rules.
- Web configurator public access.
- USB port power.

### Numbers

- Wi-Fi client idle timeout for supported Wi-Fi interfaces.

### Selects

- Internet access policy for selected clients.

### Device Trackers

- Optional trackers for selected or all known clients.

### Update

- Firmware update entity with optional configuration and firmware backup.

### Images

- Optional Wi-Fi QR code image entities.

![Sensors](images/4.png)

![Diagnostics](images/5.png)

![WiFi interfaces control](images/7.png)

![WiFi interface control](images/7-1.png)

![WAN information](images/8.png)

Mesh devices information, if available:

![Mesh information](images/9.png)

## Services

### `ha_keenetic.request_api`

Runs a direct request against the Keenetic API. Useful for diagnostics and advanced automations.

### `ha_keenetic.backup_router`

Downloads router configuration and/or firmware backup files.

## Supported Devices

Tested with:

- Keenetic Giga
- Keenetic Hero 4G
- Keenetic Sprinter SE

Other Keenetic models and modes should work if the required API endpoints are available.

## Contributing

Issues, logs, and pull requests are welcome.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
