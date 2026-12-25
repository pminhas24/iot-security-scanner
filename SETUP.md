# IoT Scanner — Setup Guide (Docker)

**On Windows you do not need this.** Download `iot-scanner.exe` and double-click it: see [Download and Run](README.md#download-and-run-windows). This guide is for Linux, Mac, or running the scanner in Docker.

Scan your home or office network for IoT devices and security issues — no command-line knowledge needed after the one-time setup.

---

## Requirements

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or Mac) or Docker Engine (Linux)
- A machine connected to the network you want to scan

No administrator rights are needed for scanning. On Linux, Docker itself may need `sudo`, depending on how it is set up.

---

## Quick Start

**1. Get the files**

Download or clone this repository:

```bash
git clone https://github.com/pminhas24/iot-security-scanner.git
cd iot-security-scanner
```

**2. Start the scanner**

```bash
docker compose up
```

The first run downloads dependencies — this takes a few minutes. Subsequent starts are instant.

**3. Open the dashboard**

Visit [http://localhost:5000](http://localhost:5000) in your browser.

**4. Scan your network**

Click **Scan My Network**. For a new network you are asked to confirm that you own it or have permission to scan it. Keep the page open to follow the progress. The devices are listed when the scan has finished. Finding the devices takes less than a minute on a typical home network; checking them takes a few minutes more.

**5. Stop the scanner**

Press `Ctrl+C` in the terminal where you ran `docker compose up`.

Your results are saved and will be there next time you start.

---

## Who Can Open the Dashboard

Only the computer running it. The dashboard has no login, so it listens on `127.0.0.1` by default.

To let other devices on your network open it, uncomment the `command:` line in `docker-compose.yml`, which starts it with `--web-host 0.0.0.0`. Anyone who can reach it can then read your results and start scans. Open it there by IP address (for example `http://192.168.1.5:5000`), not by the computer's name.

---

## Settings

Click **Settings** in the top-right corner to adjust:

| Setting | Default | Description |
|---------|---------|-------------|
| Subnet | Auto-detected | The network range to scan (e.g. `192.168.1.0/24`). Only private ranges up to /16 are accepted, not addresses on the internet |
| Scan depth | Full | Both check the same ports. Full can also try default passwords, if that is turned on below; Quick never tries passwords, whatever the setting below |
| Custom ports | — | Override the default port list (comma-separated) |
| Try default passwords | Off | A Full scan also tries well-known factory passwords, with at most 3 wrong tries per device. You are asked before every scan that does this. Settings from an older version never turn it on |
| Check known CVEs | On | Looks up each identified service in the public NVD database. It sends only the product name and version |

---

## Windows & Mac Note

Docker on Windows and Mac runs inside a virtual machine. If `http://localhost:5000` does not open, turn on host networking in Docker Desktop's settings, or follow the Docker Desktop comments in `docker-compose.yml` to publish the port to this computer only.

This also means:

- Auto-detect may find Docker's own network instead of yours. If so, enter your subnet in **Settings**
- The scanner **can** discover devices and open ports via TCP
- MAC addresses and maker names **will not appear**, and devices that answer on no port are missed, because the VM cannot see your network's ARP table. Run the scanner outside Docker (see `README.md`) or in Docker on Linux to get them

---

## Updating

```bash
git pull
docker compose up --build
```

---

## Data & Privacy

Scan results are stored in a Docker volume on your computer. One thing leaves it: while the known-CVE check is on, which is the default, the name and version of each service found (nothing else) is sent to `services.nvd.nist.gov`. Untick **Check known CVEs** in Settings to switch that off.

To delete all stored data:

```bash
docker compose down -v
```

---

## Troubleshooting

**"Address already in use" on port 5000**
Another app is using port 5000. Edit the `--bind` line in `Dockerfile` to `127.0.0.1:5001`, run `docker compose up --build`, then open `http://localhost:5001`. If you use the `ports:` lines in `docker-compose.yml` instead, change them to `127.0.0.1:5001:5000` and add `SCANNER_ALLOWED_HOSTS=localhost:5001` under `environment:`.

**Scan finds 0 devices**
- Make sure your machine is connected to the network (not VPN-only)
- Check the subnet in Settings — it should match your network (e.g. `192.168.1.0/24`)
- With Docker Desktop, turn on host networking (see the note above)
