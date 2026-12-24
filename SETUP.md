# IoT Scanner — Setup Guide

Scan your home or office network for IoT devices and security issues — no command-line knowledge needed after the one-time setup.

---

## Requirements

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or Mac) or Docker Engine (Linux)
- A machine connected to the network you want to scan

> **Admin/root required:** Nmap needs elevated privileges for accurate scanning. Docker Desktop on Windows runs with sufficient privileges. On Linux, run `docker compose up` with `sudo` if you get permission errors.

---

## Quick Start

**1. Get the files**

Download or clone this repository:

```bash
git clone https://github.com/pminhas24/IoT-Scanner.git
cd IoT-Scanner
```

**2. Start the scanner**

```bash
docker compose up
```

The first run downloads dependencies — this takes a few minutes. Subsequent starts are instant.

**3. Open the dashboard**

Visit [http://localhost:5000](http://localhost:5000) in your browser.

**4. Scan your network**

Click **Scan My Network**. Devices appear as they're discovered — a typical home network takes 2–5 minutes for a full scan.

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
| Subnet | Auto-detected | The network range to scan (e.g. `192.168.1.0/24`) |
| Scan depth | Full | Full runs all checks; Quick checks ports and known CVEs but never tests passwords |
| Custom ports | — | Override the default port list (comma-separated) |
| Dry Run | On | Password tests and CVE lookups only run when this is off. While it is on, the password tests are listed but no login is attempted; discovery and port scanning still connect to devices |

---

## Windows & Mac Note

Docker on Windows and Mac runs inside a virtual machine. If `http://localhost:5000` does not open, turn on host networking in Docker Desktop's settings, or follow the Docker Desktop comments in `docker-compose.yml` to publish the port to this computer only.

This also means:

- Auto-detect may find Docker's own network instead of yours. If so, enter your subnet in **Settings**
- The scanner **can** discover devices and open ports via TCP
- MAC addresses and vendor names **will not appear** (ARP is not accessible through the VM)
- For full MAC/vendor data, run on a Linux machine

---

## Updating

```bash
docker compose pull   # if using a published image
docker compose up --build   # if building locally
```

---

## Data & Privacy

All scan results are stored locally in a Docker volume on your machine. Nothing is sent to any external server.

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
- On Linux, try running with `sudo docker compose up`

**Dashboard shows "Scanner unavailable — Nmap missing"**
Rebuild the image: `docker compose up --build`
