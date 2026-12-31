# Tienda Santa Clara

A lightweight e-commerce web application built with **pure Python standard library** and **SQLite** — no external packages, frameworks, or payment gateway required.

Designed for small online stores and entrepreneurs in Cuba, where card payments are not an option and orders are closed over **WhatsApp**.

![Storefront screenshot](docs/storefront.png)

## Features

- **Product catalog** with photo, name, description, price, and stock management (automatic stock decrement on each order; out-of-stock handling).
- **Owner dashboard** protected by password (stored as a salted hash, never in plain text): add, edit, and delete products and update stock.
- **Order notifications to the owner** via SMTP email (with FormSubmit fallback) and WhatsApp integration, including product and buyer delivery address.
- **Built-in SQLite database** created automatically on first run (`tienda.db`).
- **Zero-dependency runtime**: runs on any machine with Python 3.9+ (`python app.py`).
- **One-click LAN & public internet sharing**: included batch script (`iniciar_en_internet.bat`) starts the server and exposes it publicly using a free **Cloudflare Tunnel** (`cloudflared`) — no hosting bill or port forwarding needed.

## Tech Stack

- Python 3 (`http.server`, `sqlite3`, `smtplib`, `hashlib`, `json`)
- HTML5, CSS3, vanilla JavaScript (single-page storefront)
- SQLite

## Project Structure

```
.
├── app.py                    # Backend server, SQLite schema, admin API, SMTP/FormSubmit notifications
├── index.html                # Storefront UI + owner dashboard (HTML/CSS/JS)
├── iniciar_en_internet.bat   # One-click launcher (local server + Cloudflare Tunnel)
└── static/fotos/             # Product images uploaded by the owner (created automatically)
```

## Quick Start

```bash
python app.py
```

Then open `http://localhost:8000` in your browser.

- On first startup the app creates `tienda.db`, `static/fotos/`, and `admin_password.txt` (storing the password hash). The generated admin password is printed **once** in the console.
- You can set your own password via the `ADMIN_PASSWORD` environment variable or change it from the owner menu.
- To view the store from another device on the same Wi-Fi/LAN, open `http://<local-IP>:8000` (the local IP is printed on startup). Change the port with `PORT=8080 python app.py` (Linux/macOS) or `$env:PORT=8080` (PowerShell).

### Owner Panel

At the bottom of the page click **Acceso del dueño**, enter your password, and open **Menú** to:
- Manage products (name, price, stock, photo, description).
- Configure owner email, WhatsApp number, and optional custom SMTP server for order emails.

### Publish on the Internet (Windows, free)

Double-click `iniciar_en_internet.bat` (requires `cloudflared.exe` in the same folder or in PATH — download from [Cloudflare's official site](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)). It starts the Python server and opens a secure public URL via Cloudflare Quick Tunnel.

## Privacy & Security Notes

Local runtime files are intentionally excluded from version control via `.gitignore`:
- `tienda.db` (orders, customers' addresses and phone numbers, inventory)
- `admin_password.txt` and `config.json` (credentials and contact/SMTP settings)
