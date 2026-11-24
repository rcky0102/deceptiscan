# DeceptiScan — Network Topology

## Simple Explanation (Plain Terms)

Think of DeceptiScan as a **building with one front door and one receptionist**.

| Part | Simple meaning |
|---|---|
| Analyst / admin browser | The visitor. Users open the website in a browser; they never connect directly to the database or to VirusTotal. |
| Reverse proxy | The front door / security guard. It accepts public HTTPS traffic on port `443` and forwards it to the app on an internal port. Nothing else is exposed to the internet. |
| Flask application | The receptionist (the hub). It receives every request, checks who the user is, runs the scan, and asks other services for information. |
| Supabase | The filing cabinet. It stores accounts, scan results, and audit logs — reached only by the app, never directly by users. |
| VirusTotal, DNS resolver, PSGC API | Outside helpers the app calls when needed: threat reports, domain address records, and Philippine address reference data. |
| Scanned public website | The "suspect" being inspected. The app reaches out to it; the website never connects back into DeceptiScan. |

**In one line:** `browser → front door → Flask hub → helpers`, and nothing connects inward except through the front door.

Why it is built this way:

- One entry point is easier to protect than many open doors.
- One central app decides who may do what, so rules and logs stay consistent.
- Helpers and the database stay private — only the app talks to them.
- Private/local addresses are blocked during scans so a malicious URL cannot trick the app into probing its own network.
- The app keeps no session state, so more copies can be added behind the proxy as traffic grows.

---

## Topology Type

**Hybrid star (hub-and-spoke) multi-tier client-server architecture.**

## Why This Topology

DeceptiScan is a web-based URL and domain risk detection system, not a local network of physical devices. A central Flask application acts as the hub:

- **One public entry point** — users reach the system through a reverse proxy over HTTPS, reducing the exposed attack surface.
- **Centralized control** — only the Flask application connects to Supabase, VirusTotal, DNS, and the PSGC API.
- **Outbound-only integrations** — external services never initiate connections back into the application.
- **Isolated data tier** — Supabase is a managed service reached through HTTPS; the database is not published directly.
- **Untrusted scan targets are separated** — scanned websites are contacted outbound only, and private or reserved addresses are blocked.
- **Scalable application tier** — stateless Flask workers can run behind a load balancer.

## Network Diagram

```mermaid
flowchart TD
    subgraph PUBLIC["Public / Untrusted Zone"]
        U["Analyst / Admin Browser"]
        T["Scanned Public Website"]
    end

    subgraph EDGE["Edge / DMZ"]
        P["Reverse Proxy / TLS Termination<br/>HTTPS 443"]
    end

    subgraph APP["Application Zone"]
        F["Flask Application<br/>Auth, RBAC, Scan Engine"]
    end

    subgraph DATA["Data and External Services"]
        S["Supabase<br/>Auth, PostgREST, Storage"]
        V["VirusTotal API"]
        D["DNS Resolver"]
        G["PSGC API"]
    end

    U -->|"HTTPS 443"| P
    P -->|"HTTP 5000 internal"| F
    F -->|"HTTPS 443"| S
    F -->|"HTTPS 443"| V
    F -->|"UDP/TCP 53"| D
    F -->|"HTTPS 443"| G
    F -->|"HTTP/HTTPS 80/443<br/>public targets only"| T
```

## Implementation Summary

- Deploy the Flask app behind a reverse proxy or managed load balancer with a TLS certificate.
- Bind Flask to an internal address or loopback port; expose only HTTPS `443` publicly.
- Set `APP_ENV=production`, `FORCE_HTTPS=1`, and `TRUST_PROXY=1` when TLS terminates at the proxy.
- Allow outbound access to Supabase, VirusTotal, the PSGC API, DNS, and public web targets on ports `80` and `443`.
- Keep Supabase keys server-side; never expose the service-role key to the browser.
- Use multiple stateless Flask workers for scaling, with a shared rate limiter when running more than one instance.
- Let failures degrade gracefully: reports show VirusTotal, DNS, HTTP, or storage errors without crashing the scan.
