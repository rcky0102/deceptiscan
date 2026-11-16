# DeceptiScan — Network Topology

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
