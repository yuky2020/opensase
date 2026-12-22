# How it works

OpenSASE puts one checkpoint between your people and everything they reach: the Internet, SaaS
apps, internal apps and other offices. You write the rules once, and they apply wherever people
work. This page explains the parts in plain words. The [architecture](architecture.md) has the
technical detail.

## The parts

| Part | What it is | Where it runs |
|---|---|---|
| **Client** | The app on a device. It sends the device's traffic through an encrypted tunnel. | Android, Windows, Linux |
| **Edge** | The checkpoint. It ends the tunnels, applies the rules and passes on what is allowed. You can run several. | A server you control, near your users |
| **Control Plane** | The place where you manage users, devices and rules, with the admin portal. No user traffic goes through it. | One server, or several with PostgreSQL |
| **Connector** | A small program next to your internal apps. It calls out to the Edge, so you open no port in your firewall. | Your data centre or cloud network |
| **Branch Connector** | A gateway for a whole office, so its printers and PCs need no client. | A small machine in the office |

A **tenant** is one organisation on an installation, with its own users, rules and keys. A company
that runs OpenSASE for itself has one tenant.

## What happens when someone opens a website

```mermaid
flowchart LR
    D["Device<br/>with the client"] == "encrypted tunnel" ==> E["Edge<br/>checks the rules"]
    E == "allowed" ==> I(("Internet<br/>and SaaS"))
    E -- "not allowed" --> X["Blocked<br/>and logged"]
    CP["Control Plane<br/>portal and rules"] -. "signed rules" .-> D
    CP -. "signed rules" .-> E
```

1. The client sends the request through the tunnel to the Edge.
2. The Edge checks the name against the DNS and web rules, and the connection against the firewall
   rules. The rules can depend on the user, the group, the device's state, the country and more.
3. If it is allowed, the Edge passes it on. If not, it blocks it. The portal shows the result under
   **Activity**.

By default the Edge sees only names and addresses, not the content of encrypted pages. If you turn
on [TLS inspection](kb/turn-on-tls-inspection.md), it can also check addresses inside a site,
uploads and downloads.

## What happens when someone opens an internal app

```mermaid
flowchart LR
    D["Device<br/>with the client"] == "encrypted tunnel" ==> E["Edge<br/>may this user open the app?"]
    C["Connector<br/>next to the app"] == "outgoing connection" ==> E
    C ==> A[("Internal app")]
```

You publish an app by name, for example `wiki.corp.example`. When a permitted user opens it, the
Edge joins the user's tunnel to the connection that the Connector already opened. The user reaches
that app and nothing else on the network. This is called *zero-trust network access* (ZTNA).

Internal names work the same way: the Edge answers the device's DNS questions and, for the zones
you choose, asks your company's DNS server [through a Connector](kb/set-up-internal-dns.md).

## What if something is down?

| Down | Effect |
|---|---|
| Control Plane | Connected devices keep working with the last rules, which are signed. New devices and rule changes wait. |
| One Edge | Clients move to another Edge, if you have one. |
| The tunnel, on Windows and Linux | The *kill switch* stops traffic from going out unprotected until the tunnel is back or the user disconnects. |

## Why "post-quantum"?

Someone can record encrypted traffic today and decrypt it when quantum computers are able to break
the usual key exchange. OpenSASE adds a second key exchange that is designed to resist them
(`X25519MLKEM768`) to every tunnel and every API connection. There is no setting to turn it off
and no fallback without it.

## Next

- [Get started](getting-started.md): try it in one container.
- [Use cases](use-cases.md): 20 common situations, each with a diagram.
- [Glossary](glossary.md): every term in one place.
