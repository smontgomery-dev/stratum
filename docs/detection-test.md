# Test the detection

Stratum finds threats in what a firewall and a DNS server tell it. An empty page can mean that all is well, or that nothing arrives. This page shows what each part needs, and one safe test.

## What each page needs

| Page | Filled by | Needs |
|---|---|---|
| Firewall logs › Security events | The FortiGate's security profiles | Profiles on the policy your clients use, with logging |
| Firewall logs › DNS | The FortiGate's DNS filter | A DNS filter profile with **Log all DNS queries and responses** |
| DNS lookups | The DHCP/DNS agent only | An agent on the Windows DNS server your clients use |
| Threat intelligence, Suspicious clients | Both, and the traffic log | Any of the above |
| Intrusion detection | The firewall's log | Traffic logs for addresses, DNS or web filter logs for names |
| Alerts | All of them | A rule with a channel under **Alerts**. None is on by itself |

A lookup passes the FortiGate only when the client asks a DNS server on the other side of it, or the FortiGate itself. When clients ask a Windows DNS server in their own network, the FortiGate sees only that server asking. Add the agent there to see the client.

## Log every lookup on a FortiGate

1. **Security Profiles › DNS Filter**: open the profile you use and turn on **Log all DNS queries and responses**.
2. Clients that ask a DNS server on the internet: choose that profile under **DNS Filter** in their policy (**Policy & Objects › Firewall Policy**).
3. Clients that ask the FortiGate: **Network › DNS Servers › DNS Service on Interface**, open the interface and choose the profile under **DNS Filter**.

The same in the CLI:

```
config dnsfilter profile
    edit "<your-profile>"
        set log-all-domain enable
    next
end
```

## The test

On a computer behind the firewall:

```
nslookup stratum-detection-test.example.com
```

The name does not exist, so `nslookup` answers *Non-existent domain*. That is right: the question is enough. Within about two minutes:

| Page | What shows |
|---|---|
| Intrusion detection | *Test page opened: detection works from the firewall to here* |
| Firewall logs › DNS | The name, when the FortiGate logs every lookup |
| DNS lookups | The name, when the DHCP/DNS agent is on the DNS server |

When none shows, the lookup is not logged: start with the steps above. A browser with DNS over HTTPS asks past both.

The name is on no threat list, so it does not show under Threat intelligence or Suspicious clients.

For **Security events**, run this in the FortiGate's CLI. It writes one made-up entry of most log types, with made-up addresses, and changes no setting:

```
diagnose log test
```

Entries with a made-up virus or attack then show under Security events. They are not real.
