"""Mock OSINT threat feed data for local end-to-end demonstration."""

from __future__ import annotations

from ti_modules.models import Feed


def load_mock_feeds() -> list[Feed]:
    """Return realistic hardcoded feeds with overlapping IOCs."""

    return [
        Feed(
            name="AbuseIPDB OSINT Feed",
            raw_text="""
            Campaign: credential harvesting and loader delivery.
            C2 nodes observed: 8.8.8.8, 185.199.108.153, and 192.168.1.44.
            Malicious domains: bad-example.com, loader-cdn.net, invoice-alert.org.
            Payload URLs:
              https://bad-example.com/login/update.exe
              http://loader-cdn.net/dropper.bin
            Hashes:
              44d88612fea8a8f36de82e1278abb02f
              e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
            Contact used by actor: phish.ops@bad-example.com
            """,
        ),
        Feed(
            name="MalwareBazaar Daily Feed",
            raw_text="""
            Malware family: FakeInvoice Loader
            Infrastructure overlaps include 8.8.8.8 and 203.0.113.77.
            Domain IOCs: bad-example.com, stage-gateway.biz, update-checker.io.
            Download locations:
              https://bad-example.com/login/update.exe
              https://stage-gateway.biz/a/loader
            File fingerprints:
              44D88612FEA8A8F36DE82E1278ABB02F
              275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
            Ignore internal analyst note: 10.20.30.40 contacted lab.local.
            """,
        ),
        Feed(
            name="PhishTank Community Feed",
            raw_text="""
            Confirmed phishing kit uses:
              https://bad-example.com/login/update.exe
              https://invoice-alert.org/secure/session
            Domains: bad-example.com, invoice-alert.org, customer-verify.co.
            Sender addresses: alert@invoice-alert.org and support@customer-verify.co
            Network indicators: 8.8.8.8, 1.1.1.1, 127.0.0.1.
            Hash seen in attachment:
              e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
            """,
        ),
        Feed(
            name="OpenPhish Premium Sample",
            raw_text="""
            Current phishing wave:
              http://loader-cdn.net/dropper.bin
              https://invoice-alert.org/secure/session
            Domains: loader-cdn.net, invoice-alert.org, one-off-malware.site.
            IPs: 185.199.108.153, 172.16.2.10, 9.9.9.9.
            Hashes:
              275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
            Reporting mailbox: abuse@one-off-malware.site
            """,
        ),
        Feed(
            name="AlienVault OTX Pulse",
            raw_text="""
            Pulse title: FakeInvoice Infrastructure Cluster.
            Shared infrastructure: 8.8.8.8, 45.155.205.233.
            Related domains: bad-example.com, invoice-alert.org, loader-cdn.net.
            URLs:
              https://bad-example.com/login/update.exe
              http://loader-cdn.net/dropper.bin
            Samples:
              44d88612fea8a8f36de82e1278abb02f
            """,
        ),
        Feed(
            name="URLHaus Malware URL Feed",
            raw_text="""
            Malware URL entries:
              https://bad-example.com/login/update.exe
              http://loader-cdn.net/dropper.bin
            Resolved IPs: 8.8.8.8, 45.155.205.233, 192.168.56.10.
            Domain tags: bad-example.com, loader-cdn.net, payload-mirror.net.
            Hash references:
              44d88612fea8a8f36de82e1278abb02f
              275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
            """,
        ),
    ]
