import asyncio
import ssl
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import homeguard as hg


def hello(name):
    """A real ClientHello, as a browser would send it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    out = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


class Names(unittest.TestCase):
    def test_clean_host(self):
        for text in ("example.com", "https://www.Example.com/page?q=1", " example.com. ", "http://example.com:8080"):
            self.assertEqual(hg.clean_host(text), "example.com")
        self.assertEqual(hg.clean_host("école.fr"), "xn--cole-9oa.fr")
        for bad in ("", "com", "localhost", "127.0.0.1", "co.uk", "a b.com", "<b>.com"):
            with self.assertRaises(ValueError, msg=bad):
                hg.clean_host(bad)

    def test_matches(self):
        self.assertTrue(hg.matches("example.com", ["example.com"]))
        self.assertTrue(hg.matches("a.example.com", ["example.com"]))
        self.assertFalse(hg.matches("badexample.com", ["example.com"]))
        self.assertFalse(hg.matches("example.com.evil.net", ["example.com"]))
        self.assertTrue(hg.matches("google.com", ["=google.com"]))
        self.assertFalse(hg.matches("sites.google.com", ["=google.com"]))

    def test_safe_search(self):
        self.assertEqual(hg.upstream_for("www.google.co.uk"), "forcesafesearch.google.com")
        self.assertEqual(hg.upstream_for("www.youtube.com"), "restrict.youtube.com")
        self.assertEqual(hg.upstream_for("example.com"), "example.com")

    def test_blocked_list_shows_what_sites_need(self):
        p = hg.Proxy()
        for h in ("fonts.googleapis.com", "ajax.googleapis.com", "safebrowsing.googleapis.com"):
            p.note(h)
        self.assertEqual(set(p.seen), {"fonts.googleapis.com", "ajax.googleapis.com"})


class Dial(unittest.IsolatedAsyncioTestCase):
    async def dial(self, ips, alive):
        async def connect(ip, port):
            if ip not in alive:
                await asyncio.sleep(3600)
            return ip, mock.Mock()

        async def lookup(*a, **k):
            return [(0, 0, 0, "", (ip, 443)) for ip in ips]
        with mock.patch.object(asyncio, "open_connection", connect), \
                mock.patch.object(asyncio.get_running_loop(), "getaddrinfo", lookup):
            start = time.monotonic()
            ip, _ = await hg.Proxy().dial("example.com", 443)
            return ip, time.monotonic() - start

    async def test_broken_ipv6_does_not_stall(self):
        ip, took = await self.dial(["2606:4700::1", "2606:4700::2", "1.1.1.1"], ["1.1.1.1"])
        self.assertEqual(ip, "1.1.1.1")
        self.assertLess(took, 1)

    async def test_private_addresses_are_never_dialled(self):
        ip, _ = await self.dial(["192.168.1.1", "127.0.0.1", "1.1.1.1"], ["192.168.1.1", "127.0.0.1", "1.1.1.1"])
        self.assertEqual(ip, "1.1.1.1")
        with self.assertRaises(OSError):
            await self.dial(["192.168.1.1"], ["192.168.1.1"])


class ProxyConnections(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.got = []

        async def site(r, w):
            while data := await r.read(65536):
                self.got.append(data)
                w.write(b"reply")
            w.close()
        self.site = await asyncio.start_server(site, "127.0.0.1", 0)
        self.proxy = hg.Proxy()
        self.proxy.reload = lambda: None
        self.proxy.rules, self.proxy.paused, self.proxy.seen = ["example.com"], False, {}

        async def dial(host, port):
            return await asyncio.open_connection(*self.site.sockets[0].getsockname())
        self.proxy.dial = dial
        self.server = await asyncio.start_server(self.proxy.handle, "127.0.0.1", 0)

    async def asyncTearDown(self):
        self.server.close()
        self.site.close()

    async def connect(self, target, *chunks):
        r, w = await asyncio.open_connection(*self.server.sockets[0].getsockname())
        w.write(f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
        status = (await r.readuntil(b"\r\n\r\n")).split(b" ")[1]
        for c in chunks:
            w.write(c)
            await w.drain()
            await asyncio.sleep(0.01)
        if status != b"200":
            w.close()
            return status, b""
        w.write_eof()
        try:
            data = await asyncio.wait_for(r.read(), 5)
        except ConnectionResetError:
            data = b""
        w.close()
        return status, data

    async def test_approved_site_passes_untouched(self):
        h = hello("example.com")
        self.assertEqual(await self.connect("example.com:443", h), (b"200", b"reply"))
        self.assertEqual(b"".join(self.got), h)

    async def test_split_handshake_passes(self):
        h = hello("a.example.com")
        # Two TLS records, the first itself arriving in two pieces.
        body = h[5:]
        recs = b"".join(h[:3] + len(p).to_bytes(2, "big") + p for p in (body[:50], body[50:]))
        self.assertEqual((await self.connect("a.example.com:443", recs[:20], recs[20:]))[1], b"reply")
        self.assertEqual(b"".join(self.got), recs)

    async def test_second_http_request_cannot_ride_along(self):
        r, w = await asyncio.open_connection(*self.server.sockets[0].getsockname())
        w.write(b"POST http://example.com/ HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi"
                b"GET / HTTP/1.1\r\nHost: blocked.net\r\n\r\n")
        await r.readexactly(5)
        await asyncio.sleep(0.05)
        w.close()
        sent = b"".join(self.got)
        self.assertTrue(sent.endswith(b"\r\n\r\nhi"), sent)
        self.assertIn(b"Host: example.com\r\n", sent)

    async def test_smuggled_headers_are_refused(self):
        for extra in (b"X: a\nHost: blocked.net", b"Transfer-Encoding: chunked", b"Content-Length: -1"):
            r, w = await asyncio.open_connection(*self.server.sockets[0].getsockname())
            w.write(b"GET http://example.com/ HTTP/1.1\r\n" + extra + b"\r\n\r\n")
            self.assertIn(b" 400 ", await r.readline())
            w.close()
        self.assertEqual(self.got, [])

    async def test_visits_are_logged(self):
        await self.connect("example.com:443", hello("example.com"))
        await self.connect("example.com:443", hello("example.com"))
        await self.connect("blocked.net:443")
        self.assertEqual([(ok, h) for _, ok, h in self.proxy.lines], [(True, "example.com"), (False, "blocked.net")])

    async def test_blocked_site_and_port(self):
        self.assertEqual((await self.connect("blocked.net:443"))[0], b"403")
        self.assertEqual((await self.connect("example.com:22"))[0], b"403")
        self.assertIn("blocked.net", self.proxy.seen)

    async def test_other_name_inside_an_approved_connection(self):
        self.assertEqual((await self.connect("example.com:443", hello("blocked.net")))[1], b"")
        self.assertIn("blocked.net", self.proxy.seen)
        self.assertEqual(self.got, [])

    async def test_unnamed_or_non_tls_traffic(self):
        for data in (hello(None), b"SSH-2.0-OpenSSH_9.9\r\n", b"\x16\x03\x01\x00\x04\x01\x00\x00\x00"):
            self.assertEqual((await self.connect("example.com:443", data))[1], b"")
        self.assertEqual(self.got, [])


if __name__ == "__main__":
    unittest.main()
