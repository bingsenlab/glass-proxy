"""Regression tests for non-decrypted QUIC/UDP/DNS/TCP passthrough stability."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from aioquic.buffer import Buffer as QuicBuffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import PACKET_TYPE_INITIAL, pull_quic_header
from mitmproxy import options
from mitmproxy.connection import Client, ConnectionState
from mitmproxy.proxy import commands, context, events, layer, layers, mode_specs
from mitmproxy.proxy.layers.quic import _stream_layers as quic_stream_layers
from mitmproxy.tools.dump import DumpMaster

from glass_engine.addon import RAW_TCP_PASSTHROUGH_PORTS, GlassAddon
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage.blob_store import BlobStore
from glass_engine.storage.writer import StorageWriter


def _build_ietf_quic_initial(sni: str = "www.google.com", alpn: str = "h3") -> bytes:
    cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name=sni)
    q = QuicConnection(configuration=cfg)
    q.connect(("1.2.3.4", 443), now=0.0)
    datagrams = q.datagrams_to_send(now=0.0)
    assert datagrams, "aioquic did not emit an Initial datagram"
    return datagrams[0][0]


class _StubWsHub:
    def __init__(self) -> None:
        self.upserts: list[dict[str, Any]] = []

    def publish_flow_upsert(self, summary: dict[str, Any]) -> None:
        self.upserts.append(summary)


async def _make_master_with_addon(
    tmp_path: Path,
    *,
    mode: str = "allowlist",
    include_rules: list[str] | None = None,
) -> tuple[DumpMaster, GlassAddon, StorageWriter, _StubWsHub]:
    opts = options.Options()
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(tmp_path / "glass.db", blobs)
    await writer.create_session("s1", "Test")
    rules = SslRuleStore(tmp_path / "ssl_rules.json")
    rules.replace(
        mode="all" if mode == "all" else "allowlist",
        include_rules=include_rules or ["fm.bitrue.com"],
        exclude_rules=[],
    )
    ws_hub = _StubWsHub()
    addon = GlassAddon(
        session_id="s1",
        writer=writer,
        ws_hub=ws_hub,  # type: ignore[arg-type]
        ssl_rules=rules,
    )
    master.addons.add(addon)
    return master, addon, writer, ws_hub


async def _drive_transparent_udp(
    master: DumpMaster,
    *,
    server_addr: tuple[str, int],
    client_datagrams: list[bytes],
    server_reply: bytes = b"UPSTREAM_UDP_REPLY",
    proxy_mode: mode_specs.ProxyMode | None = None,
) -> dict[str, Any]:
    client = Client(
        peername=("127.0.0.1", 55000),
        sockname=("127.0.0.1", 8888),
        timestamp_start=1.0,
        state=ConnectionState.OPEN,
        transport_protocol="udp",
        proxy_mode=proxy_mode or mode_specs.ProxyMode.parse("local:!Surge"),
    )
    ctx = context.Context(client, master.options)
    ctx.server.address = server_addr
    ctx.server.peername = server_addr
    ctx.server.transport_protocol = "udp"

    root = layers.modes.TransparentProxy(ctx)
    sent_to_server: list[bytes] = []
    sent_to_client: list[bytes] = []
    closed_conns: list[Any] = []
    opened = False

    queue: list[events.Event] = [events.Start()]
    for dgm in client_datagrams:
        queue.append(events.DataReceived(ctx.client, dgm))

    replied_once = False
    while queue:
        ev = queue.pop(0)
        for cmd in root.handle_event(ev):
            if isinstance(cmd, commands.OpenConnection):
                opened = True
                cmd.connection.timestamp_start = 1.01
                queue.insert(0, events.OpenConnectionCompleted(cmd, None))
            elif isinstance(cmd, commands.SendData):
                if cmd.connection is ctx.server:
                    sent_to_server.append(cmd.data)
                    if not replied_once and server_reply:
                        replied_once = True
                        queue.append(events.DataReceived(ctx.server, server_reply))
                elif cmd.connection is ctx.client:
                    sent_to_client.append(cmd.data)
            elif isinstance(cmd, commands.CloseConnection):
                closed_conns.append(cmd.connection)
            elif isinstance(cmd, commands.StartHook):
                await master.addons.trigger_event(cmd)
                queue.insert(0, events.HookCompleted(cmd))

    # Exercise client close cleanly after bidirectional relay
    for cmd in root.handle_event(events.ConnectionClosed(ctx.client)):
        if isinstance(cmd, commands.CloseConnection):
            closed_conns.append(cmd.connection)

    return {
        "opened": opened,
        "sent_to_server": sent_to_server,
        "sent_to_client": sent_to_client,
        "closed_conns": closed_conns,
        "context": ctx,
    }


@pytest.mark.asyncio
async def test_quic_passthrough_does_not_crash_udp_layer_and_parses_client_hello_once(
    tmp_path: Path, monkeypatch
) -> None:
    """Non-decrypted HTTP/3 (QUIC) must pass through untouched and parse ClientHello only once."""
    master, _addon, writer, ws_hub = await _make_master_with_addon(tmp_path)
    parse_calls = 0
    orig_parse = quic_stream_layers.quic_parse_client_hello_from_datagrams

    def spy_parse(datagrams: list[bytes]):
        nonlocal parse_calls
        parse_calls += 1
        return orig_parse(datagrams)

    monkeypatch.setattr(quic_stream_layers, "quic_parse_client_hello_from_datagrams", spy_parse)
    try:
        initial = _build_ietf_quic_initial("www.google.com", "h3")
        followup = b"\x40" + b"\xab" * 60
        res = await _drive_transparent_udp(
            master,
            server_addr=("142.250.72.100", 443),
            client_datagrams=[initial, followup],
            server_reply=b"\x40SERVER_QUIC_ACK",
        )
        assert parse_calls == 1
        assert res["opened"] is True
        assert res["sent_to_server"] == [initial, followup]
        assert res["sent_to_client"] == [b"\x40SERVER_QUIC_ACK"]
        assert res["closed_conns"] == [res["context"].server]
        assert any(
            u.get("host") == "www.google.com" and u.get("state") == "passthrough"
            for u in ws_hub.upserts
        )
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_quic_v1_header_with_corrupt_payload_falls_back_to_raw_udp(tmp_path: Path) -> None:
    """A >=1200B QUIC v1 Initial-shaped packet whose payload fails decryption must fall back to raw UDP."""
    master, _addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        # Valid QUIC v1 Initial header (version 1, packet_type INITIAL, >=1200B) with non-decryptable garbage payload
        corrupt_initial = (
            b"\xc0\x00\x00\x00\x01\x08"
            + b"\x11" * 8
            + b"\x08"
            + b"\x22" * 8
            + b"\x00\x44\x00"
            + b"\xff" * 1200
        )
        hdr = pull_quic_header(QuicBuffer(data=corrupt_initial))
        assert hdr.packet_type == PACKET_TYPE_INITIAL
        assert hdr.version in quic_stream_layers.SUPPORTED_QUIC_VERSIONS_SERVER

        res = await _drive_transparent_udp(
            master,
            server_addr=("142.250.72.100", 443),
            client_datagrams=[corrupt_initial],
            server_reply=b"RAW_FALLBACK_OK",
        )
        assert res["opened"] is True
        assert res["sent_to_server"] == [corrupt_initial]
        assert res["sent_to_client"] == [b"RAW_FALLBACK_OK"]
        assert res["closed_conns"] == [res["context"].server]
    finally:
        await writer.close()


_UNSUPPORTED_VERSION_INITIAL = (
    # Non-GREASE unsupported version 0x00000002 with genuine INITIAL long-header framing (>= 1200B)
    b"\xc0\x00\x00\x00\x02\x08"
    + b"\x11" * 8
    + b"\x08"
    + b"\x22" * 8
    + b"\x00\x44\x00"
    + b"\x00" * 1200
)

_GREASE_VERSION_PROBE_INITIAL = (
    # RFC 9000 §15 GREASE Version Negotiation probe (0x0a0a0a0a, genuine INITIAL >= 1200B)
    b"\xc0\x0a\x0a\x0a\x0a\x08"
    + b"\x11" * 8
    + b"\x08"
    + b"\x22" * 8
    + b"\x00\x44\x00"
    + b"\x00" * 1200
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "label,payload",
    [
        # WeChat gQUIC Q043 (fixed bit 0)
        ("gquic_q043", b"\x0d" + b"\x11" * 8 + b"Q043" + b"\x01CHLO" + b"\x00" * 1330),
        # 1-RTT QUIC short header (already established connection)
        ("short_header_1rtt", b"\x43" + b"\x22" * 80),
        # Small UDP:443 non-Initial packet (e.g. STUN / WebRTC / roaming probe)
        ("small_udp_443", b"\x00\x01\x00\x20\x21\x12\xa4\x42" + b"\x33" * 40),
        # Genuine Initial packet whose version is NOT in SUPPORTED_QUIC_VERSIONS_SERVER
        ("unsupported_quic_version_initial", _UNSUPPORTED_VERSION_INITIAL),
    ],
)
async def test_non_ietf_quic_udp443_bypasses_quic_layer(
    tmp_path: Path,
    label: str,
    payload: bytes,
) -> None:
    """Non-IETF-QUIC / short-header / small / unsupported-version UDP:443 packets must pass through as raw UDP."""
    if label == "unsupported_quic_version_initial":
        hdr = pull_quic_header(QuicBuffer(data=payload))
        assert hdr.packet_type == PACKET_TYPE_INITIAL
        assert hdr.version not in quic_stream_layers.SUPPORTED_QUIC_VERSIONS_SERVER

    master, _addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        res = await _drive_transparent_udp(
            master,
            server_addr=("183.204.9.84", 443),
            client_datagrams=[payload],
            server_reply=b"RAW_UDP_OK",
        )
        assert res["opened"] is True, f"{label} failed to open upstream UDP"
        assert res["sent_to_server"] == [payload], f"{label} payload was not relayed untouched"
        assert res["sent_to_client"] == [b"RAW_UDP_OK"], f"{label} reply was not relayed"
        assert res["closed_conns"] == [res["context"].server], f"{label} did not close cleanly"
        # Ensure UDPLayer runs in ignore=True mode (no RAM buffering)
        udp_layers = [l for l in res["context"].layers if isinstance(l, layers.UDPLayer)]
        assert udp_layers and udp_layers[-1].flow is None
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_non_wireguard_dns_bypasses_dns_layer_while_wireguard_keeps_only_builtin_dns_layer(
    tmp_path: Path,
) -> None:
    """Only WireGuard built-in DNS (10.0.0.53:53) keeps DNSLayer; all other UDP:53 passes through raw."""
    master, addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        dns_query = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01"
        )
        # 1) Local transparent capture DNS to Surge Fake-IP 198.18.0.2:53 -> raw ignored UDPLayer
        local_res = await _drive_transparent_udp(
            master,
            server_addr=("198.18.0.2", 53),
            client_datagrams=[dns_query],
            server_reply=b"RAW_DNS_RESPONSE",
            proxy_mode=mode_specs.ProxyMode.parse("local:!Surge"),
        )
        assert local_res["sent_to_server"] == [dns_query]
        assert local_res["sent_to_client"] == [b"RAW_DNS_RESPONSE"]
        assert not any(isinstance(l, layers.DNSLayer) for l in local_res["context"].layers)
        udp_layers = [l for l in local_res["context"].layers if isinstance(l, layers.UDPLayer)]
        assert udp_layers and udp_layers[-1].flow is None

        # 2) WireGuard mode built-in DNS (10.0.0.53:53) -> keeps DNSLayer so mitmproxy DnsResolver serves it
        wg_client = Client(
            peername=("10.0.0.1", 55001),
            sockname=("10.0.0.53", 53),
            timestamp_start=1.0,
            state=ConnectionState.OPEN,
            transport_protocol="udp",
            proxy_mode=mode_specs.ProxyMode.parse("wireguard"),
        )
        wg_ctx = context.Context(wg_client, master.options)
        wg_ctx.server.address = ("10.0.0.53", 53)
        wg_ctx.server.transport_protocol = "udp"
        nl = layer.NextLayer(wg_ctx)
        nl.events.append(events.DataReceived(wg_client, dns_query))
        nl.layer = layers.DNSLayer(wg_ctx)
        addon.next_layer(nl)
        assert isinstance(nl.layer, layers.DNSLayer)

        # 3) WireGuard mode explicit external DNS (8.8.8.8:53) for NON-decrypted domain -> bypasses DNSLayer
        wg_ext_ctx = context.Context(wg_client, master.options)
        wg_ext_ctx.server.address = ("8.8.8.8", 53)
        wg_ext_ctx.server.transport_protocol = "udp"
        nl_ext = layer.NextLayer(wg_ext_ctx)
        nl_ext.events.append(events.DataReceived(wg_client, dns_query))
        nl_ext.layer = layers.DNSLayer(wg_ext_ctx)
        addon.next_layer(nl_ext)
        assert isinstance(nl_ext.layer, layers.UDPLayer)
        assert nl_ext.layer.flow is None

        # 4) Explicit external DNS (8.8.8.8:53) for DECRYPTED target domain (fm.bitrue.com) -> keeps DNSLayer for ECH stripping
        decrypted_dns_query = (
            b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x02fm\x06bitrue\x03com\x00\x00\x41\x00\x01"
        )
        wg_dec_ctx = context.Context(wg_client, master.options)
        wg_dec_ctx.server.address = ("8.8.8.8", 53)
        wg_dec_ctx.server.transport_protocol = "udp"
        nl_dec = layer.NextLayer(wg_dec_ctx)
        nl_dec.events.append(events.DataReceived(wg_client, decrypted_dns_query))
        nl_dec.layer = layers.DNSLayer(wg_dec_ctx)
        addon.next_layer(nl_dec)
        assert isinstance(nl_dec.layer, layers.DNSLayer)
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_quic_grease_probe_preserves_version_negotiation_then_evaluates_ssl_rules(
    tmp_path: Path,
) -> None:
    """RFC 9000 GREASE version probe followed by QUIC v1 Initial must still trigger Version Negotiation and SSL rules."""
    master, _addon, writer, ws_hub = await _make_master_with_addon(tmp_path)
    try:
        hdr = pull_quic_header(QuicBuffer(data=_GREASE_VERSION_PROBE_INITIAL))
        assert hdr.packet_type == PACKET_TYPE_INITIAL
        assert (hdr.version & 0x0F0F0F0F) == 0x0A0A0A0A

        v1_initial = _build_ietf_quic_initial("www.google.com", "h3")
        res = await _drive_transparent_udp(
            master,
            server_addr=("142.250.72.100", 443),
            client_datagrams=[_GREASE_VERSION_PROBE_INITIAL, v1_initial],
            server_reply=b"\x40SERVER_QUIC_ACK",
        )
        # First reply to client is mitmproxy's Version Negotiation packet; then v1 Initial relays cleanly!
        assert res["opened"] is True
        assert res["sent_to_server"] == [v1_initial]
        assert any(
            u.get("host") == "www.google.com" and u.get("state") == "passthrough"
            for u in ws_hub.upserts
        )
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_additional_raw_tcp_ports_and_non_tls_binary_0x16_0x03_passthrough(
    tmp_path: Path,
) -> None:
    """Common non-HTTP ports and non-ClientHello 0x16 0x03 binary TCP streams must pass through cleanly."""
    for expected_port in (143, 585, 853, 5222, 5223, 5228, 62078):
        assert expected_port in RAW_TCP_PASSTHROUGH_PORTS

    master, addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        # Non-ClientHello binary TCP stream starting with 0x16 0x03 0x01 on port 443 (handshake type 0x99 != 0x01)
        client = Client(
            peername=("127.0.0.1", 55002),
            sockname=("127.0.0.1", 8888),
            timestamp_start=1.0,
            state=ConnectionState.OPEN,
            transport_protocol="tcp",
        )
        ctx = context.Context(client, master.options)
        ctx.server.address = ("1.2.3.4", 443)
        nl = layer.NextLayer(ctx)
        nl.events.append(events.DataReceived(client, b"\x16\x03\x01\x00\x10\x99" + b"\x00" * 15))
        srv_tls = layers.ServerTLSLayer(ctx)
        srv_tls.child_layer = layers.ClientTLSLayer(ctx)
        nl.layer = srv_tls
        addon.next_layer(nl)
        assert isinstance(nl.layer, layers.TCPLayer)
        assert nl.layer.flow is None

        # Valid partial TLS ClientHello (0x16 0x03 0x01 <len> 0x01 ...) MUST remain ServerTLSLayer
        ctx2 = context.Context(client, master.options)
        ctx2.server.address = ("1.2.3.4", 443)
        nl2 = layer.NextLayer(ctx2)
        nl2.events.append(events.DataReceived(client, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\xaa" * 20))
        srv_tls2 = layers.ServerTLSLayer(ctx2)
        srv_tls2.child_layer = layers.ClientTLSLayer(ctx2)
        nl2.layer = srv_tls2
        addon.next_layer(nl2)
        assert isinstance(nl2.layer, layers.ServerTLSLayer)
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_split_segment_non_tls_0x16_0x03_falls_back_to_raw_tcp(tmp_path: Path) -> None:
    """A binary stream starting with `0x16 0x03` split at 5 bytes must fall back cleanly to raw TCP."""
    master, _addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        client = Client(
            peername=("127.0.0.1", 55003),
            sockname=("127.0.0.1", 8888),
            timestamp_start=1.0,
            state=ConnectionState.OPEN,
            transport_protocol="tcp",
            proxy_mode=mode_specs.ProxyMode.parse("local:!Surge"),
        )
        ctx = context.Context(client, master.options)
        ctx.server.address = ("1.2.3.4", 443)
        ctx.server.peername = ("1.2.3.4", 443)

        root = layers.modes.TransparentProxy(ctx)
        seg1 = b"\x16\x03\x01\x00\x10"
        seg2 = b"\x99" + b"\x42" * 15
        sent_to_server = bytearray()
        sent_to_client = bytearray()
        closed_conns: list[Any] = []
        opened = False

        queue: list[events.Event] = [
            events.Start(),
            events.DataReceived(ctx.client, seg1),
            events.DataReceived(ctx.client, seg2),
        ]
        replied = False
        while queue:
            ev = queue.pop(0)
            for cmd in root.handle_event(ev):
                if isinstance(cmd, commands.OpenConnection):
                    opened = True
                    cmd.connection.timestamp_start = 1.01
                    queue.insert(0, events.OpenConnectionCompleted(cmd, None))
                elif isinstance(cmd, commands.SendData):
                    if cmd.connection is ctx.server:
                        sent_to_server.extend(cmd.data)
                        if not replied and bytes(sent_to_server) == seg1 + seg2:
                            replied = True
                            queue.append(events.DataReceived(ctx.server, b"BINARY_ACK"))
                    elif cmd.connection is ctx.client:
                        sent_to_client.extend(cmd.data)
                elif isinstance(cmd, commands.CloseConnection):
                    closed_conns.append(cmd.connection)
                elif isinstance(cmd, commands.StartHook):
                    await master.addons.trigger_event(cmd)
                    queue.insert(0, events.HookCompleted(cmd))

        assert opened is True
        assert bytes(sent_to_server) == seg1 + seg2
        assert bytes(sent_to_client) == b"BINARY_ACK"
        assert closed_conns == []
        tcp_layers = [l for l in ctx.layers if isinstance(l, layers.TCPLayer)]
        assert tcp_layers and tcp_layers[-1].flow is None
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_server_first_imap_port_143_replaces_buffered_tcp_layer_with_ignored_tcp(
    tmp_path: Path,
) -> None:
    """Server-speaks-first ports like IMAP 143 must disable TCPLayer message buffering (flow is None)."""
    master, _addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        client = Client(
            peername=("127.0.0.1", 55004),
            sockname=("127.0.0.1", 8888),
            timestamp_start=1.0,
            state=ConnectionState.OPEN,
            transport_protocol="tcp",
            proxy_mode=mode_specs.ProxyMode.parse("local:!Surge"),
        )
        ctx = context.Context(client, master.options)
        ctx.server.address = ("198.51.100.10", 143)
        ctx.server.peername = ("198.51.100.10", 143)

        root = layers.modes.TransparentProxy(ctx)
        greeting = b"* OK IMAP4rev1 Service Ready\r\n"
        sent_to_client = bytearray()

        queue: list[events.Event] = [
            events.Start(),
            events.DataReceived(ctx.server, greeting),
        ]
        while queue:
            ev = queue.pop(0)
            for cmd in root.handle_event(ev):
                if isinstance(cmd, commands.OpenConnection):
                    cmd.connection.timestamp_start = 1.01
                    queue.insert(0, events.OpenConnectionCompleted(cmd, None))
                elif isinstance(cmd, commands.SendData):
                    if cmd.connection is ctx.client:
                        sent_to_client.extend(cmd.data)
                elif isinstance(cmd, commands.StartHook):
                    await master.addons.trigger_event(cmd)
                    queue.insert(0, events.HookCompleted(cmd))

        assert bytes(sent_to_client) == greeting
        tcp_layers = [l for l in ctx.layers if isinstance(l, layers.TCPLayer)]
        assert tcp_layers and tcp_layers[-1].flow is None
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_valid_single_chunk_tls_client_hello_parses_only_once(
    tmp_path: Path, monkeypatch
) -> None:
    """Valid TLS ClientHello must be parsed once inside ClientTLSLayer, never redundantly in next_layer."""
    import struct
    from mitmproxy.proxy.layers import tls as mitm_tls_layer

    host = b"example.org"
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(ext_sni))
        + ext_sni
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    ch = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    parse_calls = 0
    orig_parse = mitm_tls_layer.parse_client_hello

    def spy_parse(data: bytes):
        nonlocal parse_calls
        parse_calls += 1
        return orig_parse(data)

    monkeypatch.setattr(mitm_tls_layer, "parse_client_hello", spy_parse)

    master, _addon, writer, _ws_hub = await _make_master_with_addon(tmp_path)
    try:
        client = Client(
            peername=("127.0.0.1", 55005),
            sockname=("127.0.0.1", 8888),
            timestamp_start=1.0,
            state=ConnectionState.OPEN,
            transport_protocol="tcp",
            proxy_mode=mode_specs.ProxyMode.parse("local:!Surge"),
        )
        ctx = context.Context(client, master.options)
        ctx.server.address = ("93.184.216.34", 443)
        ctx.server.peername = ("93.184.216.34", 443)

        root = layers.modes.TransparentProxy(ctx)
        sent_to_server = bytearray()
        queue: list[events.Event] = [events.Start(), events.DataReceived(ctx.client, ch)]
        while queue:
            ev = queue.pop(0)
            for cmd in root.handle_event(ev):
                if isinstance(cmd, commands.OpenConnection):
                    cmd.connection.timestamp_start = 1.01
                    queue.insert(0, events.OpenConnectionCompleted(cmd, None))
                elif isinstance(cmd, commands.SendData) and cmd.connection is ctx.server:
                    sent_to_server.extend(cmd.data)
                elif isinstance(cmd, commands.StartHook):
                    await master.addons.trigger_event(cmd)
                    queue.insert(0, events.HookCompleted(cmd))

        assert parse_calls == 1
        assert bytes(sent_to_server) == ch
    finally:
        await writer.close()
