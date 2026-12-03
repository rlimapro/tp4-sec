"""Passive TCP proxy that shows what a network sniffer sees (TP4 demo).

It sits between client and server and only *copies* bytes, like a sniffer on
the path. With TLS, it sees TLS records (``17 03 03 …`` = application data)
instead of HELLO, client_id, pk_C, e-mails or the ID Token.

    # terminal 1: servidor normal na porta 8766
    python scripts/sniff_proxy.py --listen 9000 --target localhost:8766
    # cliente aponta para o proxy, mas verifica o nome do certificado real:
    python -m client.client --host 127.0.0.1 --port 9000 --server-name localhost ...

It cannot read or modify the content: TLS would detect any change, and a
proxy presenting its own certificate would fail the client's chain/hostname
check.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable

RECORD_TYPES = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}

Observer = Callable[[str, bytes], None]


def describe_chunk(direction: str, data: bytes) -> str:
    kind = RECORD_TYPES.get(data[0], "?") if data else "?"
    preview = data[:24].hex(" ")
    return f"{direction} {len(data):5d} B  [{kind}]  {preview} …"


async def _pipe(reader, writer, direction: str, observer: Observer) -> None:
    try:
        while data := await reader.read(65536):
            observer(direction, data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


async def start_proxy(
    listen_host: str,
    listen_port: int,
    target_host: str,
    target_port: int,
    observer: Observer,
) -> asyncio.Server:
    async def handle(client_reader, client_writer):
        server_reader, server_writer = await asyncio.open_connection(target_host, target_port)
        await asyncio.gather(
            _pipe(client_reader, server_writer, "C→S", observer),
            _pipe(server_reader, client_writer, "S→C", observer),
        )

    return await asyncio.start_server(handle, listen_host, listen_port)


async def _main(args) -> None:
    host, _, port = args.target.rpartition(":")

    def show(direction: str, data: bytes) -> None:
        print(describe_chunk(direction, data), flush=True)

    server = await start_proxy("127.0.0.1", args.listen, host, int(port), show)
    print(f"proxy espião em 127.0.0.1:{args.listen} → {args.target}")
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="Proxy passivo para mostrar o tráfego TLS")
    parser.add_argument("--listen", type=int, default=9000)
    parser.add_argument("--target", default="localhost:8766")
    try:
        asyncio.run(_main(parser.parse_args()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
