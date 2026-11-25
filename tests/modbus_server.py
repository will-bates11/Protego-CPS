"""
A Modbus/TCP server for the Modbus bridge's tests (issue #114), written from
the Modbus application protocol specification 1.1b3, apart from the bridge's
own code: it parses every request itself, records it, and answers reads from
its tables. Anything that is not a read is recorded and answered with
exception 1 (illegal function), so a test can show that none was sent.
"""

import asyncio
import struct


class ModbusServer:
    def __init__(self):
        # (unit, function code) to {address: value}.
        self.tables: dict[tuple[int, int], dict[int, int]] = {}
        # (time, unit, function code, address, count) of every request seen.
        self.requests: list[tuple[float, int, int, int, int]] = []
        self.in_flight = 0
        self.most_in_flight = 0
        self.delay = 0.0
        self.silent = False
        self.server: asyncio.Server | None = None
        self.port = 0

    def set(self, unit: int, function: int, address: int, values) -> None:
        table = self.tables.setdefault((unit, function), {})
        for i, value in enumerate(values):
            table[address + i] = int(value)

    async def start(self, port: int = 0) -> int:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", port)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    def _answer(self, unit: int, pdu: bytes) -> bytes:
        function = pdu[0]
        if function not in (1, 2, 3, 4) or len(pdu) != 5:
            return bytes([function | 0x80, 1])
        address, count = struct.unpack(">HH", pdu[1:])
        table = self.tables.get((unit, function), {})
        if any(address + i not in table for i in range(count)):
            return bytes([function | 0x80, 2])
        values = [table[address + i] for i in range(count)]
        if function in (1, 2):
            packed = bytearray((count + 7) // 8)
            for i, value in enumerate(values):
                if value:
                    packed[i // 8] |= 1 << (i % 8)
            return bytes([function, len(packed)]) + bytes(packed)
        return bytes([function, 2 * count]) + struct.pack(f">{count}H", *values)

    async def _serve(self, reader, writer):
        loop = asyncio.get_running_loop()
        try:
            while True:
                header = await reader.readexactly(7)
                transaction, protocol, length, unit = struct.unpack(">HHHB", header)
                pdu = await reader.readexactly(length - 1)
                address, count = struct.unpack(">HH", pdu[1:5]) if len(pdu) >= 5 else (0, 0)
                self.requests.append((loop.time(), unit, pdu[0], address, count))
                self.in_flight += 1
                self.most_in_flight = max(self.most_in_flight, self.in_flight)
                try:
                    if self.delay:
                        await asyncio.sleep(self.delay)
                    if self.silent:
                        continue
                    answer = self._answer(unit, pdu)
                    writer.write(
                        struct.pack(">HHHB", transaction, protocol, len(answer) + 1, unit) + answer
                    )
                    await writer.drain()
                finally:
                    self.in_flight -= 1
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
