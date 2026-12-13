import asyncio
import json
import time
import websockets

GATE_URL = "wss://fx-ws.gateio.ws/v4/ws/usdt"
CHANNEL  = "futures.book_ticker"
CONTRACT = "BTC_USDT"
LIMIT    = 3000
OUTPUT   = "../../OUTPUT/data_PY.txt"


async def test():

    map = []

    async with websockets.connect(
        GATE_URL,
        ping_interval=None,
        ping_timeout=None,
    ) as websocket:

        await websocket.send(json.dumps(
            {
                "channel": CHANNEL,
                "event":   "subscribe",
                "payload": [CONTRACT],
            }
        ))

        while len(map) < LIMIT:

            message = await websocket.recv()

            data = json.loads(message)

            if data.get("event") != "update":
                continue

            map.append((message, time.time_ns()))

    with open(OUTPUT, "w", encoding="utf-8") as stream:
        for element in map:
            stream.write(f"{element[0]} {element[1]}\n")


if __name__ == "__main__":
    asyncio.run(test())
