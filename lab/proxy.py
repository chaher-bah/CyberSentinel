"""Fixed-destination dashboard relay; no route to the vulnerable target or control API."""
import asyncio


async def relay(reader, writer):
    upstream = None
    tasks = []
    try:
        remote, upstream = await asyncio.wait_for(asyncio.open_connection("lab", 8501), 5)

        async def copy(source, destination):
            while data := await source.read(65536):
                destination.write(data)
                await destination.drain()

        tasks = [asyncio.create_task(copy(reader, upstream)),
                 asyncio.create_task(copy(remote, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for connection in (writer, upstream):
            if connection:
                connection.close()
                try:
                    await connection.wait_closed()
                except OSError:
                    pass


async def main():
    server = await asyncio.start_server(relay, "0.0.0.0", 8501)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
