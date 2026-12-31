"""Fixed-destination dashboard relay; no route to the vulnerable target or control API."""
import asyncio


async def relay(reader, writer, portal=False):
    upstream = None
    tasks = []
    try:
        port = writer.get_extra_info("sockname")[1]
        if portal:
            connect = asyncio.open_connection("127.0.0.1", 8767, local_addr=("127.0.0.7", 0))
        else:
            connect = asyncio.open_connection("lab", port)
        remote, upstream = await asyncio.wait_for(connect, 5)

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


async def serve(port, portal=False):
    from functools import partial
    server = await asyncio.start_server(partial(relay, portal=portal), "0.0.0.0", port)
    async with server:
        await server.serve_forever()


async def main():
    await asyncio.gather(serve(8501), serve(8502))


if __name__ == "__main__":
    asyncio.run(main())
