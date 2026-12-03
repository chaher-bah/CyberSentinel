"""Own the lab services and their cleanup lifecycle."""
import socket
import threading
import time
from werkzeug.serving import make_server
from .engine import Engine
from .sensor import Sensor
from .target import create_target
from .scenarios import SCAN_PORTS


class Runtime:
    def __init__(self,output):
        self.engine=Engine(output);self.sensor=Sensor(self.engine)
        self.server=None;self.sockets=[];self.threads=[];self.stop=threading.Event()

    def start(self):
        try:
            self.sensor.start()
            self.server=make_server("127.0.0.1",8765,create_target(self.engine),threaded=True)
            thread=threading.Thread(target=self.server.serve_forever,daemon=True);thread.start();self.threads.append(thread)
            for port in SCAN_PORTS:
                sock=socket.socket();sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                sock.bind(("127.0.0.1",port));sock.listen();sock.settimeout(.25);self.sockets.append(sock)
                thread=threading.Thread(target=self.accept,args=(sock,),daemon=True);thread.start();self.threads.append(thread)
            thread=threading.Thread(target=self.expire,daemon=True);thread.start();self.threads.append(thread)
            self.engine.save();return self
        except Exception:self.close();raise

    def accept(self,sock):
        while not self.stop.is_set():
            try:connection,_=sock.accept();connection.close()
            except socket.timeout:continue
            except OSError:return

    def expire(self):
        while not self.stop.wait(1):
            self.engine.expire()

    def close(self):
        self.stop.set()
        try:self.engine.clear_blocks()
        finally:
            if self.server:self.server.shutdown();self.server.server_close()
            for sock in self.sockets:sock.close()
            self.sensor.close()
            for thread in self.threads:thread.join(timeout=2)
