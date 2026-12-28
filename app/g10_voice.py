"""G10S (620A:0407) BLE ATV Voice direct input for DoubaoVoice.

Protocol and decoder ported from the open-source 10RemoteHub (MIT):
  - v1/crates/codec-adpcm/src/lib.rs (IMA-ADPCM 16 kHz, high nibble first)
  - v1/crates/core/src/protocols.rs (ATV Voice over AB5E0001 GATT)
  - v1/crates/hal-windows/src/ble_voice.rs (WinRT GATT link)

WinRT GATT async callbacks require a main-thread asyncio loop, so the same
DoubaoVoice.exe spawns itself with `--g10-bridge <port>` as a hidden child
process. The child opens the non-HID ATV Voice GATT service in user mode
(no administrator rights, no driver, no 10RemoteHub, no VB-Cable) and streams
decoded 16 kHz PCM back over a local loopback socket.
"""

import asyncio
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
import warnings

INDEX_TABLE = (-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8)
STEP_TABLE = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37,
    41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173,
    190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658,
    724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894,
    6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289,
    16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
)

SVC_UUID = uuid.UUID("ab5e0001-5a21-4f05-bc7d-af01f617b664")
TX_UUID = uuid.UUID("ab5e0002-5a21-4f05-bc7d-af01f617b664")
AUDIO_UUID = uuid.UUID("ab5e0003-5a21-4f05-bc7d-af01f617b664")
CTL_UUID = uuid.UUID("ab5e0004-5a21-4f05-bc7d-af01f617b664")

CTL_AUDIO_STOP = 0x00
CTL_AUDIO_START = 0x04
CTL_AUDIO_SYNC = 0x0A
TX_GET_CAPS = bytes([0x0A, 0x01, 0x00, 0x00, 0x03, 0x03])
DEFAULT_ADDRESS = 0x17B017EC0BD8
DEFAULT_GAIN_DB = 0.0
_DEBUG = os.environ.get("G10_DEBUG") == "1"


def _dbg(msg):
    if _DEBUG:
        print("g10dbg " + str(msg), flush=True)


class Reverb:
    """轻量多抽头回声/混响（16 kHz int16 PCM），给 G10S 语音加 K 歌回响玩。"""

    def __init__(self, wet=0.45):
        self.wet = max(0.0, min(1.0, float(wet)))
        # 60 / 110 / 170 / 240 / 320 ms @ 16 kHz
        self.taps = ((960, 0.42), (1760, 0.30), (2720, 0.20),
                     (3840, 0.13), (5120, 0.08))
        self.buf = [0] * 6144
        self.pos = 0
        self.lp = 0.0

    def process(self, pcm):
        n = len(pcm) // 2
        if not n:
            return b""
        src = struct.unpack("<%dh" % n, pcm[:n * 2])
        out = bytearray(n * 2)
        buf = self.buf
        size = len(buf)
        pos = self.pos
        lp = self.lp
        wet = self.wet
        dry_gain = 1.0 - 0.35 * wet
        taps = self.taps
        for i, s in enumerate(src):
            acc = 0.0
            for d, g in taps:
                acc += buf[(pos - d) % size] * g
            acc = lp * 0.35 + acc * 0.65  # 一阶低通让尾音柔和
            lp = acc
            v = s * dry_gain + acc * wet
            if v > 32767:
                v = 32767
            elif v < -32768:
                v = -32768
            iv = int(v)
            out[i * 2] = iv & 0xFF
            out[i * 2 + 1] = (iv >> 8) & 0xFF
            buf[pos % size] = s
            pos += 1
        self.pos = pos % size
        self.lp = lp
        return bytes(out)

    def tail(self, seconds=0.9):
        """松开语音键后继续吐出混响尾音。"""
        return self.process(b"\x00\x00" * int(16000 * seconds))


def _parent_alive(pid):
    """Windows 下父进程退出后不会自动 reparent，用 SYNCHRONIZE 句柄检测。"""
    if not pid or sys.platform != "win32":
        return True
    import ctypes
    k = ctypes.windll.kernel32
    k.OpenProcess.restype = ctypes.c_void_p
    k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k.OpenProcess(0x00100000, False, int(pid))  # SYNCHRONIZE
    if not h:
        return False
    try:
        return k.WaitForSingleObject(h, 0) != 0  # WAIT_OBJECT_0 -> 已退出
    finally:
        k.CloseHandle(h)


class ImaAdpcmDecoder:
    """Headerless IMA-ADPCM state, 16 kHz high-nibble-first (G10S)."""

    def __init__(self, gain_db=DEFAULT_GAIN_DB):
        self.gain_scale = 10.0 ** (max(-12.0, min(30.0, float(gain_db))) / 20.0)
        self.reset()

    def reset(self):
        self.pred = 0
        self.step_index = 0

    def decode(self, payload):
        pred = self.pred
        idx = self.step_index
        scale = self.gain_scale
        out = bytearray(len(payload) * 4)
        pos = 0
        for byte in payload:
            for code in ((byte >> 4) & 0x0F, byte & 0x0F):
                step = STEP_TABLE[idx]
                diff = step >> 3
                if code & 1:
                    diff += step >> 2
                if code & 2:
                    diff += step >> 1
                if code & 4:
                    diff += step
                if code & 8:
                    pred -= diff
                else:
                    pred += diff
                if pred > 32767:
                    pred = 32767
                elif pred < -32768:
                    pred = -32768
                idx += INDEX_TABLE[code]
                if idx < 0:
                    idx = 0
                elif idx > 88:
                    idx = 88
                val = int(pred * scale)
                if val > 32767:
                    val = 32767
                elif val < -32768:
                    val = -32768
                out[pos] = val & 0xFF
                out[pos + 1] = (val >> 8) & 0xFF
                pos += 2
        self.pred = pred
        self.step_index = idx
        return bytes(out)


def _frame(tag, payload=b""):
    return tag + struct.pack(">I", len(payload)) + payload


def _send_frame(sock, tag, payload=b""):
    try:
        sock.sendall(_frame(tag, payload))
        return True
    except OSError:
        return False


def _read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            return None
        buf += part
    return bytes(buf)


# ---------------------------------------------------------------------------
# Child process: --g10-bridge <port> [address]
# ---------------------------------------------------------------------------

def run_bridge(port, address=DEFAULT_ADDRESS, gain_db=DEFAULT_GAIN_DB, parent_pid=None):
    sock = socket.create_connection(("127.0.0.1", int(port)), timeout=5)
    sock.settimeout(None)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            asyncio.run(_bridge_loop(sock, address, gain_db, parent_pid))
    finally:
        try:
            sock.close()
        except OSError:
            pass


async def _bridge_loop(sock, address, gain_db=DEFAULT_GAIN_DB, parent_pid=None):
    import winrt.windows.devices.bluetooth as bt
    import winrt.windows.devices.bluetooth.genericattributeprofile as gatt
    from winrt.windows.storage.streams import DataReader

    decoder = ImaAdpcmDecoder(gain_db)
    stream_id = 0
    active = False
    tx = None
    audio_packets = 0
    sat_packets = 0
    close_sent = False

    def read_bytes(buf):
        r = DataReader.from_buffer(buf)
        out = bytearray(r.unconsumed_buffer_length)
        r.read_bytes(out)
        return bytes(out)

    async def write_tx(data):
        if tx is None:
            return
        try:
            from winrt.windows.storage.streams import DataWriter
            w = DataWriter()
            w.write_bytes(bytes(data))
            await tx.write_value_with_option_async(
                w.detach_buffer(), gatt.GattWriteOption.WRITE_WITHOUT_RESPONSE)
        except Exception as e:
            _send_frame(sock, b"L", ("tx write: %r" % (e,)).encode("utf-8"))

    def queue_write(data):
        asyncio.get_running_loop().create_task(write_tx(data))

    while True:
        dev = None
        consumer = None
        tok_a = tok_c = None
        try:
            _dbg("import winrt ok")
            dev = await bt.BluetoothLEDevice.from_bluetooth_address_async(address)
            _dbg("device ok")
            res = await dev.get_gatt_services_for_uuid_with_cache_mode_async(
                SVC_UUID, bt.BluetoothCacheMode.UNCACHED)
            _dbg("services status=%s size=%s" % (res.status, res.services.size))
            if res.status != gatt.GattCommunicationStatus.SUCCESS or res.services.size == 0:
                raise RuntimeError("ATV Voice service missing")
            svc = res.services.get_at(0)
            chars = await svc.get_characteristics_async()
            _dbg("chars ok")
            lookup = {chars.characteristics.get_at(i).uuid: chars.characteristics.get_at(i)
                      for i in range(chars.characteristics.size)}
            tx, aud, ctl = lookup.get(TX_UUID), lookup.get(AUDIO_UUID), lookup.get(CTL_UUID)
            if not (tx and aud and ctl):
                raise RuntimeError("ATV Voice characteristics missing")

            # WinRT 通知回调只入队，由单个 asyncio 任务按序解码：
            # 避免回调并发改写 ADPCM 状态或在回调里阻塞 I/O 导致丢包。
            loop = asyncio.get_running_loop()
            rx_q = asyncio.Queue()

            def _enqueue(kind, args):
                try:
                    data = read_bytes(args.characteristic_value)
                except Exception:
                    return
                if data:
                    loop.call_soon_threadsafe(rx_q.put_nowait, (kind, data))

            def on_ctl(sender, args):
                _enqueue("C", args)

            def on_audio(sender, args):
                _enqueue("A", args)

            async def consume():
                nonlocal stream_id, active, audio_packets, sat_packets, close_sent
                while True:
                    kind, data = await rx_q.get()
                    if kind == "C":
                        op = data[0]
                        if op == CTL_AUDIO_START and len(data) >= 4:
                            stream_id = data[3]
                            active = True
                            sat_packets = 0
                            close_sent = False
                            decoder.reset()
                            if not _send_frame(sock, b"S"):
                                return
                            _send_frame(sock, b"L",
                                        ("start %02X codec=%02X" % (data[3], data[2])).encode())
                        elif op == CTL_AUDIO_STOP:
                            if not active:
                                continue  # 遥控器会对 MIC_CLOSE 再回 STOP，忽略重复通知
                            active = False
                            _send_frame(sock, b"E")
                            _send_frame(sock, b"L", ("stop %02X" % stream_id).encode())
                            if not close_sent:
                                close_sent = True
                                queue_write(bytes([0x0D, stream_id]))
                        elif op == CTL_AUDIO_SYNC and len(data) >= 7:
                            # 10RemoteHub: i16::from_be_bytes([data[4], data[5]]) —— 有符号
                            pred = (data[4] << 8) | data[5]
                            if pred >= 0x8000:
                                pred -= 0x10000
                            decoder.pred = pred
                            decoder.step_index = min(data[6], 88)
                            _send_frame(sock, b"L",
                                        ("audio sync pred=%d idx=%d" % (pred, decoder.step_index)).encode())
                        continue
                    if not active:
                        continue
                    audio_packets += 1
                    pcm = decoder.decode(data)
                    samples = struct.unpack("<%dh" % (len(pcm) // 2), pcm)
                    clip = sum(1 for v in samples if abs(v) >= 32760)
                    if audio_packets % 128 == 0:
                        _send_frame(sock, b"L",
                                    ("adpcm n=%d pred=%d idx=%d clip=%d/%d"
                                     % (audio_packets, decoder.pred, decoder.step_index,
                                        clip, len(samples))).encode())
                    # 丢包/状态错乱会让 ADPCM 发散成满幅方波，连续大半削波时复位
                    if clip > len(samples) // 2:
                        sat_packets += 1
                    else:
                        sat_packets = 0
                    if sat_packets >= 16:
                        decoder.reset()
                        sat_packets = 0
                        _send_frame(sock, b"L", b"adpcm resync after saturation")
                    _send_frame(sock, b"P", pcm)

            consumer = asyncio.create_task(consume())
            tok_a = aud.add_value_changed(on_audio)
            tok_c = ctl.add_value_changed(on_ctl)
            _dbg("handlers added")
            for c in (aud, ctl):
                st = await c.write_client_characteristic_configuration_descriptor_async(
                    gatt.GattClientCharacteristicConfigurationDescriptorValue.NOTIFY)
                _dbg("notify %s" % st)
                if st != gatt.GattCommunicationStatus.SUCCESS:
                    raise RuntimeError("subscribe failed")
            await write_tx(TX_GET_CAPS)
            _dbg("caps written")
            if not _send_frame(sock, b"R"):
                return
            while True:
                await asyncio.sleep(0.5)
                if parent_pid and not _parent_alive(parent_pid):
                    _dbg("parent exited, shutting down")
                    return
                if dev.connection_status != bt.BluetoothConnectionStatus.CONNECTED:
                    raise RuntimeError("G10 disconnected")
        except Exception as e:
            if not _send_frame(sock, b"L", ("link: %r" % (e,)).encode("utf-8")):
                return
            active = False
            if consumer is not None:
                consumer.cancel()
            try:
                if tok_a is not None:
                    aud.remove_value_changed(tok_a)
                if tok_c is not None:
                    ctl.remove_value_changed(tok_c)
            except Exception:
                pass
            try:
                if dev is not None:
                    dev.close()
            except Exception:
                pass
            await asyncio.sleep(1.5)


# ---------------------------------------------------------------------------
# Parent side: spawn hidden bridge child and receive PCM / key events
# ---------------------------------------------------------------------------

class G10BridgeClient:
    def __init__(self, on_pcm, on_start=None, on_stop=None, log=None,
                 address=None, gain_db=DEFAULT_GAIN_DB):
        self.on_pcm = on_pcm
        self.on_start = on_start
        self.on_stop = on_stop
        self.log = log or (lambda s: None)
        self.gain_db = gain_db
        self.address = str(address) if address is not None else "%d" % DEFAULT_ADDRESS
        self.stop_evt = threading.Event()
        self.ready = threading.Event()
        self.proc = None
        self.srv = None
        self.port = 0
        self.threads = []
        self.active = False

    def start(self):
        if self.proc and self.proc.poll() is None:
            return
        self.stop_evt.clear()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.srv.settimeout(0.5)
        t = threading.Thread(target=self._serve, name="g10-bridge", daemon=True)
        t.start()
        self.threads.append(t)
        self._spawn()

    def _spawn(self):
        cmd = [sys.executable, "--g10-bridge", str(self.port),
               str(self.address), str(self.gain_db), str(os.getpid())]
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = (getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                                       | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200))
        try:
            self.proc = subprocess.Popen(cmd, **kwargs)
        except Exception as e:
            self.log("g10 bridge spawn error: %r" % (e,))
            self.proc = None

    @staticmethod
    def _kill_proc(proc):
        if proc is None:
            return
        # onefile exe 的 bootloader 会再派生真正的子进程，只 terminate 父进程会留下孤儿
        if sys.platform == "win32" and proc.pid:
            try:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5)
                return
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def stop(self):
        self.stop_evt.set()
        self.ready.clear()
        self.active = False
        proc = self.proc
        self.proc = None
        self._kill_proc(proc)
        try:
            if self.srv:
                self.srv.close()
        except OSError:
            pass
        self.srv = None

    def is_ready(self):
        return self.ready.is_set()

    def _serve(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                if (self.proc is None or self.proc.poll() is not None) and not self.stop_evt.is_set():
                    self.ready.clear()
                    self._spawn()
                continue
            except OSError:
                break
            with conn:
                self._read_loop(conn)
            self.ready.clear()
            self.active = False
            if not self.stop_evt.is_set():
                time.sleep(1.0)
                if self.proc is None or self.proc.poll() is not None:
                    self._spawn()

    def _read_loop(self, conn):
        conn.settimeout(0.5)
        while not self.stop_evt.is_set():
            try:
                head = _read_exact(conn, 5)
            except socket.timeout:
                continue
            except OSError:
                break
            if not head:
                break
            tag, n = head[:1], struct.unpack(">I", head[1:])[0]
            if n > 1 << 20:
                break
            payload = _read_exact(conn, n) if n else b""
            if payload is None:
                break
            if tag == b"R":
                self.ready.set()
                self.log("g10 voice ready")
            elif tag == b"S":
                self.active = True
                if self.on_start:
                    self.on_start()
            elif tag == b"E":
                self.active = False
                if self.on_stop:
                    self.on_stop()
            elif tag == b"P":
                if payload:
                    self.on_pcm(payload)
            elif tag == b"L":
                self.log("g10: " + payload.decode("utf-8", "replace"))
