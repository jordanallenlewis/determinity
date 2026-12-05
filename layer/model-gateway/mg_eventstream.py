#!/usr/bin/env python3
"""mg_eventstream: the AWS event stream framing (application/vnd.amazon.eventstream), standard library only.

The model gateway passes Bedrock's streamed answer to the agent byte for byte; it decodes a copy only to read the
token usage. --mock-upstream uses encode() to answer like Bedrock.

One message: total length (uint32 BE), headers length (uint32 BE), CRC32 of those 8 bytes, headers, payload, CRC32
of everything before it. A header: name length (uint8), name, value type (uint8), value. Only the string type (7) is
written; the decoder reads every type AWS defines.
"""
import base64
import json
import struct
import zlib

PRELUDE = 12
MAX_MESSAGE = 16 * 1024 * 1024


class EventStreamError(ValueError):
    pass


def _crc(data, start=0):
    return zlib.crc32(data, start) & 0xFFFFFFFF


def encode_headers(headers):
    out = b""
    for name, value in headers.items():
        n, v = name.encode("utf-8"), str(value).encode("utf-8")
        out += struct.pack(">B", len(n)) + n + b"\x07" + struct.pack(">H", len(v)) + v
    return out


def encode(headers, payload):
    """One event stream message from a dict of string headers and a bytes payload."""
    h = encode_headers(headers)
    total = PRELUDE + len(h) + len(payload) + 4
    prelude = struct.pack(">II", total, len(h))
    prelude += struct.pack(">I", _crc(prelude))
    body = prelude + h + payload
    return body + struct.pack(">I", _crc(body))


def decode_headers(data):
    out, i = {}, 0
    while i < len(data):
        n = data[i]
        name = data[i + 1:i + 1 + n].decode("utf-8")
        i += 1 + n
        t = data[i]
        i += 1
        if t in (0, 1):                      # bool true / false
            value = t == 0
        elif t == 2:
            value, i = data[i], i + 1
        elif t == 3:
            value, i = struct.unpack(">h", data[i:i + 2])[0], i + 2
        elif t == 4:
            value, i = struct.unpack(">i", data[i:i + 4])[0], i + 4
        elif t in (5, 8):                    # int64, timestamp
            value, i = struct.unpack(">q", data[i:i + 8])[0], i + 8
        elif t in (6, 7):                    # bytes, string
            ln = struct.unpack(">H", data[i:i + 2])[0]
            raw = data[i + 2:i + 2 + ln]
            value, i = (raw.decode("utf-8") if t == 7 else raw), i + 2 + ln
        elif t == 9:                         # uuid
            value, i = data[i:i + 16].hex(), i + 16
        else:
            raise EventStreamError("unknown header value type %d" % t)
        out[name] = value
    return out


class Decoder:
    """Incremental decoder: feed() any slice of the stream, get back the complete messages as (headers, payload)."""

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= PRELUDE:
            total, hlen, pcrc = struct.unpack(">III", self.buf[:PRELUDE])
            if _crc(self.buf[:8]) != pcrc:
                raise EventStreamError("prelude CRC mismatch")
            if total < PRELUDE + 4 or total > MAX_MESSAGE or hlen > total - PRELUDE - 4:
                raise EventStreamError("bad message length")
            if len(self.buf) < total:
                break
            msg, self.buf = self.buf[:total], self.buf[total:]
            if _crc(msg[:-4]) != struct.unpack(">I", msg[-4:])[0]:
                raise EventStreamError("message CRC mismatch")
            out.append((decode_headers(msg[PRELUDE:PRELUDE + hlen]), msg[PRELUDE + hlen:-4]))
        return out

    def pending(self):
        return len(self.buf)


def bedrock_chunk(event):
    """A Bedrock InvokeModelWithResponseStream "chunk" message carrying one Anthropic stream event."""
    payload = json.dumps({"bytes": base64.b64encode(json.dumps(event, separators=(",", ":")).encode()).decode(),
                          "p": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0"[:max(1, 24 - len(event.get("type", "")))]},
                         separators=(",", ":")).encode()
    return encode({":event-type": "chunk", ":content-type": "application/json", ":message-type": "event"}, payload)


def bedrock_exception(kind, message):
    """A Bedrock stream exception message (for example kind "throttlingException")."""
    return encode({":exception-type": kind, ":content-type": "application/json", ":message-type": "exception"},
                  json.dumps({"message": message}).encode())


def chunk_event(headers, payload):
    """The Anthropic event inside a chunk message, or None for anything else (or a payload it cannot read)."""
    if headers.get(":message-type") != "event" or headers.get(":event-type") != "chunk":
        return None
    try:
        return json.loads(base64.b64decode(json.loads(payload.decode("utf-8"))["bytes"]))
    except (ValueError, KeyError, TypeError):
        return None
