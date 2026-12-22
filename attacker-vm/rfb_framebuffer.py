#!/usr/bin/env python3
# rfb_framebuffer.py — auth + init + framebuffer dump; reports whether the
# server's framebuffer is all-black (all zero bytes) or has content.
# Usage: python3 rfb_framebuffer.py <host> <port> <password_file>
import struct
import sys
from rfb_lib import connect, offered_security_types, read_banner, recv_exact, vnc_auth


def main():
    if len(sys.argv) != 4:
        print("Usage: python3 rfb_framebuffer.py <host> <port> <password_file>")
        sys.exit(2)
    host, port = sys.argv[1], int(sys.argv[2])
    with open(sys.argv[3], "rb") as f:
        password = f.read().decode().rstrip("\r\n")

    try:
        with connect(host, port, timeout=10) as s:
            print(f"[{host}:{port}] banner: {read_banner(s)!r}")
            types = offered_security_types(s)
            print(f"[{host}:{port}] security types: {types}")
            if 2 not in types:
                print(f"[{host}:{port}] no VNC-Auth offered; abort")
                return
            _, err = vnc_auth(s, password)
            if err:
                print(f"[{host}:{port}] AUTH FAILED: {err}")
                return
            print(f"[{host}:{port}] auth status: 0 (ok)")

            # ClientInit (shared)
            s.sendall(b"\x01")

            # ServerInit
            w, h = struct.unpack(">HH", recv_exact(s, 4))
            pf = recv_exact(s, 16)
            bpp, depth, bigendian, truecolor = pf[0], pf[1], pf[2], pf[3]
            rmax, gmax, bmax = struct.unpack(">HHH", pf[4:10])
            rshift, gshift, bshift = pf[10], pf[11], pf[12]
            namelen = struct.unpack(">I", recv_exact(s, 4))[0]
            name = recv_exact(s, namelen).decode(errors="replace")
            print(f"[{host}:{port}] framebuffer: {w}x{h} bpp={bpp} depth={depth} "
                  f"bigendian={bigendian} truecolor={truecolor}")
            print(f"[{host}:{port}]   max R={rmax} G={gmax} B={bmax} "
                  f"shift R={rshift} G={gshift} B={bshift}")
            print(f"[{host}:{port}]   desktop name: {name!r}")

            # SetEncodings: Raw only; request full-screen update.
            s.sendall(b"\x02\x00" + struct.pack(">H", 1) + struct.pack(">i", 0))
            s.sendall(b"\x03\x00" + struct.pack(">HHHH", 0, 0, w, h))

            hdr = recv_exact(s, 4)
            numrects = struct.unpack(">H", hdr[2:4])[0]
            print(f"[{host}:{port}] framebuffer update: msgtype={hdr[0]} rects={numrects}")

            bppb = bpp // 8
            total = nz = 0
            samples = []
            for i in range(numrects):
                _, _, rw, rh, enc = struct.unpack(">HHHHi", recv_exact(s, 12))
                rbytes = rw * rh * bppb
                data = recv_exact(s, rbytes)
                total += len(data)
                nz += len(data) - data.count(0)      # bytes.count is C-fast
                if len(samples) < 8 and data:
                    samples.append(data[:bppb].hex())
                print(f"[{host}:{port}]   rect {i}: {rw}x{rh} enc={enc} bytes={rbytes}")

            print(f"[{host}:{port}] total pixel bytes: {total}, non-zero bytes: {nz}")
            for i, px in enumerate(samples):
                print(f"[{host}:{port}]   px[{i}] = {px}")

            if nz == 0:
                print(f"[{host}:{port}] VERDICT: BLACK — framebuffer is all zero bytes")
            else:
                print(f"[{host}:{port}] VERDICT: NOT black — {nz} non-zero bytes present")
    except Exception as e:
        print(f"[{host}:{port}] ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
