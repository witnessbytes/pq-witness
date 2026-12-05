"""Write vectors.txt: 64 SLH-DSA-SHA2-128s signatures under distinct keys and messages.

Message i is SHA-256(b"pq-witness slh-dsa-multi msg " || i as 4-byte big-endian).
Keys are fresh liboqs key pairs, so rerunning gives different keys and signatures;
the committed vectors.txt is the input the measurements used (its SHA-256 is recorded).

    cc -O2 gen_vectors.c -I$LIBOQS/include -L$LIBOQS/lib -loqs -o gen_vectors
    python3 make_vectors.py ./gen_vectors > vectors.txt
"""
import hashlib
import subprocess
import sys


def message(i: int) -> bytes:
    return hashlib.sha256(b"pq-witness slh-dsa-multi msg " + i.to_bytes(4, "big")).digest()


if __name__ == "__main__":
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 64
    stdin = "".join(message(i).hex() + "\n" for i in range(n))
    out = subprocess.run([sys.argv[1]], input=stdin, capture_output=True, text=True, check=True).stdout
    print("# SLH-DSA-SHA2-128s (liboqs 0.16.0), one line per signature: pk msg sig (hex)")
    sys.stdout.write(out)
