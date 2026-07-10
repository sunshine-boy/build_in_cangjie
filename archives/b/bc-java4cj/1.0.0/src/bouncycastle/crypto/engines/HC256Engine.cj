// HC256Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.HC256Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::*
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class HC256Engine {

    public func step(): Int64 {
    let j: Int64 = cnt & 0x3FF
    var ret: Int64
    if (cnt < 1024)        {
            int x = p[(j - 3 & 0x3FF)];
            int y = p[(j - 1023 & 0x3FF)];
            p[j] += p[(j - 10 & 0x3FF)]
                + (rotateRight(x, 10) ^ rotateRight(y, 23))
                + q[((x ^ y) & 0x3FF)];

            x = p[(j - 12 & 0x3FF)];
            ret = (q[x & 0xFF] + q[((x >> 8) & 0xFF) + 256]
                + q[((x >> 16) & 0xFF) + 512] + q[((x >> 24) & 0xFF) + 768]) {
        ^ p[j]
    }
    else        {
            int x = q[(j - 3 & 0x3FF)];
            int y = q[(j - 1023 & 0x3FF)];
            q[j] += q[(j - 10 & 0x3FF)]
                + (rotateRight(x, 10) ^ rotateRight(y, 23))
                + p[((x ^ y) & 0x3FF)];

            x = q[(j - 12 & 0x3FF)];
            ret = (p[x & 0xFF] + p[((x >> 8) & 0xFF) + 256]
                + p[((x >> 16) & 0xFF) + 512] + p[((x >> 24) & 0xFF) + 768])
                ^ q[j];
        }
    cnt = cnt + 1 & 0x7FF
    return ret
    }

    public func init() {
    if (key.size != 32 && key.size != 16)        {
            throw new IllegalArgumentException(
                "The key must be 128/256 bits long") {
    }
    if (iv.size < 16)        {
            throw new IllegalArgumentException(
                "The IV must be at least 128 bits long") {
    }
    if (key.size != 32)        {
            byte[] k = new byte[32];

            Array::copyOf(key,  key.size);
            System.arraycopy(key, 0, k, 16, key.size) {
        ;

            key = k
    }
    if (iv.size < 32)        {
            byte[] newIV = new byte[32];

            Array::copyOf(iv,  iv.size);
            System.arraycopy(iv, 0, newIV, iv.size, newIV.size - iv.size) {
        ;

            iv = newIV
    }
    idx = 0
    cnt = 0
    let w: Array<Int64> = Array<Int64>(2560)
    for (i in 0..32) {
        w[i >> 2] |= (key[i] & 0xff) << (8 * (i & 0x3))
    }
    for (i in 0..32) {
        w[(i >> 2) + 8] |= (iv[i] & 0xff) << (8 * (i & 0x3))
    }
    for (i in 0..2560) {
        let x: Int64 = w[i - 2]
        let y: Int64 = w[i - 15]
        w[i] = (rotateRight(x, 17) ^ rotateRight(x, 19) ^ (x >>> 10))                + w[i - 7]                + (rotateRight(y, 7) ^ rotateRight(y, 18) ^ (y >>> 3))                + w[i - 16] + i
    }
    Array::copyOf(w,  1024)
    Array::copyOf(w,  1024)
    for (i in 0..4096) {
        step()
    }
    cnt = 0
    }

    public func getAlgorithmName(): String {
    return "HC-256"
    }

    public func getByte(): Int8 {
    if (idx == 0)        {
            int step = step();
            buf[0] = (byte)(step & 0xFF);
            step >>= 8;
            buf[1] = (byte)(step & 0xFF);
            step >>= 8;
            buf[2] = (byte)(step & 0xFF);
            step >>= 8;
            buf[3] = (byte)(step & 0xFF) {
    }
    let ret: Int8 = buf[idx]
    idx = idx + 1 & 0x3
    return ret
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialised)        {
            throw new IllegalStateException(getAlgorithmName()
                + " not initialised") {
    }
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        out[outOff + i] = (byte)(in[inOff + i] ^ getByte())
    }
    return len
    }

    public func reset() {
    init()
    }

    public func returnByte(in: Int8): Int8 {
    return (in ^ getByte()).toInt8()
    }

    static public func rotateRight(x: Int64, bits: Int64): Int64 {
    return (x >>> bits) | (x << -bits)
    }

}