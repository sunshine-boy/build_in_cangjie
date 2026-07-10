// HC128Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.HC128Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class HC128Engine {

    static public func f1(x: Int64): Int64 {
    return rotateRight(x, 7) ^ rotateRight(x, 18)            ^ (x >>> 3)
    }

    static public func f2(x: Int64): Int64 {
    return rotateRight(x, 17) ^ rotateRight(x, 19)            ^ (x >>> 10)
    }

    public func g1(x: Int64, y: Int64, z: Int64): Int64 {
    return (rotateRight(x, 10) ^ rotateRight(z, 23))            + rotateRight(y, 8)
    }

    public func g2(x: Int64, y: Int64, z: Int64): Int64 {
    return (rotateLeft(x, 10) ^ rotateLeft(z, 23)) + rotateLeft(y, 8)
    }

    static public func rotateLeft(x: Int64, bits: Int64): Int64 {
    return (x << bits) | (x >>> -bits)
    }

    static public func rotateRight(x: Int64, bits: Int64): Int64 {
    return (x >>> bits) | (x << -bits)
    }

    public func h1(x: Int64): Int64 {
    return q[x & 0xFF] + q[((x >> 16) & 0xFF) + 256]
    }

    public func h2(x: Int64): Int64 {
    return p[x & 0xFF] + p[((x >> 16) & 0xFF) + 256]
    }

    static public func mod1024(x: Int64): Int64 {
    return x & 0x3FF
    }

    static public func mod512(x: Int64): Int64 {
    return x & 0x1FF
    }

    static public func dim(x: Int64, y: Int64): Int64 {
    return mod512(x - y)
    }

    public func step(): Int64 {
    let j: Int64 = mod512(cnt)
    var ret: Int64
    if (cnt < 512)        {
            p[j] += g1(p[dim(j, 3)], p[dim(j, 10)], p[dim(j, 511)]);
            ret = h1(p[dim(j, 12)]) {
        ^ p[j]
    }
    else        {
            q[j] += g2(q[dim(j, 3)], q[dim(j, 10)], q[dim(j, 511)]);
            ret = h2(q[dim(j, 12)]) ^ q[j];
        }
    cnt = mod1024(cnt + 1)
    return ret
    }

    public func init() {
    if (key.size != 16)        {
            throw new java.lang.IllegalArgumentException(
                "The key must be 128 bits long") {
    }
    if (iv.size != 16)        {
            throw new java.lang.IllegalArgumentException(
                "The IV must be 128 bits long") {
    }
    idx = 0
    cnt = 0
    let w: Array<Int64> = Array<Int64>(1280)
    for (i in 0..16) {
        w[i >> 2] |= (key[i] & 0xff) << (8 * (i & 0x3))
    }
    Array::copyOf(w,  4)
    for (i in 0..iv.size && i < 16) {
        w[(i >> 2) + 8] |= (iv[i] & 0xff) << (8 * (i & 0x3))
    }
    Array::copyOf(w,  4)
    for (i in 0..1280) {
        w[i] = f2(w[i - 2]) + w[i - 7] + f1(w[i - 15]) + w[i - 16] + i
    }
    Array::copyOf(w,  512)
    Array::copyOf(w,  512)
    for (i in 0..512) {
        p[i] = step()
    }
    for (i in 0..512) {
        q[i] = step()
    }
    cnt = 0
    }

    public func getAlgorithmName(): String {
    return "HC-128"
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

}