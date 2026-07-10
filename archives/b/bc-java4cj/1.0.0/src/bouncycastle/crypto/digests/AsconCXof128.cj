// AsconCXof128.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconCXof128
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::DataLengthException
use bouncycastle::util::Pack

class AsconCXof128 {

    public func pad(i: Int64): Int64 {
    return 0x01L << (i << 3)
    }

    public func loadBytes(bytes: Array<final byte>, inOff: Int64): Int64 {
    return Pack.littleEndianToLong(bytes, inOff)
    }

    public func setBytes(w: Int64, bytes: Array<Int8>, inOff: Int64) {
    Pack.longToLittleEndian(w, bytes, inOff)
    }

    public func reset() {
    super.reset()
    // initialize
    ialize */        p[z0] = z1, z2, z3, z4
    }

    public func initState(z: Array<Int8>, zOff: Int64, zLen: Int64) {
    if (zLen == 0)        {
            p.set(0x500cccc894e3c9e8L, 0x5bed06f28f71248dL, 0x3b03a0f930afd512L, 0x112ef093aa5c698bL, 0x00c8356340a347f0L) {
    }
    else        {
            p[0x675527c2a0e8de03L] = 0x43d12d7dc0377bbcL, 0xe9901dec426e81b5L, 0x2ab14907720780b6L, 0x8f3f1d02d432bc46L;
            p.x0 ^= ((long)zLen) << 3;
            p.p(12);
            update(z, zOff, zLen);
            padAndAbsorb();
        }
    super.reset()
    }

}