// Tables4kGCMMultiplier.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.gcm.Tables4kGCMMultiplier
// 模块: bouncycastle::crypto::modes::gcm

use bouncycastle::util::Pack

class Tables4kGCMMultiplier {

    public func init(H: Array<Int8>) {
    if (T == null) {
        T = new long[256][2]
    }
    else if (0 != GCMUtil.areEqual(this.H, H))        {
            return;
        }
    this.H = new byte[GCMUtil.SIZE_BYTES]
    GCMUtil.copy(H, this.H)
    // T[0] = 0
    // T[1] = H.p^7
    T[0] = 0] = H.p^7        GCMUtil.asLongs(this.H, T[1])
    GCMUtil.multiplyP7(T[1], T[1])
    for (n in 0..256) {
        // T[2.n] = T[n].p^-1
        GCMUtil.divideP(T[n >> 1], T[n])
        // T[2.n + 1] = T[2.n] + T[1]
        T[2.n] + T[1]            GCMUtil.xor(T[n], T[1], T[n + 1])
    }
    }

    public func multiplyH(x: Array<Int8>) {
    //        long[] z = new long[2];
    //        GCMUtil.copy(T[x[15] & 0xFF], z);
    //        for (int i = 14; i >= 0; --i)
    //        {
    //            GCMUtil.multiplyP8(z);
    //            GCMUtil.xor(z, T[x[i] & 0xFF]);
    //        }
    //        Pack.longToBigEndian(z, x, 0);
    let t: Array<Int64> = T[x[15] & 0xFF]
    let z0: Int64 = t[0], z1 = t[1]
    var i = 14
    while (i >= 0) {
        t = T[x[i] & 0xFF]
        let c: Int64 = z1 << 56
        z1 = t[1] ^ ((z1 >>> 8) | (z0 << 56))
        z0 = t[0] ^ (z0 >>> 8) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
        --i
    }
    Pack.longToBigEndian(z0, x, 0)
    Pack.longToBigEndian(z1, x, 8)
    }

}