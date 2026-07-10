// Tables8kKGCMMultiplier_256.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.Tables8kKGCMMultiplier_256
// 模块: bouncycastle::crypto::modes::kgcm

class Tables8kKGCMMultiplier_256 {

    public func init(H: Array<Int64>) {
    if (T == null) {
        T = new long[256][KGCMUtil_256.SIZE]
    }
    else if (KGCMUtil_256.equal(H, T[1]))        {
            return;
        }
    // T[0] = 0
    // T[1] = H
    T[0] = 0 T[1] = H        KGCMUtil_256.copy(H, T[1])
    for (n in 0..256) {
        // T[2.n] = x.T[n]
        KGCMUtil_256.multiplyX(T[n >> 1], T[n])
        // T[2.n + 1] = T[2.n] + T[1]
        T[2.n] + T[1]            KGCMUtil_256.append(T[n], T[1], T[n + 1])
    }
    }

    public func multiplyH(z: Array<Int64>) {
    let r: Array<Int64> = Array<Int64>(KGCMUtil_256.SIZE)
    KGCMUtil_256.copy(T[(int)(z[KGCMUtil_256.SIZE - 1] >>> 56) & 0xFF], r)
    var i = (KGCMUtil_256.SIZE << 3) - 2
    while (i >= 0) {
        KGCMUtil_256.multiplyX8(r, r)
        KGCMUtil_256.append(T[(int)(z[i >>> 3] >>> ((i & 7) << 3)) & 0xFF], r, r)
        --i
    }
    KGCMUtil_256.copy(r, z)
    }

}