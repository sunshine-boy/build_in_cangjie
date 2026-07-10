// Tables16kKGCMMultiplier_512.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.Tables16kKGCMMultiplier_512
// 模块: bouncycastle::crypto::modes::kgcm

class Tables16kKGCMMultiplier_512 {

    public func init(H: Array<Int64>) {
    if (T == null) {
        T = new long[256][KGCMUtil_512.SIZE]
    }
    else if (KGCMUtil_512.equal(H, T[1]))        {
            return;
        }
    // T[0] = 0
    // T[1] = H
    T[0] = 0 T[1] = H        KGCMUtil_512.copy(H, T[1])
    for (n in 0..256) {
        // T[2.n] = x.T[n]
        KGCMUtil_512.multiplyX(T[n >> 1], T[n])
        // T[2.n + 1] = T[2.n] + T[1]
        T[2.n] + T[1]            KGCMUtil_512.append(T[n], T[1], T[n + 1])
    }
    }

    public func multiplyH(z: Array<Int64>) {
    let r: Array<Int64> = Array<Int64>(KGCMUtil_512.SIZE)
    KGCMUtil_512.copy(T[(int)(z[KGCMUtil_512.SIZE - 1] >>> 56) & 0xFF], r)
    var i = (KGCMUtil_512.SIZE << 3) - 2
    while (i >= 0) {
        KGCMUtil_512.multiplyX8(r, r)
        KGCMUtil_512.append(T[(int)(z[i >>> 3] >>> ((i & 7) << 3)) & 0xFF], r, r)
        --i
    }
    KGCMUtil_512.copy(r, z)
    }

}