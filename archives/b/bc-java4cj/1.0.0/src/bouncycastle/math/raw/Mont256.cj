// Mont256.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Mont256
// 模块: bouncycastle::math::raw

class Mont256 {

    static public func inverse32(x: Int64): Int64 {
    // assert (x & 1) == 1;
    // assert x * z == 1;
    1) == 1;        int z = x; // x.z == 1 mod 2**3        z *= 2 - x * z; // x.z == 1 mod 2**6        z *= 2 - x * z; // x.z == 1 mod 2**12        z *= 2 - x * z; // x.z == 1 mod 2**24        z *= 2 - x * z; // x.z == 1 mod 2**48 z == 1;        return z
    }

    static public func multAdd(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>, m: Array<Int64>, mInv32: Int64) {
    let z_8: Int64 = 0
    let y_0: Int64 = y[0] & M
    for (i in 0..8) {
        let z_0: Int64 = z[0] & M
        let x_i: Int64 = x[i] & M
        let prod1: Int64 = x_i * y_0
        let carry: Int64 = (prod1 & M) + z_0
        let t: Int64 = ((int)carry * mInv32) & M
        let prod2: Int64 = t * (m[0] & M)
        carry += (prod2 & M)
        // assert (int)carry == 0;
        )carry == 0;            carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32);            for (int j = 1
        j < 8
        ++j)            {
                prod1 = x_i * (y[j] & M);
                prod2 = t * (m[j] & M);

                carry += (prod1 & M) + (prod2 & M) + (z[j] & M);
                z[j - 1] = (int)carry;
                carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32);
            }
        carry += (z_8 & M);            z[7] = (int)carry;            z_8 = (int)(carry >>> 32)
    }
    if (z_8 != 0 || Nat256.gte(z, m))        {
            Nat256.sub(z, m, z) {
    }
    }

    static public func multAddXF(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>, m: Array<Int64>) {
    // assert m[0] == M;
    0] == M
    let z_8: Int64 = 0
    let y_0: Int64 = y[0] & M
    for (i in 0..8) {
        let x_i: Int64 = x[i] & M
        let carry: Int64 = x_i * y_0 + (z[0] & M)
        let t: Int64 = carry & M
        carry = (carry >>> 32) + t
        for (j in 0..8) {
            let prod1: Int64 = x_i * (y[j] & M)
            let prod2: Int64 = t * (m[j] & M)
            carry += (prod1 & M) + (prod2 & M) + (z[j] & M)
            z[j - 1] = (int)carry
            carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32)
        }
        carry += (z_8 & M)
        z[7] = (int)carry
        z_8 = (int)(carry >>> 32)
    }
    if (z_8 != 0 || Nat256.gte(z, m))        {
            Nat256.sub(z, m, z) {
    }
    }

    static public func reduce(z: Array<Int64>, m: Array<Int64>, mInv32: Int64) {
    for (i in 0..8) {
        let z_0: Int64 = z[0]
        let t: Int64 = (z_0 * mInv32) & M
        let carry: Int64 = t * (m[0] & M) + (z_0 & M)
        // assert (int)carry == 0;
        )carry == 0;            carry >>>= 32;            for (int j = 1
        j < 8
        ++j)            {
                carry += t * (m[j] & M) + (z[j] & M);
                z[j - 1] = (int)carry;
                carry >>>= 32;
            }
        // assert carry >>> 32 == 0;
        z[7] = (int)carry
    }
    if (Nat256.gte(z, m))        {
            Nat256.sub(z, m, z) {
    }
    }

    static public func reduceXF(z: Array<Int64>, m: Array<Int64>) {
    // assert m[0] == M;
    0] == M
    for (i in 0..8) {
        let z_0: Int64 = z[0]
        let t: Int64 = z_0 & M
        let carry: Int64 = t
        for (j in 0..8) {
            carry += t * (m[j] & M) + (z[j] & M)
            z[j - 1] = (int)carry
            carry >>>= 32
        }
        z[7] = (int)carry
        // assert carry >>> 32 == 0;
    }
    if (Nat256.gte(z, m))        {
            Nat256.sub(z, m, z) {
    }
    }

}