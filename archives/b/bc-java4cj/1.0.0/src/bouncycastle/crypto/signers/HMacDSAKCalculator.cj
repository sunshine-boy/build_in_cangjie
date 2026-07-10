// HMacDSAKCalculator.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.HMacDSAKCalculator
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class HMacDSAKCalculator {

    public func isDeterministic(): Bool {
    return true
    }

    public func init(n: BigInt, random: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func nextK(): BigInt {
    let t: Array<Int8> = Array<Int8>(BigIntegers.getUnsignedByteLength(n))
    while ()        {
            int tOff = 0) {
        hMac.update(V, 0, V.size)
        hMac.doFinal(V, 0)
        let len: Int64 = min(t.size - tOff, V.size)
        Array::copyOf(V,  len)
        tOff += len
        }

            BigInteger k = bitsToInt(t);

            if (k.sign() > 0 && k.compareTo(n) < 0)
            {                return k
        }

            hMac.update(V, 0, V.size);
            hMac.update((byte)0x00);
            hMac.doFinal(K, 0);

            hMac.init(new KeyParameter(K));
            hMac.update(V, 0, V.size);
            hMac.doFinal(V, 0)
        while (tOff < t.size
    }
    }

    public func initAdditionalInput0(hmac0: HMac) {
    }

    public func initAdditionalInput1(hmac1: HMac) {
    }

    public func bitsToInt(t: Array<Int8>): BigInt {
    let blen: Int64 = t.size * 8
    let qlen: Int64 = n.bitLength()
    let v: BigInt = BigIntegers.fromUnsignedByteArray(t)
    if (blen > qlen)        {
            v = v.shiftRight(blen - qlen) {
    }
    return v
    }

}