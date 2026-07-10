// RandomDSAKCalculator.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.RandomDSAKCalculator
// 模块: bouncycastle::crypto::signers

use bouncycastle::util::BigIntegers
use std::math
use std::security

class RandomDSAKCalculator {

    public func isDeterministic(): Bool {
    return false
    }

    public func init(n: BigInt, random: SecureRandom) {
    this.q = n
    this.random = random
    }

    public func nextK(): BigInt {
    let qBitLength: Int64 = q.bitLength()
    var k: BigInt
    while (true) {
        k = BigIntegers.createRandomBigInteger(qBitLength, random)
        if (!(k == ZERO || k.compareTo(q) >= 0)) {
            break
        }
    }
    return k
    }

}