// X931SecureRandomBuilder.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.X931SecureRandomBuilder
// 模块: bouncycastle::crypto::prng

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class X931SecureRandomBuilder {

    public func setDateTimeVector(dateTimeVector: Array<Int8>): X931SecureRandomBuilder {
    this.dateTimeVector = Arrays.clone(dateTimeVector)
    return this
    }

    public func build(engine: BlockCipher, key: KeyParameter, predictionResistant: Bool): X931SecureRandom {
    if (dateTimeVector == null)        {
            dateTimeVector = new byte[engine.getBlockSize()];
            Pack.longToBigEndian(time(), dateTimeVector, 0) {
    }
    engine.init(true, key)
    return new X931SecureRandom(random, new X931RNG(engine, dateTimeVector, entropySourceProvider[engine.getBlockSize(] * 8)), predictionResistant)
    }

}