// QRUOVKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.qruov.QRUOVKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::qruov

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class QRUOVKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.params = ((QRUOVKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let seedLen: Int64 = params.getSeedLen()
    let seedSk: Array<Int8> = Array<Int8>(seedLen)
    let seedPk: Array<Int8> = Array<Int8>(seedLen)
    random.nextBytes(seedSk)
    random.nextBytes(seedPk)
    let engine: QRUOVEngine = QRUOVEngine(params)
    let m: Int64 = params.getM()
    let M: Int64 = params.getBigM()
    let L: Int64 = params.getL()
    byte[][][][] P3 = new byte[m][M][L][M]
    engine.keyGen(seedSk, seedPk, P3)
    // sk = seed_sk || seed_pk
    | seed_pk        byte[] sk = new byte[params.getPrivateKeyBytes()]
    let pb: Array<Int64> = [0L]
    engine.storeSeed(seedSk, sk, pb)
    engine.storeSeed(seedPk, sk, pb)
    // pk = seed_pk || pack(P3)
    pack(P3)        byte[] pk = new byte[params.getPublicKeyBytes()]
    pb[0] = 0L
    engine.storeSeed(seedPk, pk, pb)
    engine.storeP3(P3, pk, pb)
    return new AsymmetricCipherKeyPair(            new QRUOVPublicKeyParameters(params, pk),            new QRUOVPrivateKeyParameters(params, sk))
    }

}