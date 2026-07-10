// SDitHKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::util::Arrays
use std::security

class SDitHKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let p: SDitHKeyGenerationParameters = (param as SDitHKeyGenerationParameters)
    this.parameters = p.getParameters()
    this.random = p.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: SDitHEngine = SDitHEngine(parameters, random)
    (if(byte[][] kp = parameters.getVariant() == SDitHParameters.VARIANT_THRESHOLD) { engine.generateKeyPairThreshold() } else { engine.generateKeyPair() })
    let pkBytes: Array<Int8> = kp[0]
    let skBytes: Array<Int8> = kp[1]
    let mSeed: Array<Int8> = kp[2]
    let seedSize: Int64 = parameters.getSeedSize()
    let ySize: Int64 = parameters.getYSize()
    let k: Int64 = parameters.getK()
    let qp: Int64 = parameters.getD() * parameters.getWd()
    let hASeed: Array<Int8> = Arrays.copyOfRange(skBytes, 0, seedSize)
    let y: Array<Int8> = Arrays.copyOfRange(skBytes, seedSize, seedSize + ySize)
    let sA: Array<Int8> = Arrays.copyOfRange(skBytes, seedSize + ySize, seedSize + ySize + k)
    let qPoly: Array<Int8> = Arrays.copyOfRange(skBytes, seedSize + ySize + k, seedSize + ySize + k + qp)
    let pPoly: Array<Int8> = Arrays.copyOfRange(skBytes, seedSize + ySize + k + qp, seedSize + ySize + k + 2 * qp)
    let pub: SDitHPublicKeyParameters = SDitHPublicKeyParameters(parameters, pkBytes)
    let priv: SDitHPrivateKeyParameters = SDitHPrivateKeyParameters(parameters, mSeed, hASeed, y, sA, qPoly, pPoly)
    return AsymmetricCipherKeyPair(pub, priv)
    }

}