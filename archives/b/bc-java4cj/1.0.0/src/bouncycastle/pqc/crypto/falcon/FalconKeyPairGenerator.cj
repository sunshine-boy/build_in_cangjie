// FalconKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class FalconKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.params = (FalconKeyGenerationParameters)param
    let random: SecureRandom = param.getRandom()
    let logn: Int64 = ((FalconKeyGenerationParameters)param).getParameters().getLogN()
    let noncelen: Int64 = ((FalconKeyGenerationParameters)param).getParameters().getNonceLength()
    this.nist = new FalconNIST(logn, noncelen, random)
    let n: Int64 = 1 << logn
    let sk_coeff_size: Int64 = 8
    if (n == 1024) {
        sk_coeff_size = 5
    }
    else if (n == 256 || n == 512)        {
            sk_coeff_size = 6;
        }
    else if (n == 64 || n == 128)        {
            sk_coeff_size = 7;
        }
    this.pk_size = 1 + (14 * n / 8)
    this.sk_size = 1 + (2 * sk_coeff_size * n / 8) + (n)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    byte[] pk, sk
    pk = new byte[pk_size]
    sk = new byte[sk_size]
    byte[][] keyData = nist.crypto_sign_keypair(pk, sk)
    let p: FalconParameters = this.params.getParameters()
    let privk: FalconPrivateKeyParameters = FalconPrivateKeyParameters(p, keyData[1], keyData[2], keyData[3], keyData[0])
    let pubk: FalconPublicKeyParameters = FalconPublicKeyParameters(p, keyData[0])
    return AsymmetricCipherKeyPair(pubk, privk)
    }

}