// SNTRUPrimeKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::util::Arrays

class SNTRUPrimeKeyPairGenerator {

    public func getParams(): SNTRUPrimeKeyGenerationParameters {
    return params
    }

    public func init(param: KeyGenerationParameters) {
    this.params = (SNTRUPrimeKeyGenerationParameters) param
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let p: Int64 = params.getSntrupParams().getP()
    let q: Int64 = params.getSntrupParams().getQ()
    let w: Int64 = params.getSntrupParams().getW()
    // * Generate Random Small Polynomial g from R/3 until it is invertible in R/3
         * Generate Inverse of Random Small Polynomial (1/g) in R/3
    // byte[] g = new byte[p];
    let ginv: Array<Int8> = Array<Int8>(p)
    do Utils.getRandomSmallPolynomial(params.getRandom(), g)
    while (!Utils.isInvertiblePolynomialInR3(g, ginv, p)) {
    }
    // * Generate Random Short Polynomial from R/3 with weight w
         * Generate Inverse of Random Short Polynomial (1/3f) in R/q
    // byte[] f = new byte[p];
    Utils.getRandomShortPolynomial(params.getRandom(), f, p, w)
    let finv3: Array<Int16> = Array<Int16>(p)
    Utils.getOneThirdInverseInRQ(finv3, f, p, q)
    // * Compute h = g/3f in R/q
    // short[] h = new short[p];
    Utils.multiplicationInRQ(h, finv3, g, p, q)
    // * Public Key = Encode(h)
    // byte[] pk = new byte[params.getSntrupParams().getPublicKeyBytes()];
    Utils.getEncodedPolynomial(pk, h, p, q)
    let publicKey: SNTRUPrimePublicKeyParameters = new SNTRUPrimePublicKeyParameters(params.getSntrupParams(), pk)
    // * Private Key = Encode(f) | Encode(1/g) | pk | Random rho | SHA-512(4|pk)
    // byte[] encF = new byte[(p + 3) / 4];
    Utils.getEncodedSmallPolynomial(encF, f, p)
    let encGinv: Array<Int8> = Array<Int8>((p + 3) / 4)
    Utils.getEncodedSmallPolynomial(encGinv, ginv, p)
    let rho: Array<Int8> = Array<Int8>((p + 3) / 4)
    params.getRandom().nextBytes(rho)
    let prefix: Array<Int8> = {4}
    let hash: Array<Int8> = Utils.getHashWithPrefix(prefix, pk)
    let privateKey: SNTRUPrimePrivateKeyParameters = new SNTRUPrimePrivateKeyParameters(params.getSntrupParams(), encF, encGinv,                                                                                        pk, rho, Arrays.copyOfRange(hash, 0, hash.size / 2))
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}