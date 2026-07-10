// NTRULPRimeKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimeKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::util::Arrays

class NTRULPRimeKeyPairGenerator {

    public func getParams(): NTRULPRimeKeyGenerationParameters {
    return params
    }

    public func init(param: KeyGenerationParameters) {
    this.params = (NTRULPRimeKeyGenerationParameters) param
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let p: Int64 = params.getNtrulprParams().getP()
    let q: Int64 = params.getNtrulprParams().getQ()
    let w: Int64 = params.getNtrulprParams().getW()
    // * Generate uniform Random seed
         * Generate G = Generate(seeds) which is in R/q
    // byte[] seed = new byte[32];
    params.getRandom().nextBytes(seed)
    let G: Array<Int16> = Array<Int16>(p)
    Utils.generatePolynomialInRQFromSeed(G, seed, p, q)
    // * Get Random Short Polynomial a in R/q
         * Compute aG
         * Compute A = Round(aG)
    // byte[] a = new byte[p];
    Utils.getRandomShortPolynomial(params.getRandom(), a, p, w)
    let aG: Array<Int16> = Array<Int16>(p)
    Utils.multiplicationInRQ(aG, G, a, p, q)
    let A: Array<Int16> = Array<Int16>(p)
    Utils.roundPolynomial(A, aG)
    // * Public Key = seed | Encode(A)
    // byte[] roundEncA = new byte[params.getNtrulprParams().getPublicKeyBytes() - 32];
    Utils.getRoundedEncodedPolynomial(roundEncA, A, p, q)
    let publicKey: NTRULPRimePublicKeyParameters = new NTRULPRimePublicKeyParameters(params.getNtrulprParams(), seed, roundEncA)
    // * Private Key = Encode(a) | pk | Random rho | SHA-512(4|pk)
    // byte[] enca = new byte[(p + 3) / 4];
    Utils.getEncodedSmallPolynomial(enca, a, p)
    let rho: Array<Int8> = Array<Int8>(32)
    params.getRandom().nextBytes(rho)
    let prefix: Array<Int8> = {4}
    let hash: Array<Int8> = Utils.getHashWithPrefix(prefix, publicKey.getEncoded())
    let privateKey: NTRULPRimePrivateKeyParameters = new NTRULPRimePrivateKeyParameters(params.getNtrulprParams(), enca, publicKey.getEncoded(),                                                                                        rho, Arrays.copyOfRange(hash, 0, hash.size / 2))
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}