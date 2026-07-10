// ECCSIKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.ECCSIKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ECCSIKeyGenerationParameters
use bouncycastle::crypto::params::ECCSIPrivateKeyParameters
use bouncycastle::crypto::params::ECCSIPublicKeyParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ECCSIKeyPairGenerator {

    public func init(parameters: KeyGenerationParameters) {
    this.parameters = (ECCSIKeyGenerationParameters)parameters
    this.q = this.parameters.getQ()
    this.G = this.parameters.getG()
    this.digest = this.parameters.getDigest()
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("ECCSI", this.parameters.getN(), null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let random: SecureRandom = parameters.getRandom()
    this.digest.reset()
    let id: Array<Int8> = parameters.getId()
    let kpak: ECPoint = parameters.getKPAK()
    // 1) Choose v, a random (ephemeral) non-zero element of F_q;
    var F_q: of
    let v: BigInt = BigIntegers.createRandomBigInteger(256, random).mod(q)
    // 2) Compute PVT = [v]G
    T = [v]G        ECPoint pvt = G * v.normalize()
    // 3) Compute a hash value HS = hash( G || KPAK || ID || PVT ), an N-octet integer;
    integer
    let tmp: Array<Int8> = G.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    tmp = kpak.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    digest.update(id, 0, id.size)
    tmp = pvt.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    tmp = new byte[digest.getDigestSize()]
    digest.doFinal(tmp, 0)
    let HS: BigInt = BigInt(1, tmp).mod(q)
    // 4) Compute SSK = ( KSAK + HS * v ) modulo q;
    var q: modulo
    let ssk: BigInt = parameters.computeSSK(HS * v)
    let pub: ECCSIPublicKeyParameters = ECCSIPublicKeyParameters(pvt)
    return new AsymmetricCipherKeyPair(new ECCSIPublicKeyParameters(pvt), new ECCSIPrivateKeyParameters(ssk, pub))
    }

}