// NTRUKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUKEMGenerator
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::pqc::math::ntru::Polynomial
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet
use bouncycastle::util::Arrays
use std::security

class NTRUKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    if (recipientKey == null)        {
            throw new NullPointerException("'recipientKey' cannot be null") {
    }
    let publicKey: NTRUPublicKeyParameters = (recipientKey as NTRUPublicKeyParameters)
    let parameterSet: NTRUParameterSet = publicKey.getParameters().getParameterSet()
    let sampling: NTRUSampling = NTRUSampling(parameterSet)
    let owcpa: NTRUOWCPA = NTRUOWCPA(parameterSet)
    let rm: Array<Int8> = Array<Int8>(parameterSet.owcpaMsgBytes())
    let rmSeed: Array<Int8> = Array<Int8>(parameterSet.sampleRmBytes())
    random.nextBytes(rmSeed)
    let pair: PolynomialPair = sampling.sampleRm(rmSeed)
    let r: Polynomial = pair.r()
    let m: Polynomial = pair.m()
    r.s3ToBytes(rm, 0)
    m.s3ToBytes(rm, parameterSet.packTrinaryBytes())
    let sha3256: SHA3Digest = SHA3Digest(256)
    let k: Array<Int8> = Array<Int8>(sha3256.getDigestSize())
    sha3256.update(rm, 0, rm.size)
    sha3256.doFinal(k, 0)
    r.z3ToZq()
    let c: Array<Int8> = owcpa.encrypt(r, m, publicKey.publicKey)
    let sharedKey: Array<Int8> = Arrays.copyOfRange(k, 0, parameterSet.sharedKeyBytes())
    Arrays.clear(k)
    return SecretWithEncapsulationImpl(sharedKey, c)
    }

}