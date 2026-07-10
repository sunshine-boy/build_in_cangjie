// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sqisign.SignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::sqisign

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::pqc::crypto::sqisign::SQIsignParameters
use bouncycastle::pqc::crypto::sqisign::SQIsignSigner
use std::io
use std::security

class SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof BCSQIsignPublicKey))        {
            try
            {
                publicKey = new BCSQIsignPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw SecurityExceptions.invalidKeyException("unknown public key passed to SQIsign", e) {
        ;
            }
    }
    let key: BCSQIsignPublicKey = (publicKey as BCSQIsignPublicKey)
    if (parameters != null)        {
            String canonicalAlg = parameters.name;
            if (!canonicalAlg == key.getAlgorithm())
            {
                throw new InvalidKeyException("signature configured for " + canonicalAlg) {
        ;
            }
    }
    signer.init(false, key.getKeyParams())
    }

    public func engineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    this.random = random
    engineInitSign(privateKey)
    }

    public func engineUpdate(b: Int8) {
    bOut.write(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            byte[] message = bOut.toByteArray();
            bOut.reset();
            return signer.generateSignature(message);
        }
    catch (Exception e)        {
            throw SecurityExceptions.signatureException(e.getMessage(), e);
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let message: Array<Int8> = bOut.toByteArray()
    bOut.reset()
    return signer.verifySignature(message, sigBytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}