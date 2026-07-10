// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.falcon.SignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::falcon

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::pqc::crypto::falcon::FalconPrivateKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconSigner
use bouncycastle::pqc::jcajce::provider::dilithium::BCDilithiumPublicKey
use bouncycastle::util::Strings
use std::io
use std::security

class SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof BCFalconPublicKey))        {
            try
            {
                publicKey = new BCFalconPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("unknown public key passed to Falcon: " + e.getMessage()) {
        ;
            }
    }
    let key: BCFalconPublicKey = (publicKey as BCFalconPublicKey)
    if (parameters != null)        {
            String canonicalAlg = Strings.toUpperCase(parameters.name);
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
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let message: Array<Int8> = bOut.toByteArray()
    bOut.reset()
    return signer.verifySignature(message, sigBytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    // TODO
    // TODO
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}