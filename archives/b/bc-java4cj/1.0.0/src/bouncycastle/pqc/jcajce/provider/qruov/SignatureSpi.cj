// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.qruov.SignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::qruov

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::qruov::QRUOVParameters
use bouncycastle::pqc::crypto::qruov::QRUOVSigner
use bouncycastle::util::Strings
use std::io
use std::security

class SignatureSpi {

    static public func canonicalName(parameters: QRUOVParameters): String {
    let raw: String = parameters.name
    let dash: Int64 = raw.indexOf('-')
    return (if(dash > 0) { raw.slice(0, dash) } else { raw })
    }

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof BCQRUOVPublicKey))        {
            try
            {
                publicKey = new BCQRUOVPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("unknown public key passed to QRUOV: " + e.getMessage()) {
        ;
            }
    }
    let key: BCQRUOVPublicKey = (publicKey as BCQRUOVPublicKey)
    if (parameters != null)        {
            String canonicalAlg = Strings.toUpperCase(canonicalName(parameters));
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
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}