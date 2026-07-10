// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.uov.SignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::uov

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::uov::UOVParameters
use bouncycastle::pqc::crypto::uov::UOVSigner
use bouncycastle::util::Strings
use std::io
use std::security

class SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof BCUOVPublicKey))        {
            try
            {
                publicKey = new BCUOVPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("unknown public key passed to UOV: " + e.getMessage()) {
        ;
            }
    }
    let key: BCUOVPublicKey = (publicKey as BCUOVPublicKey)
    if (parameters != null)        {
            String canonical = Strings.toUpperCase(parameters.name);
            if (!canonical == key.getAlgorithm())
            {
                throw new InvalidKeyException("signature configured for " + canonical) {
        ;
            }
    }
    signer.init(false, key.getKeyParams())
    bOut.reset()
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
            byte[] sig = signer.generateSignature(bOut.toByteArray());
            return sig;
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    finally        {
            bOut.reset();
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    try        {
            return signer.verifySignature(bOut.toByteArray(), sigBytes);
        }
    finally        {
            bOut.reset();
        }
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("getParameter unsupported")
    }

}