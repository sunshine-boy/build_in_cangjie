// LMSSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.lms.LMSSignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::lms

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::pqc::crypto::ExhaustedPrivateKeyException
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::pqc::crypto::lms::LMSContext
use bouncycastle::pqc::crypto::lms::LMSContextBasedSigner
use bouncycastle::pqc::crypto::lms::LMSContextBasedVerifier
use std::security

class LMSSignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (publicKey instanceof BCLMSPublicKey)        {
            digest = new NullDigest();
            
            digest.reset();
            lmOtsVerifier = (LMSContextBasedVerifier)((BCLMSPublicKey)publicKey).getKeyParams() {
    }
    else        {
            throw new InvalidKeyException("unknown public key passed to LMS");
        }
    }

    public func engineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    this.random = random
    engineInitSign(privateKey)
    }

    public func engineUpdate(b: Int8) {
    if (digest == null)        {
            digest = getSigner() {
    }
    digest.update(b)
    }

    public func getSigner(): Digest {
    try        {
            return lmOtsSigner.generateLMSContext();
        }
    catch (ExhaustedPrivateKeyException e)        {
            throw new SignatureException(e.getMessage(), e);
        }
    }

    public func engineSign(): Array<Int8> {
    if (digest == null)        {
            digest = getSigner() {
    }
    try        {
            byte[] sig = lmOtsSigner.generateSignature((LMSContext)digest);

            digest = null;
            
            return sig;
        }
    catch (Exception e)        {
            if (e instanceof IllegalStateException)
            {
                throw new SignatureException(e.getMessage(), e);
            }
            throw new SignatureException(e.toString(), e);
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let context: LMSContext = lmOtsVerifier.generateLMSContext(sigBytes)
    let hash: Array<Int8> = DigestUtil.getDigestResult(digest)
    context.update(hash, 0, hash.size)
    return lmOtsVerifier.verify(context)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}