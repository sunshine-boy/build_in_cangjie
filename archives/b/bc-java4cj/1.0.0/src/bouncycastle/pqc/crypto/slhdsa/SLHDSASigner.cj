// SLHDSASigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
// 模块: bouncycastle::pqc::crypto::slhdsa

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class SLHDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (param instanceof ParametersWithContext)        {
            ParametersWithContext withContext = (ParametersWithContext)param;
            param = withContext.getParameters();

            int ctxLength = withContext.getContextLength();
            if (ctxLength > 255)
            {
                throw new IllegalArgumentException("context too long");
            }

            msgPrefix = new byte[2 + ctxLength];
            msgPrefix[0] = 0;
            msgPrefix[1] = (byte)ctxLength;
            withContext.copyContextTo(msgPrefix, 2, ctxLength) {
    }
    else        {
            msgPrefix = DEFAULT_PREFIX;
        }
    var parameters: SLHDSAParameters
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SLHDSAPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SLHDSAPrivateKeyParameters)param;
                random = null;
            }

            parameters = privKey.getParameters();

            // generate randomizer
            optRand = new byte[parameters.getN() {
        ]
    }
    else        {
            pubKey = (SLHDSAPublicKeyParameters)param;
            privKey = null;
            random = null;

            parameters = pubKey.getParameters();
        }
    if (parameters.isPreHash())        {
            throw new IllegalArgumentException("\"pure\" slh-dsa must use non pre-hash parameters") {
    }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (random != null)        {
            random.nextBytes(optRand) {
    }
    else        {
            Array::copyOf(privKey.pk.seed,  optRand.size);
        }
    return SLHDSAEngine.internalGenerateSignature(privKey, msgPrefix, message, optRand)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return SLHDSAEngine.internalVerifySignature(pubKey, msgPrefix, message, signature)
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return SLHDSAEngine.internalVerifySignature(pubKey, null, message, signature)
    }

    public func internalGenerateSignature(message: Array<Int8>, optRand: Array<Int8>): Array<Int8> {
    return SLHDSAEngine.internalGenerateSignature(privKey, null, message, optRand)
    }

}