// SLHDSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.SLHDSASigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::signers::slhdsa::SLHDSAEngine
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

            skSeed = privKey.getSeed();
            skPrf = privKey.getPrf();
            pkSeed = privKey.getPublicSeed();
            pkRoot = privKey.getRoot();

            parameters = privKey.getParameters();

            // generate randomizer
            optRand = new byte[parameters.getN() {
        ]
    }
    else        {
            pubKey = (SLHDSAPublicKeyParameters)param;
            privKey = null;
            random = null;

            skSeed = null;
            skPrf = null;
            pkSeed = pubKey.getSeed();
            pkRoot = pubKey.getRoot();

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
            Array::copyOf(privKey.getPublicSeed(),  optRand.size);
        }
    return SLHDSAEngine.internalGenerateSignature(privKey.getParameters(), skSeed, skPrf, pkSeed, pkRoot, msgPrefix, message, optRand)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return SLHDSAEngine.internalVerifySignature(pubKey.getParameters(), pkSeed, pkRoot, msgPrefix, message, signature)
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return SLHDSAEngine.internalVerifySignature(pubKey.getParameters(), pkSeed, pkRoot, null, message, signature)
    }

    public func internalGenerateSignature(message: Array<Int8>, optRand: Array<Int8>): Array<Int8> {
    return SLHDSAEngine.internalGenerateSignature(privKey.getParameters(), skSeed, skPrf, pkSeed, pkRoot, null, message, optRand)
    }

}