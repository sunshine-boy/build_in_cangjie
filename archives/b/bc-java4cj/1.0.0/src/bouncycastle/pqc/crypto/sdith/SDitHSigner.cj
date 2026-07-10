// SDitHSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHSigner
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class SDitHSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    // The JCA SignatureSpi wraps the key parameters in ParametersWithContext via
    // BaseDeterministicOrRandomSignature.reInit; SDitH itself has no context-byte
    // support yet, so unwrap and ignore the context.
    text viaext-bytecontext.        if (param instanceof ParametersWithContext)        {
            param = ((ParametersWithContext)param).getParameters();
        }
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SDitHPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SDitHPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            parameters = privKey.getParameters() {
    }
    else        {
            privKey = null;
            random = null;
            pubKey = (SDitHPublicKeyParameters)param;
            parameters = pubKey.getParameters();
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (privKey == null)        {
            throw new IllegalStateException("SDitHSigner not initialised for signing") {
    }
    if (parameters.getVariant() == SDitHParameters.VARIANT_THRESHOLD)        {
            SDitHThresholdEngine engine = new SDitHThresholdEngine(parameters, random);
            SDitHEngine.SDitHPrivateKeyExpanded expanded = engine.expandPrivateKey(
                privKey.getHASeed(), privKey.getY(), privKey.getSA(), privKey.getQPoly(), privKey.getPPoly());
            return engine.sign(expanded, message, 0, message.size) {
    }
    let engine: SDitHEngine = SDitHEngine(parameters, random)
    SDitHEngine.SDitHPrivateKeyExpanded expanded = engine.expandPrivateKey(            privKey.getHASeed(), privKey.getY(), privKey.getSA(), privKey.getQPoly(), privKey.getPPoly())
    return engine.sign(expanded, message, 0, message.size)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("SDitHSigner not initialised for verification") {
    }
    let rng: SecureRandom = (if(random == null) { CryptoServicesRegistrar.getSecureRandom() } else { random })
    if (parameters.getVariant() == SDitHParameters.VARIANT_THRESHOLD)        {
            SDitHThresholdEngine engine = new SDitHThresholdEngine(parameters, rng);
            SDitHEngine.SDitHPublicKeyExpanded expanded = engine.expandPublicKey(pubKey.getHASeed(), pubKey.getY());
            return engine.verify(expanded, message, 0, message.size, signature, 0, signature.size) {
    }
    let engine: SDitHEngine = SDitHEngine(parameters, rng)
    SDitHEngine.SDitHPublicKeyExpanded expanded = engine.expandPublicKey(pubKey.getHASeed(), pubKey.getY())
    return engine.verify(expanded, message, 0, message.size, signature, 0, signature.size)
    }

}