// HashMLDSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.HashMLDSASigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::mldsa::MLDSAEngine
use bouncycastle::pqc::crypto::DigestUtils
use bouncycastle::util::Exceptions
use std::io
use std::security

class HashMLDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    let ctx: Array<Int8> = EMPTY_CONTEXT
    this.rho = this.k = this.t0 = this.t1 = this.s1 = this.s2 = null
    if (param instanceof ParametersWithContext)        {
            ParametersWithContext withContext = (ParametersWithContext)param;
            ctx = withContext.getContext();
            param = withContext.getParameters();

            if (ctx.size > 255)
            {
                throw new IllegalArgumentException("context too long") {
        ;
            }
    }
    var parameters: MLDSAParameters
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (MLDSAPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (MLDSAPrivateKeyParameters)param;
                random = null;
            }

            parameters = privKey.getParameters();
            engine = MLDSAEngine.getInstance(parameters, random);

            this.rho = privKey.getRho();
            this.t0 = privKey.getT0();
            this.k = privKey.getK();
            this.s1 = privKey.getS1();
            this.s2 = privKey.getS2();

            engine.initSign(privKey.getTr(), true, ctx) {
    }
    else        {
            pubKey = (MLDSAPublicKeyParameters)param;
            privKey = null;
            random = null;

            parameters = pubKey.getParameters();
            engine = MLDSAEngine.getInstance(parameters, null);

            this.rho = pubKey.getRho();
            this.t1 = pubKey.getT1();

            engine.initVerify(rho, t1, true, ctx);
        }
    initDigest(parameters)
    }

    public func initDigest(parameters: MLDSAParameters) {
    digest = createDigest(parameters)
    let oid: ASN1ObjectIdentifier = DigestUtils.getDigestOid(digest.getAlgorithmName())
    try        {
            digestOIDEncoding = oid.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("oid encoding failed", e);
        }
    }

    public func update(b: Int8) {
    digest.update(b)
    }

    public func generateSignature(): Array<Int8> {
    return generateSignatureFromMsgDigest(finishPreHash())
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    let msgDigest: SHAKEDigest = finishPreHash()
    return engine.verifyInternal(signature, signature.size, msgDigest, rho, t1)
    }

    public func checkHashLength(hash: Array<Int8>) {
    let expected: Int64 = digest.getDigestSize()
    if (hash.size != expected)        {
            throw new IllegalArgumentException("hash length wrong for " + digest.getAlgorithmName()
                + ": expected " + expected + " bytes, got " + hash.size) {
    }
    }

    public func reset() {
    digest.reset()
    }

    public func generateSignatureFromMsgDigest(msgDigest: SHAKEDigest): Array<Int8> {
    let rnd: Array<Int8> = Array<Int8>(MLDSAEngine.RndBytes)
    if (random != null)        {
            random.nextBytes(rnd) {
    }
    let mu: Array<Int8> = engine.generateMu(msgDigest)
    return engine.generateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd)
    }

    public func buildExternalMsgDigest(hashOidEncoding: Array<Int8>, hash: Array<Int8>): SHAKEDigest {
    let msgDigest: SHAKEDigest = engine.getShake256Digest()
    msgDigest.update(hashOidEncoding, 0, hashOidEncoding.size)
    msgDigest.update(hash, 0, hash.size)
    return msgDigest
    }

    public func finishPreHash(): SHAKEDigest {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    return buildExternalMsgDigest(digestOIDEncoding, hash)
    }

    public func internalGenerateSignature(message: Array<Int8>, random: Array<Int8>): Array<Int8> {
    //        MLDSAEngine engine = privKey.getParameters().getEngine(random);
    //
    //        return engine.signInternal(message, message.length, privKey.rho, privKey.k, privKey.t0, privKey.s1, privKey.s2, random);
    //
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    //        MLDSAEngine engine = pubKey.getParameters().getEngine(random);
    //
    //        return engine.verifyInternal(signature, signature.length, message, message.length, pubKey.rho, pubKey.t1);
    //
    }

    static public func createDigest(parameters: MLDSAParameters): Digest {
    match (parameters.getType())        {
        case MLDSAParameters.TYPE_PURE:
        case MLDSAParameters.TYPE_SHA2_512:
            return new SHA512Digest();
        default:
            throw new IllegalArgumentException("unknown parameters type") {
    }
    }

}