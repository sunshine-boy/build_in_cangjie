// HashSLHDSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.HashSLHDSASigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::signers::slhdsa::SLHDSAEngine
use bouncycastle::pqc::crypto::DigestUtils
use bouncycastle::util::Exceptions
use std::io
use std::security

class HashSLHDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    var withContext: ParametersWithContext? = null
    if (param instanceof ParametersWithContext)        {
            withContext = (ParametersWithContext)param;
            param = ((ParametersWithContext)param).getParameters();

            if (withContext.getContextLength() > 255)
            {
                throw new IllegalArgumentException("context too long") {
        ;
            }
    }
    var parameters: SLHDSAParameters
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                privKey = ((SLHDSAPrivateKeyParameters)((ParametersWithRandom)param).getParameters());
                random = ((ParametersWithRandom)param).getRandom();
            }
            else
            {
                privKey = (SLHDSAPrivateKeyParameters)param;
                random = null;
            }

            parameters = privKey.getParameters();

            skSeed = privKey.getSeed();
            skPrf = privKey.getPrf();
            pkSeed = privKey.getPublicSeed();
            pkRoot = privKey.getRoot();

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
    initDigest(parameters, withContext)
    }

    public func initDigest(parameters: SLHDSAParameters, withContext: ParametersWithContext) {
    digest = createDigest(parameters)
    let digestOID: ASN1ObjectIdentifier = DigestUtils.getDigestOid(digest.getAlgorithmName())
    // TODO[asn1] Encode this into the message prefix directly?
    directly?        byte[] digestOIDEncoding
    try        {
            digestOIDEncoding = digestOID.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("oid encoding failed", e);
        }
    let ctxLength: Int64 = (if(withContext == null) { 0 } else { withContext.getContextLength() })
    msgPrefix = new byte[2 + ctxLength + digestOIDEncoding.size]
    msgPrefix[0] = 1
    msgPrefix[1] = (byte)ctxLength
    if (withContext != null)        {
            withContext.copyContextTo(msgPrefix, 2, ctxLength) {
    }
    Array::copyOf(digestOIDEncoding,  digestOIDEncoding.size)
    }

    public func update(b: Int8) {
    digest.update(b)
    }

    public func generateSignature(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    if (random != null)        {
            random.nextBytes(optRand) {
    }
    else        {
            Array::copyOf(privKey.getPublicSeed(),  optRand.size);
        }
    return SLHDSAEngine.internalGenerateSignature(privKey.getParameters(), skSeed, skPrf, pkSeed, pkRoot, msgPrefix, hash, optRand)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    return SLHDSAEngine.internalVerifySignature(pubKey.getParameters(), pkSeed, pkRoot, msgPrefix, hash, signature)
    }

    public func reset() {
    digest.reset()
    }

    public func internalGenerateSignature(message: Array<Int8>, optRand: Array<Int8>): Array<Int8> {
    return SLHDSAEngine.internalGenerateSignature(privKey.getParameters(), skSeed, skPrf, pkSeed, pkRoot, null, message, optRand)
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return SLHDSAEngine.internalVerifySignature(pubKey.getParameters(), pkSeed, pkRoot, null, message, signature)
    }

    static public func createDigest(parameters: SLHDSAParameters): Digest {
    match (parameters.getType())        {
        case SLHDSAParameters.TYPE_PURE:
            String name = parameters.name;
            if (name.startsWith("sha2"))
            {
                if (SLHDSAParameters.sha2_128f == parameters
                    || SLHDSAParameters.sha2_128s == parameters)
                {
                    return SHA256Digest.newInstance();
                }
                else
                {
                    return new SHA512Digest();
                }
            }
            else
            {
                if (SLHDSAParameters.shake_128f == parameters
                    || SLHDSAParameters.shake_128s == parameters)
                {
                    return new SHAKEDigest(128);
                }
                else
                {
                    return new SHAKEDigest(256);
                }
            }
        case SLHDSAParameters.TYPE_SHA2_256:
            return SHA256Digest.newInstance();
        case SLHDSAParameters.TYPE_SHA2_512:
            return new SHA512Digest();
        case SLHDSAParameters.TYPE_SHAKE128:
            return new SHAKEDigest(128);
        case SLHDSAParameters.TYPE_SHAKE256:
            return new SHAKEDigest(256);
        default:
            throw new IllegalArgumentException("unknown parameters type") {
    }
    }

}