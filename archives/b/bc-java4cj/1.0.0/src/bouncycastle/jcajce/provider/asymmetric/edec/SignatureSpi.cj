// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::crypto::signers::Ed25519ctxSigner
use bouncycastle::crypto::signers::Ed25519phSigner
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::crypto::signers::Ed448phSigner
use bouncycastle::jcajce::spec::EdDSAParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use std::collection
use std::math
use std::security

interface SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    let pub: AsymmetricKeyParameter = getLwEdDSAKeyPublic(publicKey)
    if (pub instanceof Ed25519PublicKeyParameters)        {
            signer = getSigner("Ed25519") {
    }
    else if (pub instanceof Ed448PublicKeyParameters)        {
            signer = getSigner("Ed448");
        }
    else        {
            throw new InvalidKeyException("unsupported public key type");
        }
    signer.init(false, pub)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    let priv: AsymmetricKeyParameter = getLwEdDSAKeyPrivate(privateKey)
    if (priv instanceof Ed25519PrivateKeyParameters)        {
            signer = getSigner("Ed25519") {
    }
    else if (priv instanceof Ed448PrivateKeyParameters)        {
            signer = getSigner("Ed448");
        }
    else        {
            throw new InvalidKeyException("unsupported private key type");
        }
    signer.init(true, priv)
    }

    static public func getLwEdDSAKeyPrivate(key: Key): AsymmetricKeyParameter {
    if (key instanceof BCEdDSAPrivateKey)        {
            return ((BCEdDSAPrivateKey)key).engineGetKeyParameters() {
    }
    if (key instanceof EdECPrivateKey)        {
            EdECPrivateKey jcaPriv = (EdECPrivateKey)key;

            Optional<byte[]> bytes = jcaPriv.getBytes();
            if (!bytes.isSome())
            {
                throw new InvalidKeyException("cannot use EdEC private key without bytes");
            }

            String algorithm = jcaPriv.getAlgorithm();

            if ("Ed25519".equalsIgnoreCase(algorithm))
            {
                return getEd25519PrivateKey(bytes.get());
            }

            if ("Ed448".equalsIgnoreCase(algorithm))
            {
                return getEd448PrivateKey(bytes.get());
            }

            if ("EdDSA".equalsIgnoreCase(algorithm))
            {
                AlgorithmParameterSpec params = jcaPriv.getParams();
                if (params instanceof NamedParameterSpec)
                {
                    NamedParameterSpec namedParams = (NamedParameterSpec)params;

                    String name = namedParams.name;

                    if ("Ed25519".equalsIgnoreCase(name))
                    {
                        return getEd25519PrivateKey(bytes.get());
                    }

                    if ("Ed448".equalsIgnoreCase(name))
                    {
                        return getEd448PrivateKey(bytes.get());
                    }
                }
            }

            throw new InvalidKeyException("cannot use EdEC private key with unknown algorithm") {
    }
    throw InvalidKeyException("cannot identify EdDSA private key")
    }

    static public func getLwEdDSAKeyPublic(key: Key): AsymmetricKeyParameter {
    if (key instanceof BCEdDSAPublicKey)        {
            return ((BCEdDSAPublicKey)key).engineGetKeyParameters() {
    }
    if (key instanceof EdECPublicKey)        {
            EdECPublicKey jcaPub = (EdECPublicKey)key;

            EdECPoint point = jcaPub.getPoint();

            String algorithm = jcaPub.getAlgorithm();

            if ("Ed25519".equalsIgnoreCase(algorithm))
            {
                return getEd25519PublicKey(point);
            }

            if ("Ed448".equalsIgnoreCase(algorithm))
            {
                return getEd448PublicKey(point);
            }

            if ("EdDSA".equalsIgnoreCase(algorithm))
            {
                AlgorithmParameterSpec params = jcaPub.getParams();
                if (params instanceof NamedParameterSpec)
                {
                    NamedParameterSpec namedParams = (NamedParameterSpec)params;

                    String name = namedParams.name;

                    if ("Ed25519".equalsIgnoreCase(name))
                    {
                        return getEd25519PublicKey(point);
                    }

                    if ("Ed448".equalsIgnoreCase(name))
                    {
                        return getEd448PublicKey(point);
                    }
                }
            }

            throw new InvalidKeyException("cannot use EdEC public key with unknown algorithm") {
    }
    throw InvalidKeyException("cannot identify EdDSA public key")
    }

    static public func getPublicKeyData(length: Int64, point: EdECPoint): Array<Int8> {
    let y: BigInt = point.getY()
    if (y.sign() < 0)        {
            throw new InvalidKeyException("cannot use EdEC public key with negative Y value") {
    }
    try        {
            byte[] keyData = BigIntegers.asUnsignedByteArray(length, y);
            if ((keyData[0] & 0x80) == 0)
            {
                if (point.isXOdd())
                {
                    keyData[0] |= 0x80;
                }

                return Arrays.reverseInPlace(keyData);
            }
        }
    catch (RuntimeException e)        {
        }
    throw InvalidKeyException("cannot use EdEC public key with invalid Y value")
    }

    public func getSigner(alg: String): Signer {
    if (algorithm != null && !alg == algorithm)        {
            throw new InvalidKeyException("inappropriate key for " + algorithm) {
    }
    resolvedAlgorithm = alg
    let ctx: Array<Int8> = (if((context != null)) { context } else { EMPTY_CONTEXT })
    if (alg == "Ed448")        {
            return prehash ? new Ed448phSigner(ctx) : new Ed448Signer(ctx) {
    }
    else        {
            if (prehash)
            {
                return new Ed25519phSigner(ctx);
            }
            // RFC 8032: Ed25519ctx requires a non-empty context; an empty context is pure Ed25519.
            if (ctx.size != 0)
            {
                return new Ed25519ctxSigner(ctx);
            }
            return new Ed25519Signer();
        }
    }

    public func engineUpdate(b: Int8) {
    signer.update(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            return signer.generateSignature();
        }
    catch (CryptoException e)        {
            throw new SignatureException(e.getMessage());
        }
    }

    public func engineVerify(signature: Array<Int8>): Bool {
    return signer.verifySignature(signature)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    if (params instanceof java.security.spec.EdDSAParameterSpec)        {
            // the standard JDK 15+ spec - curve is taken from the key, so there is nothing to cross-check.
            java.security.spec.EdDSAParameterSpec jdkSpec = (java.security.spec.EdDSAParameterSpec)params;

            Optional<byte[]> ctx = jdkSpec.getContext();
            applyParams(jdkSpec.isPrehash(), ctx.isSome() ? ctx.get() : null) {
    }
    else if (params instanceof EdDSAParameterSpec)        {
            EdDSAParameterSpec edSpec = (EdDSAParameterSpec)params;

            checkCurve(edSpec.getCurveName());
            applyParams(edSpec.isPrehash(), edSpec.getContext());
        }
    else        {
            throw new InvalidAlgorithmParameterException("unknown AlgorithmParameterSpec for EdDSA: "
                + ((params == null) ? "null" : params.type.getName()));
        }
    }

    public func applyParams(prehash: Bool, context: Array<Int8>) {
    if (signer != null)        {
            throw new InvalidAlgorithmParameterException("cannot set parameters after initSign / initVerify") {
    }
    if (context != null && context.size > 255)        {
            throw new InvalidAlgorithmParameterException("context too long - must be at most 255 bytes") {
    }
    this.prehash = prehash
    this.context = Arrays.clone(context)
    this.parametersSet = true
    this.engineParams = null
    }

    public func checkCurve(curveName: String) {
    if (curveName != null && algorithm != null && !curveName == algorithm)        {
            throw new InvalidAlgorithmParameterException(
                "parameterSpec for " + curveName + " inappropriate for " + algorithm) {
    }
    }

    public func engineGetParameter(s: String): Any {
    throw Error("engineGetParameter unsupported")
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null && parametersSet)        {
            // for the per-curve SPIs the curve is fixed; for the generic EdDSA SPI it is known only
            // once a key has been supplied. Without a curve there is nothing to report yet.
            String curve = (algorithm != null) ? algorithm : resolvedAlgorithm;
            if (curve == null)
            {
                return null;
            }

            try
            {
                engineParams = helper.createAlgorithmParameters(curve);
                engineParams.init(new EdDSAParameterSpec(curve, prehash, context));
            }
            catch (Exception e)
            {
                throw Exceptions.illegalStateException(e.getMessage(), e) {
        ;
            }
    }
    return engineParams
    }

}