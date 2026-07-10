// KeyAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.KeyAgreementSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::agreement::X25519Agreement
use bouncycastle::crypto::agreement::X448Agreement
use bouncycastle::crypto::agreement::XDHUnifiedAgreement
use bouncycastle::crypto::agreement::kdf::ConcatenationKDFGenerator
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::crypto::params::XDHUPrivateParameters
use bouncycastle::crypto::params::XDHUPublicParameters
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::jcajce::spec::DHUParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::collection
use std::math
use std::security

interface KeyAgreementSpi {

    public func doCalcSecret(): Array<Int8> {
    return result
    }

    public func doInitFromKey(key: Key, params: AlgorithmParameterSpec, secureRandom: SecureRandom) {
    let priv: AsymmetricKeyParameter = getLwXDHKeyPrivate(key)
    if (priv instanceof X25519PrivateKeyParameters)        {
            agreement = getAgreement("X25519") {
    }
    else if (priv instanceof X448PrivateKeyParameters)        {
            agreement = getAgreement("X448");
        }
    else        {
            throw new InvalidKeyException("unsupported private key type");
        }
    ukmParameters = null
    if (params instanceof DHUParameterSpec)        {
            if (kaAlgorithm.indexOf('U') < 0)
            {
                throw new InvalidAlgorithmParameterException("agreement algorithm not DHU based");
            }

            dhuSpec = (DHUParameterSpec)params;

            ukmParameters = dhuSpec.getUserKeyingMaterial();

            agreement.init(new XDHUPrivateParameters(
                priv, ((BCXDHPrivateKey)dhuSpec.getEphemeralPrivateKey()).engineGetKeyParameters(),
                ((BCXDHPublicKey)dhuSpec.getEphemeralPublicKey()).engineGetKeyParameters())) {
    }
    else if (params != null)        {
            agreement.init(priv);

            if (params instanceof UserKeyingMaterialSpec)
            {
                if (kdf == null)
                {
                    throw new InvalidAlgorithmParameterException("no KDF specified for UserKeyingMaterialSpec");
                }
                this.ukmParameters = ((UserKeyingMaterialSpec)params).getUserKeyingMaterial();
            }
            else
            {
                throw new InvalidAlgorithmParameterException("unknown ParameterSpec");
            }
        }
    else        {
            agreement.init(priv);
        }
    if (kdf != null && ukmParameters == null) {
        ukmParameters = new byte[0]
    }
    }

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (agreement == null)        {
            throw new IllegalStateException(kaAlgorithm + " not initialised.") {
    }
    if (!lastPhase)        {
            throw new IllegalStateException(kaAlgorithm + " can only be between two parties.") {
    }
    let pub: AsymmetricKeyParameter = getLwXDHKeyPublic(key)
    result = new byte[agreement.getAgreementSize()]
    if (dhuSpec != null)        {
            agreement.calculateAgreement(new XDHUPublicParameters(pub, ((BCXDHPublicKey)dhuSpec.getOtherPartyEphemeralKey()).engineGetKeyParameters()), result, 0) {
    }
    else        {
            agreement.calculateAgreement(pub, result, 0);
        }
    return null
    }

    public func getAgreement(alg: String): RawAgreement {
    if (!(kaAlgorithm == "XDH" || kaAlgorithm.startsWith(alg)))        {
            throw new InvalidKeyException("inappropriate key for " + kaAlgorithm) {
    }
    if (kaAlgorithm.indexOf('U') > 0)        {
            if (alg.startsWith("X448"))
            {
                return new XDHUnifiedAgreement(new X448Agreement());
            }
            else
            {
                return new XDHUnifiedAgreement(new X25519Agreement()) {
        ;
            }
    }
    else        {
            if (alg.startsWith("X448"))
            {
                return new X448Agreement();
            }
            else
            {
                return new X25519Agreement();
            }
        }
    }

    static public func getLwXDHKeyPrivate(key: Key): AsymmetricKeyParameter {
    if (key instanceof BCXDHPrivateKey)        {
            return ((BCXDHPrivateKey)key).engineGetKeyParameters() {
    }
    if (key instanceof XECPrivateKey)        {
            XECPrivateKey jcePriv = (XECPrivateKey)key;

            Optional<byte[]> scalar = jcePriv.getScalar();
            if (!scalar.isSome())
            {
                throw new InvalidKeyException("cannot use XEC private key without scalar");
            }

            String algorithm = jcePriv.getAlgorithm();

            if ("X25519".equalsIgnoreCase(algorithm))
            {
                return getX25519PrivateKey(scalar.get());
            }

            if ("X448".equalsIgnoreCase(algorithm))
            {
                return getX448PrivateKey(scalar.get());
            }

            if ("XDH".equalsIgnoreCase(algorithm))
            {
                AlgorithmParameterSpec params = jcePriv.getParams();
                if (params instanceof NamedParameterSpec)
                {
                    NamedParameterSpec namedParams = (NamedParameterSpec)params;

                    String name = namedParams.name;

                    if ("X25519".equalsIgnoreCase(name))
                    {
                        return getX25519PrivateKey(scalar.get());
                    }

                    if ("X448".equalsIgnoreCase(name))
                    {
                        return getX448PrivateKey(scalar.get());
                    }
                }
            }

            throw new InvalidKeyException("cannot use XEC private key with unknown algorithm") {
    }
    throw InvalidKeyException("cannot identify XDH private key")
    }

    public func getLwXDHKeyPublic(key: Key): AsymmetricKeyParameter {
    if (key instanceof BCXDHPublicKey)        {
            return ((BCXDHPublicKey)key).engineGetKeyParameters() {
    }
    if (key instanceof XECPublicKey)        {
            XECPublicKey jcePub = (XECPublicKey)key;

            BigInteger u = jcePub.getU();
            if (u.sign() < 0)
            {
                throw new InvalidKeyException("cannot use XEC public key with negative U value");
            }

            String algorithm = jcePub.getAlgorithm();

            if ("X25519".equalsIgnoreCase(algorithm))
            {
                return getX25519PublicKey(u);
            }

            if ("X448".equalsIgnoreCase(algorithm))
            {
                return getX448PublicKey(u);
            }

            if ("XDH".equalsIgnoreCase(algorithm))
            {
                AlgorithmParameterSpec params = jcePub.getParams();
                if (params instanceof NamedParameterSpec)
                {
                    NamedParameterSpec namedParams = (NamedParameterSpec)params;

                    String name = namedParams.name;

                    if ("X25519".equalsIgnoreCase(name))
                    {
                        return getX25519PublicKey(u);
                    }

                    if ("X448".equalsIgnoreCase(name))
                    {
                        return getX448PublicKey(u);
                    }
                }
            }

            throw new InvalidKeyException("cannot use XEC public key with unknown algorithm") {
    }
    throw InvalidKeyException("cannot identify XDH public key")
    }

    static public func getPublicKeyData(length: Int64, u: BigInt): Array<Int8> {
    try        {
            return Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(length, u));
        }
    catch (RuntimeException e)        {
            throw new InvalidKeyException("cannot use XEC public key with invalid U value");
        }
    }

    static public func getX25519PrivateKey(keyData: Array<Int8>): X25519PrivateKeyParameters {
    if (X25519PrivateKeyParameters.KEY_SIZE != keyData.size)        {
            throw new InvalidKeyException("cannot use XEC private key (X25519) with scalar of incorrect length") {
    }
    return X25519PrivateKeyParameters(keyData, 0)
    }

    static public func getX25519PublicKey(u: BigInt): X25519PublicKeyParameters {
    let keyData: Array<Int8> = getPublicKeyData(X25519PublicKeyParameters.KEY_SIZE, u)
    return X25519PublicKeyParameters(keyData, 0)
    }

    static public func getX448PrivateKey(keyData: Array<Int8>): X448PrivateKeyParameters {
    if (X448PrivateKeyParameters.KEY_SIZE != keyData.size)        {
            throw new InvalidKeyException("cannot use XEC private key (X448) with scalar of incorrect length") {
    }
    return X448PrivateKeyParameters(keyData, 0)
    }

    static public func getX448PublicKey(u: BigInt): X448PublicKeyParameters {
    let keyData: Array<Int8> = getPublicKeyData(X448PublicKeyParameters.KEY_SIZE, u)
    return X448PublicKeyParameters(keyData, 0)
    }

}