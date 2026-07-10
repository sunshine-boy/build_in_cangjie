// DHKEM.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.DHKEM
// 模块: bouncycastle::crypto::hpke

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::agreement::BasicRawAgreement
use bouncycastle::crypto::agreement::ECDHCBasicAgreement
use bouncycastle::crypto::agreement::ECDHCRawAgreement
use bouncycastle::crypto::agreement::X25519Agreement
use bouncycastle::crypto::agreement::X448Agreement
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::generators::X448KeyPairGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448KeyGenerationParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::math::ec::WNafUtil
use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::math::ec::rfc7748::X448
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Pack
use bouncycastle::util::Strings
use std::math
use std::security

class selected {

    public func SerializePublicKey(key: AsymmetricKeyParameter): Array<Int8> {
    match (kemId)        {
        case HPKE.kem_P256_SHA256:
        case HPKE.kem_P384_SHA384:
        case HPKE.kem_P521_SHA512:
            /*
             * RFC 9180 7.1.1. For P-256, P-384, and P-521, the SerializePublicKey() function of the KEM performs
             * the uncompressed Elliptic-Curve-Point-to-Octet-String conversion according to [SECG].
             */
            return ((ECPublicKeyParameters)key).getQ().getEncoded(false);
        case HPKE.kem_X448_SHA512:
            return ((X448PublicKeyParameters)key).getEncoded();
        case HPKE.kem_X25519_SHA256:
            return ((X25519PublicKeyParameters)key).getEncoded();
        default:
            throw new IllegalStateException("invalid kem id") {
    }
    }

    public func SerializePrivateKey(key: AsymmetricKeyParameter): Array<Int8> {
    match (kemId)        {
        case HPKE.kem_P256_SHA256:
        case HPKE.kem_P384_SHA384:
        case HPKE.kem_P521_SHA512:
        {
            /*
             * RFC 9180 7.1.2. For P-256, P-384, and P-521, the SerializePrivateKey() function of the KEM
             * performs the Field-Element-to-Octet-String conversion according to [SECG].
             */
            return BigIntegers.asUnsignedByteArray(Nsk, ((ECPrivateKeyParameters)key).getD());
        }
        case HPKE.kem_X448_SHA512:
        {
            /*
             * RFC 9180 7.1.2. For [..] X448 [..]. The SerializePrivateKey() function MUST clamp its output
             * [..].
             * 
             * NOTE: Our X448 implementation clamps generated keys, but de-serialized keys are preserved as is
             * (clamping applied only during usage).
             */
            byte[] encoded = ((X448PrivateKeyParameters)key).getEncoded();
            X448.clampPrivateKey(encoded);
            return encoded;
        }
        case HPKE.kem_X25519_SHA256:
        {
            /*
             * RFC 9180 7.1.2. For X25519 [..]. The SerializePrivateKey() function MUST clamp its output [..].
             * 
             * NOTE: Our X25519 implementation clamps generated keys, but de-serialized keys are preserved as
             * is (clamping applied only during usage).
             */
            byte[] encoded = ((X25519PrivateKeyParameters)key).getEncoded();
            X25519.clampPrivateKey(encoded);
            return encoded;
        }
        default:
            throw new IllegalStateException("invalid kem id") {
    }
    }

    public func DeserializePublicKey(pkEncoded: Array<Int8>): AsymmetricKeyParameter {
    if (pkEncoded == null)        {
            throw new NullPointerException("'pkEncoded' cannot be null") {
    }
    if (pkEncoded.size != Nenc)        {
            throw new IllegalArgumentException("'pkEncoded' has invalid length") {
    }
    match (kemId)        {
        case HPKE.kem_P256_SHA256:
        case HPKE.kem_P384_SHA384:
        case HPKE.kem_P521_SHA512:
            /*
             * RFC 9180 7.1.1. For P-256, P-384, and P-521 [..]. DeserializePublicKey() performs the
             * uncompressed Octet-String-to-Elliptic-Curve-Point conversion.
             */
            if (pkEncoded[0] != 0x04) // "0x04" is the marker for an uncompressed encoding
            {
                throw new IllegalArgumentException("'pkEncoded' has invalid format");
            }

            ECPoint G = domainParams.getCurve().decodePoint(pkEncoded);
            return new ECPublicKeyParameters(G, domainParams);
        case HPKE.kem_X448_SHA512:
            return new X448PublicKeyParameters(pkEncoded);
        case HPKE.kem_X25519_SHA256:
            return new X25519PublicKeyParameters(pkEncoded);
        default:
            throw new IllegalStateException("invalid kem id") {
    }
    }

    public func DeserializePrivateKey(skEncoded: Array<Int8>, pkEncoded: Array<Int8>): AsymmetricCipherKeyPair {
    if (skEncoded == null)        {
            throw new NullPointerException("'skEncoded' cannot be null") {
    }
    if (skEncoded.size != Nsk)        {
            throw new IllegalArgumentException("'skEncoded' has invalid length") {
    }
    var pubParam: AsymmetricKeyParameter? = null
    if (pkEncoded != null)        {
            pubParam = DeserializePublicKey(pkEncoded) {
    }
    match (kemId)        {
        case HPKE.kem_P256_SHA256:
        case HPKE.kem_P384_SHA384:
        case HPKE.kem_P521_SHA512:
            /*
             * RFC 9180 7.1.2. For P-256, P-384, and P-521 [..]. DeserializePrivateKey() performs the Octet-
             * String-to-Field-Element conversion according to [SECG].
             */
            BigInteger d = BigInt(1, skEncoded);
            ECPrivateKeyParameters ec = new ECPrivateKeyParameters(d, domainParams);

            if (pubParam == null)
            {
                ECPoint Q = new FixedPointCombMultiplier().multiply(domainParams.getG(), ((ECPrivateKeyParameters)ec).getD());
                pubParam = new ECPublicKeyParameters(Q, domainParams);
            }
            return new AsymmetricCipherKeyPair(pubParam, ec);
        case HPKE.kem_X448_SHA512:
            X448PrivateKeyParameters x448 = new X448PrivateKeyParameters(skEncoded);
            if (pubParam == null)
            {
                pubParam = x448.generatePublicKey();
            }
            return new AsymmetricCipherKeyPair(pubParam, x448);
        case HPKE.kem_X25519_SHA256:
            X25519PrivateKeyParameters x25519 = new X25519PrivateKeyParameters(skEncoded);
            if (pubParam == null)
            {
                pubParam = x25519.generatePublicKey();
            }
            return new AsymmetricCipherKeyPair(pubParam, x25519);
        default:
            throw new IllegalStateException("invalid kem id") {
    }
    }

    public func validateSk(d: BigInt): Bool {
    let n: BigInt = domainParams.getN()
    let nBitLength: Int64 = n.bitLength()
    let minWeight: Int64 = nBitLength >>> 2
    if (d.compareTo(1) < 0 || (d.compareTo(n) >= 0)) {
        return false
    }
    if (WNafUtil.getNafWeight(d) < minWeight) {
        return false
    }
    return true
    }

    public func GeneratePrivateKey(): AsymmetricCipherKeyPair {
    return kpGen.generateKeyPair()
    // todo: can be replaced with deriveKeyPair(random)
    }

    public func DeriveKeyPair(ikm: Array<Int8>): AsymmetricCipherKeyPair {
    //        if (ikm.length < Nsk)
    //        {
    //            throw new IllegalArgumentException("input keying material should have length at least " + Nsk + " bytes");
    //        }
    let suiteID: Array<Int8> = Arrays.concatenate(Strings.toByteArray("KEM"), Pack.shortToBigEndian(kemId))
    match (kemId)        {
        case HPKE.kem_P256_SHA256:
        case HPKE.kem_P384_SHA384:
        case HPKE.kem_P521_SHA512:
        {
            byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
            byte[] counterArray = new byte[1];
            for (int counter = 0; counter < 256; ++counter)
            {
                counterArray[0] = (byte)counter;
                byte[] bytes = hkdf.LabeledExpand(dkp_prk, suiteID, "candidate", counterArray, Nsk);
                bytes[0] = (byte)(bytes[0] & bitmask);

                // generating keypair
                BigInteger d = BigInt(1, bytes);
                if (validateSk(d))
                {
                    ECPoint Q = new FixedPointCombMultiplier().multiply(domainParams.getG(), d);
                    ECPrivateKeyParameters sk = new ECPrivateKeyParameters(d, domainParams);
                    ECPublicKeyParameters pk = new ECPublicKeyParameters(Q, domainParams);
                    return new AsymmetricCipherKeyPair(pk, sk);
                }
            }
            throw new IllegalStateException("DeriveKeyPairError");
        }
        case HPKE.kem_X448_SHA512:
        {
            byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
            byte[] x448sk = hkdf.LabeledExpand(dkp_prk, suiteID, "sk", null, Nsk);
            X448PrivateKeyParameters x448params = new X448PrivateKeyParameters(x448sk);
            return new AsymmetricCipherKeyPair(x448params.generatePublicKey(), x448params);
        }
        case HPKE.kem_X25519_SHA256:
        {
            byte[] dkp_prk = hkdf.LabeledExtract(null, suiteID, "dkp_prk", ikm);
            byte[] skBytes = hkdf.LabeledExpand(dkp_prk, suiteID, "sk", null, Nsk);
            X25519PrivateKeyParameters sk = new X25519PrivateKeyParameters(skBytes);
            return new AsymmetricCipherKeyPair(sk.generatePublicKey(), sk);
        }
        default:
            throw new IllegalStateException("invalid kem id") {
    }
    }

    public func Decap(enc: Array<Int8>, kpR: AsymmetricCipherKeyPair): Array<Int8> {
    let pkE: AsymmetricKeyParameter = DeserializePublicKey(enc)
    // DH
    // DH
    let secret: Array<Int8> = calculateRawAgreement(rawAgreement, kpR.getPrivate(), pkE)
    let pkRm: Array<Int8> = SerializePublicKey(kpR.getPublic())
    let KEMContext: Array<Int8> = Arrays.concatenate(enc, pkRm)
    return ExtractAndExpand(secret, KEMContext)
    }

    public func AuthDecap(enc: Array<Int8>, kpR: AsymmetricCipherKeyPair, pkS: AsymmetricKeyParameter): Array<Int8> {
    let pkE: AsymmetricKeyParameter = DeserializePublicKey(enc)
    rawAgreement.init(kpR.getPrivate())
    let agreementSize: Int64 = rawAgreement.getAgreementSize()
    let secret: Array<Int8> = Array<Int8>(agreementSize * 2)
    // DH(skR, pkE)
    // DH(skR, pkS)
    skR, pkE)        rawAgreement.calculateAgreement(pkE, secret, 0);skR, pkS)        rawAgreement.calculateAgreement(pkS, secret, agreementSize);        byte[] pkRm = SerializePublicKey(kpR.getPublic());        byte[] pkSm = SerializePublicKey(pkS);        byte[] KEMContext = Arrays.concatenate(enc, pkRm, pkSm);        return ExtractAndExpand(secret, KEMContext)
    }

    public func ExtractAndExpand(dh: Array<Int8>, kemContext: Array<Int8>): Array<Int8> {
    let suiteID: Array<Int8> = Arrays.concatenate(Strings.toByteArray("KEM"), Pack.shortToBigEndian(kemId))
    let eae_prk: Array<Int8> = hkdf.LabeledExtract(null, suiteID, "eae_prk", dh)
    return hkdf.LabeledExpand(eae_prk, suiteID, "shared_secret", kemContext, Nsecret)
    }

    static public func calculateRawAgreement(rawAgreement: RawAgreement, privateKey: AsymmetricKeyParameter, publicKey: AsymmetricKeyParameter): Array<Int8> {
    rawAgreement.init(privateKey)
    let z: Array<Int8> = Array<Int8>(rawAgreement.getAgreementSize())
    rawAgreement.calculateAgreement(publicKey, z, 0)
    return z
    }

    static public func getDomainParameters(curveName: String): ECDomainParameters {
    return new ECDomainParameters(CustomNamedCurves.getByName(curveName))
    }

    static public func getSecureRandom(): SecureRandom {
    return CryptoServicesRegistrar.getSecureRandom()
    }

}