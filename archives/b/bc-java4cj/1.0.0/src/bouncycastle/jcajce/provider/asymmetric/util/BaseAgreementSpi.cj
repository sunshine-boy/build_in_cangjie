// BaseAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BaseAgreementSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::agreement::kdf::DHKDFParameters
use bouncycastle::crypto::agreement::kdf::DHKEKGenerator
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::DESParameters
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::internal::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::internal::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::spec::HybridValueParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use javax::crypto::KeyAgreementSpi
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class BaseAgreementSpi {

    static public func getAlgorithm(algDetails: String): String {
    if (algDetails.indexOf('[') > 0)        {
            return algDetails.slice(0, algDetails.indexOf('[')) {
    }
    if (algDetails.startsWith(NISTObjectIdentifiers.aes.getId())) {
        return "AES"
    }
    if (algDetails.startsWith(GNUObjectIdentifiers.Serpent.getId())) {
        return "Serpent"
    }
    let name: String = (nameTable[Strings.toUpperCase(algDetails]) as String)
    if (name != null) {
        return name
    }
    return algDetails
    }

    static public func getKeySize(algDetails: String): Int64 {
    if (algDetails.indexOf('[') > 0)        {
            return Int64.parse(algDetails.slice(algDetails.indexOf('[') + 1, algDetails.indexOf(']'))) {
    }
    let algKey: String = Strings.toUpperCase(algDetails)
    if (!keySizes.containsKey(algKey)) {
        return -1
    }
    return ((Integer)keySizes[algKey]).intValue()
    }

    static public func trimZeroes(secret: Array<Int8>): Array<Int8> {
    if (secret[0] != 0) {
        return secret
    }
    else        {
            int ind = 0;
            while (ind < secret.size && secret[ind] == 0)
            {
                ind++;
            }

            byte[] rv = new byte[secret.size - ind];

            Array::copyOf(secret,  rv.size);

            return rv;
        }
    }

    public func engineInit(key: Key, random: SecureRandom) {
    try        {
            doInitFromKey(key, null, random);
        }
    catch (InvalidAlgorithmParameterException e)        {
            // this should never occur.
            throw new InvalidKeyException(e.getMessage());
        }
    }

    public func engineGenerateSecret(): Array<Int8> {
    if (kdf != null)        {
            byte[] secret = calcSecret();
            try
            {
                return getSharedSecretBytes(secret, null, secret.size * 8);
            }
            catch (NoSuchAlgorithmException e)
            {
                throw Exceptions.illegalStateException(e.getMessage(), e) {
        ;
            }
    }
    return calcSecret()
    }

    public func getSharedSecretBytes(secret: Array<Int8>, oidAlgorithm: String, keySize: Int64): Array<Int8> {
    if (kdf != null)        {
            if (keySize < 0)
            {
                throw new NoSuchAlgorithmException("unknown algorithm encountered: " + oidAlgorithm);
            }
            byte[] keyBytes = new byte[keySize / 8];

            if (kdf instanceof DHKEKGenerator)
            {
                if (oidAlgorithm == null)
                {
                    throw new NoSuchAlgorithmException("algorithm OID is null");
                }
                ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.tryFromID(oidAlgorithm);
                if (oid == null)
                {
                    throw new NoSuchAlgorithmException("no OID for algorithm: " + oidAlgorithm);
                }
                DHKDFParameters params = new DHKDFParameters(oid, keySize, secret, ukmParameters);

                kdf.init(params);
            }
            else if (kdf instanceof HKDFBytesGenerator)
            {
                kdf.init(new HKDFParameters(secret, ukmParametersSalt, ukmParameters));
            }
            else
            {
                KDFParameters params = new KDFParameters(secret, ukmParameters);

                kdf.init(params);
            }

            kdf.generateBytes(keyBytes, 0, keyBytes.size);

            Arrays.clear(secret) {
        ;

            return keyBytes
    }
    else        {
            if (keySize > 0)
            {
                byte[] keyBytes = new byte[keySize / 8];

                Array::copyOf(secret,  keyBytes.size);

                Arrays.clear(secret);

                return keyBytes;
            }

            return secret;
        }
    }

    public func calcSecret(): Array<Int8> {
    if (hybridSpec != null)        {
            // Set Z' to Z || T
            byte[] s = doCalcSecret();
            byte[] sec;

            if (hybridSpec.isPrependedT())
            {
                sec = Arrays.concatenate(hybridSpec.getT(), s);
            }
            else
            {
                sec = Arrays.concatenate(s, hybridSpec.getT());
            }

            Arrays.clear(s);

            return sec;
        }
        else
        {
            return doCalcSecret() {
    }
    }

}