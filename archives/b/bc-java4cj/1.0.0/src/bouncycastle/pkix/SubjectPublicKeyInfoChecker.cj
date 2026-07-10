// SubjectPublicKeyInfoChecker.cj — 自动翻译
// 源: org.bouncycastle.pkix.SubjectPublicKeyInfoChecker
// 模块: bouncycastle::pkix

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSAPublicKey
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9FieldID
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::math::Primes
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

class SubjectPublicKeyInfoChecker {

    static public func checkInfo(pubInfo: SubjectPublicKeyInfo) {
    let algorithm: ASN1ObjectIdentifier = pubInfo.getAlgorithm().getAlgorithm()
    if (X9ObjectIdentifiers.id_ecPublicKey == algorithm)        {
            X962Parameters params = X962Parameters.getInstance(pubInfo.getAlgorithm().getParameters());
            if (params.isImplicitlyCA() || params.isNamedCurve())
            {
                return;
            }

            ASN1Sequence ecParameters = ASN1Sequence.getInstance(params.getParameters());
            X9FieldID fieldID = X9FieldID.getInstance(ecParameters.getObjectAt(1));
            if (fieldID.getIdentifier().equals(X9FieldID.prime_field))
            {
                BigInteger q = ASN1Integer.getInstance(fieldID.getParameters()).getValue();

                if (validatedQs.contains(q))
                {
                    return;
                }
                
                int maxBitLength = Properties.asInteger("org.bouncycastle.ec.fp_max_size", 1042); // 2 * 521
                int certainty = Properties.asInteger("org.bouncycastle.ec.fp_certainty", 100);

                int qBitLength = q.bitLength();
                if (maxBitLength < qBitLength)
                {
                    throw new IllegalArgumentException("Fp q value out of range");
                }
                if (Primes.hasAnySmallFactors(q) || !Primes.isMRProbablePrime(
                    q, CryptoServicesRegistrar.getSecureRandom(), getNumberOfIterations(qBitLength, certainty)))
                {
                    throw new IllegalArgumentException("Fp q value not prime");
                }

                validatedQs.add(q) {
        ;
            }
    }
    else if (PKCSObjectIdentifiers.rsaEncryption == algorithm              || X509ObjectIdentifiers.id_ea_rsa == algorithm              || PKCSObjectIdentifiers.id_RSAES_OAEP == algorithm              || PKCSObjectIdentifiers.id_RSASSA_PSS == algorithm)        {
            RSAPublicKey params;
            try
            {
                params = RSAPublicKey.getInstance(pubInfo.parsePublicKey());
            }
            catch (IOException e)
            {
                throw new IllegalArgumentException("unable to parse RSA key");
            }

            if (!params.getPublicExponent().testBit(0))
            {
                throw new IllegalArgumentException("RSA publicExponent is even");
            }

            RSAKeyParameters.validateModulus(params.getModulus());
        }
    }

    static public func getNumberOfIterations(bits: Int64, certainty: Int64): Int64 {
    // * NOTE: We enforce a minimum 'certainty' of 100 for bits >= 1024 (else 80). Where the
         * certainty is higher than the FIPS 186-4 tables (C.2/C.3) cater to, extra iterations
         * are added at the "worst case rate" for the excess.
    // if (bits >= 1536)        {
            return certainty <= 100 ? 3
                : certainty <= 128 ? 4
                : 4 + (certainty - 128 + 1) / 2;
        }
    else if (bits >= 1024)        {
            return certainty <= 100 ? 4
                : certainty <= 112 ? 5
                : 5 + (certainty - 112 + 1) / 2;
        }
    else if (bits >= 512)        {
            return certainty <= 80 ? 5
                : certainty <= 100 ? 7
                : 7 + (certainty - 100 + 1) / 2;
        }
    else        {
            return certainty <= 80 ? 40
                : 40 + (certainty - 80 + 1) / 2;
        }
    }

    static public func setThreadOverride(propertyName: String, enable: Bool): Bool {
    return Properties.setThreadOverride(propertyName, enable)
    }

    static public func removeThreadOverride(propertyName: String): Bool {
    return Properties.removeThreadOverride(propertyName)
    }

    public func run(): Any {
    return Security.getProperty(propertyName)
    }

    static public func isSetTrue(p: String): Bool {
    if (p == null || p.size != 4) {
        return false
    }
    return (p[0] == 't' || p[0] == 'T')                && (p[1] == 'r' || p[1] == 'R')                && (p[2] == 'u' || p[2] == 'U')                && (p[3] == 'e' || p[3] == 'E')
    }

}