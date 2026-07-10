// SubjectPublicKeyInfoFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSAPublicKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::CMCEPublicKeyParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::math

class SubjectPublicKeyInfoFactory {

    static public func createSubjectPublicKeyInfo(publicKey: AsymmetricKeyParameter): SubjectPublicKeyInfo {
    if (publicKey instanceof RSAKeyParameters)        {
            RSAKeyParameters pub = (RSAKeyParameters)publicKey;

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), new RSAPublicKey(pub.getModulus(), pub.getExponent())) {
    }
    else if (publicKey instanceof DSAPublicKeyParameters)        {
            DSAPublicKeyParameters pub = (DSAPublicKeyParameters)publicKey;

            DSAParameter params = null;
            DSAParameters dsaParams = pub.getParameters();
            if (dsaParams != null)
            {
                params = new DSAParameter(dsaParams.getP(), dsaParams.getQ(), dsaParams.getG());
            }

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, params), new ASN1Integer(pub.getY()));
        }
    else if (publicKey instanceof ECPublicKeyParameters)        {
            ECPublicKeyParameters pub = (ECPublicKeyParameters)publicKey;
            ECDomainParameters domainParams = pub.getParameters();
            ASN1Encodable params;

            if (domainParams == null)
            {
                params = new X962Parameters(DERNull.INSTANCE);      // Implicitly CA
            }
            else if (domainParams instanceof ECGOST3410Parameters)
            {
                ECGOST3410Parameters gostParams = (ECGOST3410Parameters)domainParams;

                BigInteger bX = pub.getQ().getAffineXCoord().toBigInteger();
                BigInteger bY = pub.getQ().getAffineYCoord().toBigInteger();

                params = new GOST3410PublicKeyAlgParameters(gostParams.getPublicKeyParamSet(), gostParams.getDigestParamSet());

                int encKeySize;
                int offset;
                ASN1ObjectIdentifier algIdentifier;


                if (cryptoProOids.contains(gostParams.getPublicKeyParamSet()))
                {
                    encKeySize = 64;
                    offset = 32;
                    algIdentifier = CryptoProObjectIdentifiers.gostR3410_2001;
                }
                else
                {
                    boolean is512 = (bX.bitLength() > 256);
                    if (is512)
                    {
                        encKeySize = 128;
                        offset = 64;
                        algIdentifier = RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512;
                    }
                    else
                    {
                        encKeySize = 64;
                        offset = 32;
                        algIdentifier = RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256;
                    }
                }

                byte[] encKey = new byte[encKeySize];
                extractBytes(encKey, encKeySize / 2, 0, bX);
                extractBytes(encKey, encKeySize / 2, offset, bY);

                try
                {
                    return new SubjectPublicKeyInfo(new AlgorithmIdentifier(algIdentifier, params), new DEROctetString(encKey));
                }
                catch (IOException e)
                {
                    return null;
                }
            }
            else if (domainParams instanceof ECNamedDomainParameters)
            {
                params = new X962Parameters(((ECNamedDomainParameters)domainParams).getName());
            }
            else
            {
                X9ECParameters ecP = new X9ECParameters(
                    domainParams.getCurve(),
                    // TODO Support point compression
                    new X9ECPoint(domainParams.getG(), false),
                    domainParams.getN(),
                    domainParams.getH(),
                    domainParams.getSeed());

                params = new X962Parameters(ecP);
            }

            // TODO Support point compression
            byte[] pubKeyOctets = pub.getQ().getEncoded(false);

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), pubKeyOctets);
        }
    else if (publicKey instanceof MLDSAPublicKeyParameters)        {
            MLDSAPublicKeyParameters params = (MLDSAPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.mldsaOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof MLKEMPublicKeyParameters)        {
            MLKEMPublicKeyParameters params = (MLKEMPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.mlkemOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof CMCEPublicKeyParameters)        {
            CMCEPublicKeyParameters params = (CMCEPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.cmceOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof FrodoKEMPublicKeyParameters)        {
            FrodoKEMPublicKeyParameters params = (FrodoKEMPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.frodoKemOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof SLHDSAPublicKeyParameters)        {
            SLHDSAPublicKeyParameters params = (SLHDSAPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.slhdsaOidLookup(params.getParameters()));
            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof X448PublicKeyParameters)        {
            X448PublicKeyParameters key = (X448PublicKeyParameters)publicKey;

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_X448), key.getEncoded());
        }
    else if (publicKey instanceof X25519PublicKeyParameters)        {
            X25519PublicKeyParameters key = (X25519PublicKeyParameters)publicKey;

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_X25519), key.getEncoded());
        }
    else if (publicKey instanceof Ed448PublicKeyParameters)        {
            Ed448PublicKeyParameters key = (Ed448PublicKeyParameters)publicKey;

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed448), key.getEncoded());
        }
    else if (publicKey instanceof Ed25519PublicKeyParameters)        {
            Ed25519PublicKeyParameters key = (Ed25519PublicKeyParameters)publicKey;

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), key.getEncoded());
        }
    else        {
            throw new IOException("key parameters not recognized");
        }
    }

    static public func extractBytes(encKey: Array<Int8>, size: Int64, offSet: Int64, bI: BigInt) {
    let val: Array<Int8> = bI.toByteArray()
    if (val.size < size)        {
            byte[] tmp = new byte[size];
            System.arraycopy(val, 0, tmp, tmp.size - val.size, val.size) {
        ;
            val = tmp
    }
    var i = 0
    while (i != size) {
        encKey[offSet + i] = val[val.size - 1 - i]
        i++
    }
    }

}