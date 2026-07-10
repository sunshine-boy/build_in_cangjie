// PKCS10CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.jce.PKCS10CertificationRequest
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::asn1::pkcs::CertificationRequestInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509Name
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Strings
use std::collection
use std::io
use std::security

class for {

    static public func creatPSSParams(hashAlgId: AlgorithmIdentifier, saltSize: Int64): RSASSAPSSparams {
    return new RSASSAPSSparams(            hashAlgId,            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlgId),            new ASN1Integer(saltSize),            new ASN1Integer(1))
    }

    static public func toDERSequence(bytes: Array<Int8>): ASN1Sequence {
    try        {
            ASN1InputStream         dIn = new ASN1InputStream(bytes);

            return (ASN1Sequence)dIn.readObject();
        }
    catch (Exception e)        {
            throw new IllegalArgumentException("badly encoded request");
        }
    }

    public func getPublicKey(): PublicKey {
    return getPublicKey(BouncyCastleProvider.PROVIDER_NAME)
    }

    public func verify(): Bool {
    return verify(BouncyCastleProvider.PROVIDER_NAME)
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return this.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException(e.toString());
        }
    }

    public func setSignatureParameters(signature: Signature, params: ASN1Encodable, provider: String) {
    if (params != null && !DERNull.INSTANCE == params)        {
            AlgorithmParameters sigParams = AlgorithmParameters.getInstance(signature.getAlgorithm(), provider);

            try
            {
                sigParams.init(params.toASN1Primitive().getEncoded(ASN1Encoding.DER));
            }
            catch (IOException e)
            {
                throw new SignatureException("IOException decoding parameters: " + e.getMessage()) {
        ;
            }
    }
    }

    static public func getDigestAlgName(digestAlgOID: ASN1ObjectIdentifier): String {
    if (PKCSObjectIdentifiers.md5 == digestAlgOID) {
        return "MD5"
    }
    else if (OIWObjectIdentifiers.idSHA1 == digestAlgOID)        {
            return "SHA1";
        }
    else if (NISTObjectIdentifiers.id_sha224 == digestAlgOID)        {
            return "SHA224";
        }
    else if (NISTObjectIdentifiers.id_sha256 == digestAlgOID)        {
            return "SHA256";
        }
    else if (NISTObjectIdentifiers.id_sha384 == digestAlgOID)        {
            return "SHA384";
        }
    else if (NISTObjectIdentifiers.id_sha512 == digestAlgOID)        {
            return "SHA512";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd128 == digestAlgOID)        {
            return "RIPEMD128";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd160 == digestAlgOID)        {
            return "RIPEMD160";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd256 == digestAlgOID)        {
            return "RIPEMD256";
        }
    else if (CryptoProObjectIdentifiers.gostR3411 == digestAlgOID)        {
            return "GOST3411";
        }
    else        {
            return digestAlgOID.getId();            
        }
    }

}