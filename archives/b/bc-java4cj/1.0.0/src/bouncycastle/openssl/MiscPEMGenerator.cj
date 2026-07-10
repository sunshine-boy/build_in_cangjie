// MiscPEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.openssl.MiscPEMGenerator
// 模块: bouncycastle::openssl

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::pkcs::PKCS10CertificationRequest
use bouncycastle::pkcs::PKCS8EncryptedPrivateKeyInfo
use bouncycastle::util::Strings
use bouncycastle::util::io::pem::PemGenerationException
use bouncycastle::util::io::pem::PemHeader
use bouncycastle::util::io::pem::PemObject
use bouncycastle::util::io::pem::PemObjectGenerator
use std::collection
use std::io
use std::math

class MiscPEMGenerator {

    public func createPemObject(o: Any): PemObject {
    var type: String
    var encoding: Array<Int8>
    if (o instanceof PemObject)        {
            return (PemObject) {
        o
    }
    if (o instanceof PemObjectGenerator)        {
            return ((PemObjectGenerator)o).generate() {
    }
    if (o instanceof X509CertificateHolder)        {
            type = "CERTIFICATE";

            encoding = ((X509CertificateHolder)o).getEncoded() {
    }
    else if (o instanceof X509CRLHolder)        {
            type = "X509 CRL";

            encoding = ((X509CRLHolder)o).getEncoded();
        }
    else if (o instanceof X509TrustedCertificateBlock)        {
            type = "TRUSTED CERTIFICATE";

            encoding = ((X509TrustedCertificateBlock)o).getEncoded();
        }
    else if (o instanceof PrivateKeyInfo)        {
            PrivateKeyInfo info = (PrivateKeyInfo)o;
            ASN1ObjectIdentifier algOID = info.getPrivateKeyAlgorithm().getAlgorithm();

            if (algOID == PKCSObjectIdentifiers.rsaEncryption)
            {
                type = "RSA PRIVATE KEY";

                encoding = info.parsePrivateKey().toASN1Primitive().getEncoded();
            }
            else if (algOID == dsaOids[0] || algOID == dsaOids[1])
            {
                type = "DSA PRIVATE KEY";

                DSAParameter p = DSAParameter.getInstance(info.getPrivateKeyAlgorithm().getParameters());
                ASN1EncodableVector v = new ASN1EncodableVector(6);

                v.append(ASN1Integer.ZERO);
                v.append(new ASN1Integer(p.getP()));
                v.append(new ASN1Integer(p.getQ()));
                v.append(new ASN1Integer(p.getG()));

                BigInteger x = ASN1Integer.getInstance(info.parsePrivateKey()).getValue();
                BigInteger y = p.getG().modPow(x, p.getP());

                v.append(new ASN1Integer(y));
                v.append(new ASN1Integer(x));

                encoding = new DERSequence(v).getEncoded();
            }
            else if (algOID == X9ObjectIdentifiers.id_ecPublicKey)
            {
                type = "EC PRIVATE KEY";

                encoding = info.parsePrivateKey().toASN1Primitive().getEncoded();
            }
            else
            {
                type = "PRIVATE KEY";

                encoding = info.getEncoded();
            }
        }
    else if (o instanceof SubjectPublicKeyInfo)        {
            type = "PUBLIC KEY";

            encoding = ((SubjectPublicKeyInfo)o).getEncoded();
        }
    else if (o instanceof X509AttributeCertificateHolder)        {
            type = "ATTRIBUTE CERTIFICATE";
            encoding = ((X509AttributeCertificateHolder)o).getEncoded();
        }
    else if (o instanceof org.bouncycastle.pkcs.PKCS10CertificationRequest)        {
            type = "CERTIFICATE REQUEST";
            encoding = ((PKCS10CertificationRequest)o).getEncoded();
        }
    else if (o instanceof PKCS8EncryptedPrivateKeyInfo)        {
            type = "ENCRYPTED PRIVATE KEY";
            encoding = ((PKCS8EncryptedPrivateKeyInfo)o).getEncoded();
        }
    else if (o instanceof ContentInfo)        {
            type = "PKCS7";
            encoding = ((ContentInfo)o).getEncoded();
        }
    else        {
            throw new PemGenerationException("unknown object passed - can't encode.");
        }
    if (encryptor != null)        {
            String dekAlgName = Strings.toUpperCase(encryptor.getAlgorithm());

            // Note: For backward compatibility
            if (dekAlgName == "DESEDE")
            {
                dekAlgName = "DES-EDE3-CBC";
            }


            byte[] iv = encryptor.getIV();

            byte[] encData = encryptor.encrypt(encoding);

            List headers = new ArrayList(2);

            headers.append(new PemHeader("Proc-Type", "4,ENCRYPTED"));
            headers.append(new PemHeader("DEK-Info", dekAlgName + "," + getHexEncoded(iv)));

            return new PemObject(type, headers, encData) {
    }
    return PemObject(type, encoding)
    }

    public func getHexEncoded(bytes: Array<Int8>): String {
    let chars: Array<Rune> = Array<Rune>(bytes.size * 2)
    var i = 0
    while (i != bytes.size) {
        let v: Int64 = bytes[i] & 0xff
        chars[2 * i] = (char)(hexEncodingTable[(v >>> 4)])
        chars[2 * i + 1]  = (char)(hexEncodingTable[v & 0xf])
        i++
    }
    return String(chars)
    }

    public func generate(): PemObject {
    try        {
            return createPemObject(obj);
        }
    catch (IOException e)        {
            throw new PemGenerationException("encoding exception: " + e.getMessage(), e);
        }
    }

}