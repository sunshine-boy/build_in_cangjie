// X509V1CertificateGenerator.cj — 自动翻译
// 源: org.bouncycastle.x509.X509V1CertificateGenerator
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V1TBSCertificateGenerator
use bouncycastle::asn1::x509::X509Name
use bouncycastle::jce::provider::X509CertificateObject
use std::collection
use std::io
use std::math
use std::security

class to {

    public func reset() {
    tbsGen = new V1TBSCertificateGenerator()
    }

    public func setSerialNumber(serialNumber: BigInt) {
    if (serialNumber.compareTo(BigInteger.ZERO) <= 0)        {
            throw new IllegalArgumentException("serial number must be a positive integer") {
    }
    tbsGen.setSerialNumber(new ASN1Integer(serialNumber))
    }

    public func setIssuerDN(issuer: X509Name) {
    tbsGen.setIssuer(issuer)
    }

    public func setNotBefore(date: Date) {
    tbsGen.setStartDate(new Time(date))
    }

    public func setNotAfter(date: Date) {
    tbsGen.setEndDate(new Time(date))
    }

    public func setSubjectDN(subject: X509Name) {
    tbsGen.setSubject(subject)
    }

    public func setPublicKey(key: PublicKey) {
    try        {
            tbsGen.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(key.getEncoded()));
        }
    catch (Exception e)        {
            throw new IllegalArgumentException("unable to process key - " + e.toString());
        }
    }

    public func setSignatureAlgorithm(signatureAlgorithm: String) {
    this.signatureAlgorithm = signatureAlgorithm
    try        {
            sigOID = X509Util.getAlgorithmOID(signatureAlgorithm);
        }
    catch (Exception e)        {
            throw new IllegalArgumentException("Unknown signature type requested");
        }
    sigAlgId = X509Util.getSigAlgID(sigOID, signatureAlgorithm)
    tbsGen.setSignature(sigAlgId)
    }

    public func generateX509Certificate(key: PrivateKey): X509Certificate {
    try        {
            return generateX509Certificate(key, "BC", null);
        }
    catch (NoSuchProviderException e)        {
            throw new SecurityException("BC provider not installed!");
        }
    }

    public func generate(key: PrivateKey): X509Certificate {
    return generate(key, (SecureRandom)null)
    }

    public func generateJcaObject(tbsCert: TBSCertificate, signature: Array<Int8>): X509Certificate {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(tbsCert)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    try        {
            return new X509CertificateObject(Certificate.getInstance(new DERSequence(v)));
        }
    catch (CertificateParsingException e)        {
            throw new ExtCertificateEncodingException("exception producing certificate object", e);
        }
    }

    public func getSignatureAlgNames(): Iterator {
    return X509Util.getAlgNames()
    }

}