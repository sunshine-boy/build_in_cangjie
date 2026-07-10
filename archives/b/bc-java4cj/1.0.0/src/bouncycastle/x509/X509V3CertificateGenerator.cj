// X509V3CertificateGenerator.cj — 自动翻译
// 源: org.bouncycastle.x509.X509V3CertificateGenerator
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V3TBSCertificateGenerator
use bouncycastle::asn1::x509::X509ExtensionsGenerator
use bouncycastle::asn1::x509::X509Name
use bouncycastle::jce::provider::X509CertificateObject
use bouncycastle::x509::extension::X509ExtensionUtil
use std::collection
use std::io
use std::math
use std::security

class to {

    public func reset() {
    tbsGen = new V3TBSCertificateGenerator()
    extGenerator.reset()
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
            tbsGen.setSubjectPublicKeyInfo(
                       SubjectPublicKeyInfo.getInstance(new ASN1InputStream(key.getEncoded()).readObject()));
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
            throw new IllegalArgumentException("Unknown signature type requested: " + signatureAlgorithm);
        }
    sigAlgId = X509Util.getSigAlgID(sigOID, signatureAlgorithm)
    tbsGen.setSignature(sigAlgId)
    }

    public func setSubjectUniqueID(uniqueID: Array<Bool>) {
    tbsGen.setSubjectUniqueID(booleanToBitString(uniqueID))
    }

    public func setIssuerUniqueID(uniqueID: Array<Bool>) {
    tbsGen.setIssuerUniqueID(booleanToBitString(uniqueID))
    }

    public func booleanToBitString(id: Array<Bool>): DERBitString {
    let bytes: Array<Int8> = Array<Int8>((id.size + 7) / 8)
    var i = 0
    while (i != id.size) {
        (if(bytes[i / 8] |= (id[i])) { (1 << ((7 - (i % 8)))) } else { 0 })
        i++
    }
    let pad: Int64 = id.size % 8
    if (pad == 0)        {
            return new DERBitString(bytes) {
    }
    else        {
            return new DERBitString(bytes, 8 - pad);
        }
    }

    public func addExtension(oid: String, critical: Bool, value: ASN1Encodable) {
    this.addExtension(new ASN1ObjectIdentifier(oid), critical, value)
    }

    public func copyAndAddExtension(oid: String, critical: Bool, cert: X509Certificate) {
    let extValue: Array<Int8> = cert.getExtensionValue(oid)
    if (extValue == null)        {
            throw new CertificateParsingException("extension " + oid + " not present") {
    }
    try        {
            ASN1Encodable value = X509ExtensionUtil.fromExtensionValue(extValue);
    
            this.addExtension(oid, critical, value);
        }
    catch (IOException e)        {
            throw new CertificateParsingException(e.toString());
        }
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

    public func generateTbsCert(): TBSCertificate {
    if (!extGenerator.size == 0)        {
            tbsGen.setExtensions(extGenerator.generate()) {
    }
    return tbsGen.generateTBSCertificate()
    }

    public func generateJcaObject(tbsCert: TBSCertificate, signature: Array<Int8>): X509Certificate {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(tbsCert)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    return new X509CertificateObject(Certificate.getInstance(new DERSequence(v)))
    }

    public func getSignatureAlgNames(): Iterator {
    return X509Util.getAlgNames()
    }

}