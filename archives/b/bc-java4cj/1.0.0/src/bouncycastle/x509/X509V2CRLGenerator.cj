// X509V2CRLGenerator.cj — 自动翻译
// 源: org.bouncycastle.x509.X509V2CRLGenerator
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V2TBSCertListGenerator
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::asn1::x509::X509ExtensionsGenerator
use bouncycastle::asn1::x509::X509Name
use bouncycastle::jce::provider::X509CRLObject
use std::collection
use std::io
use std::math
use std::security

class to {

    public func reset() {
    tbsGen = new V2TBSCertListGenerator()
    extGenerator.reset()
    }

    public func setIssuerDN(issuer: X509Name) {
    tbsGen.setIssuer(issuer)
    }

    public func setThisUpdate(date: Date) {
    tbsGen.setThisUpdate(new Time(date))
    }

    public func setNextUpdate(date: Date) {
    tbsGen.setNextUpdate(new Time(date))
    }

    public func addCRLEntry(userCertificate: BigInt, revocationDate: Date, reason: Int64) {
    tbsGen.addCRLEntry(new ASN1Integer(userCertificate), new Time(revocationDate), reason)
    }

    public func addCRL(other: X509CRL) {
    let revocations: HashSet = other.getRevokedCertificates()
    if (revocations != null)        {
            Iterator it = revocations.iterator();
            while (it.hasNext())
            {
                X509CRLEntry entry = (X509CRLEntry)it.next();

                ASN1InputStream aIn = new ASN1InputStream(entry.getEncoded());

                try
                {
                    tbsGen.addCRLEntry(ASN1Sequence.getInstance(aIn.readObject()));
                }
                catch (IOException e)
                {
                    throw new CRLException("exception processing encoding of CRL: " + e.toString()) {
        ;
                }
            }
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

    public func addExtension(oid: String, critical: Bool, value: ASN1Encodable) {
    this.addExtension(new ASN1ObjectIdentifier(oid), critical, value)
    }

    public func generateX509CRL(key: PrivateKey): X509CRL {
    try        {
            return generateX509CRL(key, "BC", null);
        }
    catch (NoSuchProviderException e)        {
            throw new SecurityException("BC provider not installed!");
        }
    }

    public func generate(key: PrivateKey): X509CRL {
    return generate(key, (SecureRandom)null)
    }

    public func generateCertList(): TBSCertList {
    if (!extGenerator.size == 0)        {
            tbsGen.setExtensions(extGenerator.generate()) {
    }
    return tbsGen.generateTBSCertList()
    }

    public func generateJcaObject(tbsCrl: TBSCertList, signature: Array<Int8>): X509CRL {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(tbsCrl)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    return new X509CRLObject(CertificateList.getInstance(new DERSequence(v)))
    }

    public func getSignatureAlgNames(): Iterator {
    return X509Util.getAlgNames()
    }

    public func getCause(): Error {
    return cause
    }

}