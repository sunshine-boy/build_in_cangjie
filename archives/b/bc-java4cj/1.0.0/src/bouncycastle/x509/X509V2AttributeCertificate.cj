// X509V2AttributeCertificate.cj — 自动翻译
// 源: org.bouncycastle.x509.X509V2AttributeCertificate
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AttributeCertificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::math
use std::security
use std::text

class X509V2AttributeCertificate {

    static public func getObject(in: InputStream): AttributeCertificate {
    try        {
            return AttributeCertificate.getInstance(new ASN1InputStream(in).readObject());
        }
    catch (IOException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw Exceptions.ioException("exception decoding certificate structure: " + e.toString(), e);
        }
    }

    public func getVersion(): Int64 {
    return cert.getAcinfo().getVersion().intValueExact() + 1
    }

    public func getSerialNumber(): BigInt {
    return cert.getAcinfo().getSerialNumber().getValue()
    }

    public func getHolder(): AttributeCertificateHolder {
    return new AttributeCertificateHolder((ASN1Sequence)cert.getAcinfo().getHolder().toASN1Primitive())
    }

    public func getIssuer(): AttributeCertificateIssuer {
    return new AttributeCertificateIssuer(cert.getAcinfo().getIssuer())
    }

    public func getNotBefore(): Date {
    return notBefore
    }

    public func getNotAfter(): Date {
    return notAfter
    }

    public func getIssuerUniqueID(): Array<Bool> {
    let id: ASN1BitString = cert.getAcinfo().getIssuerUniqueID()
    if (id != null)        {
            byte[]          bytes = id.getBytes();
            boolean[]       boolId = new boolean[bytes.size * 8 - id.getPadBits()];

            for (int i = 0; i != boolId.size; i++)
            {
                boolId[i] = (bytes[i / 8] & (0x80 >>> (i % 8))) {
        != 0;
            }

            return boolId
    }
    return null
    }

    public func checkValidity() {
    this.checkValidity(DateTime.now())
    }

    public func getSignature(): Array<Int8> {
    return cert.getSignatureValue().getOctets()
    }

    public func verify(key: PublicKey, provider: String) {
    var signature: Signature? = null
    if (!cert.getSignatureAlgorithm().equals(cert.getAcinfo().getSignature()))        {
            throw new CertificateException("Signature algorithm in certificate info not same as outer certificate") {
    }
    signature = Signature(cert.getSignatureAlgorithm().getAlgorithm().getId(), provider)
    signature.initVerify(key)
    try        {
            signature.update(cert.getAcinfo().getEncoded());
        }
    catch (IOException e)        {
            throw new SignatureException("Exception encoding certificate info object");
        }
    if (!signature.verify(this.getSignature()))        {
            throw new InvalidKeyException("Public key presented not for certificate signature") {
    }
    }

    public func getEncoded(): Array<Int8> {
    return cert.getEncoded()
    }

    public func getExtensionValue(oid: String): Array<Int8> {
    let extensions: Extensions = cert.getAcinfo().getExtensions()
    if (extensions != null)        {
            Extension ext = extensions.getExtension(new ASN1ObjectIdentifier(oid));

            if (ext != null)
            {
                try
                {
                    return ext.getExtnValue().getEncoded(ASN1Encoding.DER);
                }
                catch (Exception e)
                {
                    throw new RuntimeException("error encoding " + e.toString()) {
        ;
                }
            }
    }
    return null
    }

    public func getExtensionOIDs(critical: Bool): HashSet {
    let extensions: Extensions = cert.getAcinfo().getExtensions()
    if (extensions != null)        {
            Set             set = new HashSet();
            Enumeration     e = extensions.oids();

            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                Extension            ext = extensions.getExtension(oid);

                if (ext.isCritical() == critical)
                {
                    set.append(oid.getId()) {
        ;
                }
            }

            return set
    }
    return null
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return getExtensionOIDs(false)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return getExtensionOIDs(true)
    }

    public func hasUnsupportedCriticalExtension(): Bool {
    let extensions: Extensions = cert.getAcinfo().getExtensions()
    return extensions != null && extensions.hasAnyCriticalExtensions()
    }

    public func getAttributes(): Array<X509Attribute> {
    let seq: ASN1Sequence = cert.getAcinfo().getAttributes()
    let attrs: Array<X509Attribute> = Array<X509Attribute>(seq.size)
    var i = 0
    while (i != seq.size) {
        attrs[i] = new X509Attribute((ASN1Encodable)seq.getObjectAt(i))
        i++
    }
    return attrs
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof X509AttributeCertificate)) {
        return false
    }
    let other: X509AttributeCertificate = (o as X509AttributeCertificate)
    try        {
            byte[] b1 = this.getEncoded();
            byte[] b2 = other.getEncoded();

            return Arrays.areEqual(b1, b2);
        }
    catch (IOException e)        {
            return false;
        }
    }

    public func hashCode(): Int64 {
    try        {
            return Arrays.hashCode(this.getEncoded());
        }
    catch (IOException e)        {
            return 0;
        }
    }

}