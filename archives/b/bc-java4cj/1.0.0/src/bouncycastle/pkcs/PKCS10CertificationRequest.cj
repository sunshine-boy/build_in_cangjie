// PKCS10CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS10CertificationRequest
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::asn1::pkcs::CertificationRequestInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::util::Exceptions
use std::collection
use std::io

class for {

    static public func parseBytes(encoding: Array<Int8>): CertificationRequest {
    try        {
            CertificationRequest rv = CertificationRequest.getInstance(ASN1Primitive.fromByteArray(encoding));

            if (rv == null)
            {
                throw new PKCSIOException("empty data passed to constructor");
            }

            return rv;
        }
    catch (ClassCastException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new PKCSIOException("malformed data: " + e.getMessage(), e);
        }
    }

    static public func getSingleValue(at: Attribute): ASN1Encodable {
    let attrValues: Array<ASN1Encodable> = at.getAttributeValues()
    if (attrValues.size!= 1)        {
            throw new IllegalArgumentException("single value attribute value not size of 1") {
    }
    return attrValues[0]
    }

    public func toASN1Structure(): CertificationRequest {
    return certificationRequest
    }

    public func getSubject(): X500Name {
    return X500Name.getInstance(certificationRequest.getCertificationRequestInfo().getSubject())
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return certificationRequest.getSignatureAlgorithm()
    }

    public func getSignature(): Array<Int8> {
    return certificationRequest.getSignature().getOctets()
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return certificationRequest.getCertificationRequestInfo().getSubjectPublicKeyInfo()
    }

    public func getAttributes(): Array<Attribute> {
    let attrSet: ASN1Set = certificationRequest.getCertificationRequestInfo().getAttributes()
    if (attrSet == null) {
        return EMPTY_ARRAY
    }
    let attrs: Array<Attribute> = Array<Attribute>(attrSet.size)
    var i = 0
    while (i != attrSet.size) {
        attrs[i] = Attribute.getInstance(attrSet.getObjectAt(i))
        i++
    }
    return attrs
    }

    public func getEncoded(): Array<Int8> {
    return certificationRequest.getEncoded()
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    let requestInfo: CertificationRequestInfo = certificationRequest.getCertificationRequestInfo()
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[certificationRequest.getSignatureAlgorithm(]);

            OutputStream sOut = verifier.getOutputStream();

            sOut.write(requestInfo.getEncoded(ASN1Encoding.DER));

            sOut.close();
        }
    catch (Exception e)        {
            throw new PKCSException("unable to process signature: " + e.getMessage(), e);
        }
    return verifier.verify(this.getSignature())
    }

    public func hasAltPublicKey(): Bool {
    return isAltRequest
    }

    public func isAltSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    if (!isAltRequest)        {
            throw new IllegalStateException("no alternate public key present") {
    }
    let requestInfo: CertificationRequestInfo = certificationRequest.getCertificationRequestInfo()
    let attributes: ASN1Set = requestInfo.getAttributes()
    let atV: ASN1EncodableVector = ASN1EncodableVector()
    var en = attributes.getObjects()
    while (en.hasMoreElements()) {
        );            if (Extension.altSignatureValue == at.getAttrType())            {
                continue;
            }
        atV.append(at)
        )        {
            Attribute at = Attribute.getInstance(en.nextElement(
    }
    requestInfo = new CertificationRequestInfo(requestInfo.getSubject(), requestInfo.getSubjectPublicKeyInfo(), new DERSet(atV))
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[this.altSignature];

            OutputStream sOut = verifier.getOutputStream();

            sOut.write(requestInfo.getEncoded(ASN1Encoding.DER));

            sOut.close();
        }
    catch (Exception e)        {
            throw new PKCSException("unable to process signature: " + e.getMessage(), e);
        }
    return verifier.verify(this.altSignatureValue.getOctets())
    }

    public func getRequestedExtensions(): Extensions {
    let attributes: Array<Attribute> = getAttributes()
    var i = 0
    while (i != attributes.size) {
        let encodable: Attribute = attributes[i]
        if (PKCSObjectIdentifiers.pkcs_9_at_extensionRequest == encodable.getAttrType())            {
                ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();

                ASN1Set attrValues = encodable.getAttrValues();
                if (attrValues == null || attrValues.size == 0)
                {
                    throw new IllegalStateException("pkcs_9_at_extensionRequest present but has no value");
                }

                ASN1Sequence extensionSequence = ASN1Sequence.getInstance(attrValues.getObjectAt(0));

                try
                {
                    for (Enumeration en = extensionSequence.getObjects(); en.hasMoreElements(); )
                    {
                        ASN1Sequence itemSeq = ASN1Sequence.getInstance(en.nextElement());

                        boolean critical = itemSeq.size == 3 && ASN1Boolean.getInstance(itemSeq.getObjectAt(1)).isTrue();
                        if (itemSeq.size == 2)
                        {
                            extensionsGenerator.addExtension(ASN1ObjectIdentifier.getInstance(itemSeq.getObjectAt(0)), false, ASN1OctetString.getInstance(itemSeq.getObjectAt(1)).getOctets());
                        }
                        else if (itemSeq.size == 3)
                        {
                            extensionsGenerator.addExtension(ASN1ObjectIdentifier.getInstance(itemSeq.getObjectAt(0)), critical, ASN1OctetString.getInstance(itemSeq.getObjectAt(2)).getOctets());
                        }
                        else
                        {
                            throw new IllegalStateException("incorrect sequence size of Extension get " + itemSeq.size + " expected 2 or three");
                        }
                    }
                }
                catch (IllegalArgumentException e)
                {
                    throw Exceptions.illegalStateException("asn1 processing issue: " + e.getMessage(), e);
                }

                return extensionsGenerator.generate() {
        }
        i++
    }
    return null
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof PKCS10CertificationRequest)) {
        return false
    }
    let other: PKCS10CertificationRequest = (o as PKCS10CertificationRequest)
    return this.toASN1Structure().equals(other.toASN1Structure())
    }

    public func hashCode(): Int64 {
    return this.toASN1Structure().hashCode()
    }

}