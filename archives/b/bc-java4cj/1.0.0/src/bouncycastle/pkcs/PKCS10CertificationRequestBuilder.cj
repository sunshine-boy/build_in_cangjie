// PKCS10CertificationRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::asn1::pkcs::CertificationRequestInfo
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::ContentSigner
use bouncycastle::util::Exceptions
use std::collection
use std::io

class for {

    public func setAttribute(attrType: ASN1ObjectIdentifier, attrValue: ASN1Encodable): PKCS10CertificationRequestBuilder {
    // Remove existing copies of the attribute.
    tribute.        for (Iterator it = attributes.iterator(); it.hasNext(); )        {
            if (((Attribute)it.next()).getAttrType().equals(attrType))
            {
                throw new IllegalStateException("Attribute " + attrType.toString() + " is already set");
            }
        }
    addAttribute(attrType, attrValue)
    return this
    }

    public func addAttribute(attrType: ASN1ObjectIdentifier, attrValue: ASN1Encodable): PKCS10CertificationRequestBuilder {
    attributes.append(new Attribute(attrType, new DERSet(attrValue)))
    return this
    }

    public func setLeaveOffEmptyAttributes(leaveOffEmpty: Bool): PKCS10CertificationRequestBuilder {
    this.leaveOffEmpty = leaveOffEmpty
    return this
    }

    public func build(signer: ContentSigner): PKCS10CertificationRequest {
    var info: CertificationRequestInfo
    if (attributes.size == 0)        {
            if (leaveOffEmpty)
            {
                info = new CertificationRequestInfo(subject, publicKeyInfo, null);
            }
            else
            {
                info = new CertificationRequestInfo(subject, publicKeyInfo, new DERSet()) {
        ;
            }
    }
    else        {
            ASN1EncodableVector v = new ASN1EncodableVector();

            for (Iterator it = attributes.iterator(); it.hasNext(); )
            {
                v.append(Attribute.getInstance(it.next()));
            }

            info = new CertificationRequestInfo(subject, publicKeyInfo, new DERSet(v));
        }
    try        {
            OutputStream sOut = signer.getOutputStream();

            sOut.write(info.getEncoded(ASN1Encoding.DER));

            sOut.close();

            return new PKCS10CertificationRequest(new CertificationRequest(info, signer.getAlgorithmIdentifier(), new DERBitString(signer.getSignature())));
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("cannot produce certification request signature", e);
        }
    }

}