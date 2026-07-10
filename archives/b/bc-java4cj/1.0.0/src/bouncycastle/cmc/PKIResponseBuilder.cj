// PKIResponseBuilder.cj — 自动翻译
// 源: org.bouncycastle.cmc.PKIResponseBuilder
// 模块: bouncycastle::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cmc::BodyPartID
use bouncycastle::asn1::cmc::CMCObjectIdentifiers
use bouncycastle::asn1::cmc::CMCStatusInfoV2
use bouncycastle::asn1::cmc::OtherMsg
use bouncycastle::asn1::cmc::PKIResponse
use bouncycastle::asn1::cmc::TaggedAttribute
use bouncycastle::asn1::cmc::TaggedContentInfo
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::cert::X509CertificateHolder
use std::collection
use std::io

class PKIResponseBuilder {

    public func addControlAttribute(attr: TaggedAttribute): PKIResponseBuilder {
    controlAttributes.append(attr)
    return this
    }

    public func addStatusInfoV2(bodyPartID: BodyPartID, statusInfo: CMCStatusInfoV2): PKIResponseBuilder {
    controlAttributes.append(new TaggedAttribute(            bodyPartID, CMCObjectIdentifiers.id_cmc_statusInfoV2, new DERSet(statusInfo)))
    return this
    }

    public func addCmsContent(cmsContent: TaggedContentInfo): PKIResponseBuilder {
    cmsContents.append(cmsContent)
    return this
    }

    public func addOtherMsg(otherMsg: OtherMsg): PKIResponseBuilder {
    otherMsgs.append(otherMsg)
    return this
    }

    public func addCertificate(cert: X509CertificateHolder): PKIResponseBuilder {
    certificates.append(cert)
    return this
    }

    public func build(): SimplePKIResponse {
    let hasPayload: Bool = !controlAttributes.size == 0            || !cmsContents.size == 0            || !otherMsgs.size == 0
    var certVec: ASN1EncodableVector? = null
    if (!certificates.size == 0)        {
            certVec = new ASN1EncodableVector();
            for (int i = 0; i < certificates.size; i++)
            {
                X509CertificateHolder ch = (X509CertificateHolder)certificates[i];
                certVec.append(ch.toASN1Structure()) {
        ;
            }
    }
    var encap: ContentInfo
    if (hasPayload)        {
            PKIResponse pkiResponse = new PKIResponse(
                (TaggedAttribute[])controlAttributes.toArray(new TaggedAttribute[0]),
                (TaggedContentInfo[])cmsContents.toArray(new TaggedContentInfo[0]),
                (OtherMsg[])otherMsgs.toArray(new OtherMsg[0]));

            try
            {
                encap = new ContentInfo(CMCObjectIdentifiers.id_cct_PKIResponse,
                    new DEROctetString(pkiResponse.getEncoded()));
            }
            catch (IOException e)
            {
                throw new CMCException("unable to encode PKIResponse: " + e.getMessage(), e) {
        ;
            }
    }
    else        {
            // Simple PKI Response: degenerate SignedData with no encap content.
            encap = new ContentInfo(CMSObjectIdentifiers.data, null);
        }
    let signedData: SignedData = (if(new SignedData(            new DERSet(),                                    // digestAlgorithms            encap,            certVec == null) { null } else { new DERSet(certVec),    // certificates            null,                                            // crls            new DERSet()) })
    // signerInfos
    return new SimplePKIResponse(new ContentInfo(CMSObjectIdentifiers.signedData, signedData))
    }

}