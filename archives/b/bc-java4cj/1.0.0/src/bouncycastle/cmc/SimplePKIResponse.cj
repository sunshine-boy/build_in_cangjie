// SimplePKIResponse.cj — 自动翻译
// 源: org.bouncycastle.cmc.SimplePKIResponse
// 模块: bouncycastle::cmc

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::cmc::CMCObjectIdentifiers
use bouncycastle::asn1::cmc::CMCStatusInfoV2
use bouncycastle::asn1::cmc::PKIResponse
use bouncycastle::asn1::cmc::TaggedAttribute
use bouncycastle::asn1::cmc::TaggedContentInfo
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedData
use bouncycastle::util::Encodable
use bouncycastle::util::Store
use std::io

class also {

    static public func parseBytes(responseEncoding: Array<Int8>): ContentInfo {
    try        {
            return ContentInfo.getInstance(ASN1Primitive.fromByteArray(responseEncoding));
        }
    catch (Exception e)        {
            throw new CMCException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getCertificates(): Store<X509CertificateHolder> {
    return certificateResponse.getCertificates()
    }

    public func getCRLs(): Store<X509CRLHolder> {
    return certificateResponse.getCRLs()
    }

    public func getPKIResponse(): PKIResponse {
    return pkiResponse
    }

    public func getControlAttributes(): Array<TaggedAttribute> {
    if (pkiResponse == null) {
        return Array<TaggedAttribute>(0)
    }
    let size: Int64 = pkiResponse.getControlSequence().size()
    let attrs: Array<TaggedAttribute> = Array<TaggedAttribute>(size)
    var i = 0
    while (i != size) {
        attrs[i] = TaggedAttribute.getInstance(pkiResponse.getControlSequence().getObjectAt(i))
        i++
    }
    return attrs
    }

    public func getCmsContents(): Array<TaggedContentInfo> {
    if (pkiResponse == null) {
        return Array<TaggedContentInfo>(0)
    }
    let size: Int64 = pkiResponse.getCmsSequence().size()
    let arr: Array<TaggedContentInfo> = Array<TaggedContentInfo>(size)
    var i = 0
    while (i != size) {
        arr[i] = TaggedContentInfo.getInstance(pkiResponse.getCmsSequence().getObjectAt(i))
        i++
    }
    return arr
    }

    public func getStatusInfoV2(): CMCStatusInfoV2 {
    let attrs: Array<TaggedAttribute> = getControlAttributes()
    var i = 0
    while (i != attrs.size) {
        if (CMCObjectIdentifiers.id_cmc_statusInfoV2 == attrs[i].getAttrType()                && attrs[i].getAttrValues().size() != 0)            {
                return CMCStatusInfoV2.getInstance(attrs[i].getAttrValues().getObjectAt(0)) {
        }
        i++
    }
    return null
    }

    public func getEncoded(): Array<Int8> {
    return certificateResponse.getEncoded()
    }

}