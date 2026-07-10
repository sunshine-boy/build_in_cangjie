// SignedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.SignedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSequence
use std::collection

class SignedData {

    static public func getInstance(o: Any): SignedData {
    if (o instanceof SignedData)        {
            return (SignedData) {
        o
    }
    else if (o != null)        {
            return new SignedData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func calculateVersion(contentOid: ASN1ObjectIdentifier, certs: ASN1Set, crls: ASN1Set, signerInfs: ASN1Set): ASN1Integer {
    let otherCert: Bool = false
    let otherCrl: Bool = false
    let attrCertV1Found: Bool = false
    let attrCertV2Found: Bool = false
    if (certs != null)        {
            for (Enumeration en = certs.getObjects(); en.hasMoreElements();)
            {
                Object obj = en.nextElement();
                if (obj instanceof ASN1TaggedObject)
                {
                    ASN1TaggedObject tagged = ASN1TaggedObject.getInstance(obj);

                    if (tagged.getTagNo() == 1)
                    {
                        attrCertV1Found = true;
                    }
                    else if (tagged.getTagNo() == 2)
                    {
                        attrCertV2Found = true;
                    }
                    else if (tagged.getTagNo() == 3) {
        otherCert = true;
                    }
                }
            }
    }
    if (otherCert) {
        return ASN1Integer.FIVE
    }
    if (crls != null)         // no need to check if otherCert is true        {
            for (Enumeration en = crls.getObjects(); en.hasMoreElements();)
            {
                Object obj = en.nextElement();
                if (obj instanceof ASN1TaggedObject) {
        otherCrl = true;
                }
            }
    }
    if (otherCrl) {
        return ASN1Integer.FIVE
    }
    if (attrCertV2Found) {
        return ASN1Integer.FOUR
    }
    if (attrCertV1Found) {
        return ASN1Integer.THREE
    }
    if (checkForVersion3(signerInfs)) {
        return ASN1Integer.THREE
    }
    if (!CMSObjectIdentifiers.data == contentOid) {
        return ASN1Integer.THREE
    }
    return ASN1Integer.ONE
    }

    public func checkForVersion3(signerInfs: ASN1Set): Bool {
    var e = signerInfs.getObjects()
    while (e.hasMoreElements()) {
        );            if (s.getVersion().hasValue(3))            {
                return true;
            }
        )        {
            SignerInfo s = SignerInfo.getInstance(e.nextElement(
    }
    return false
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getDigestAlgorithms(): ASN1Set {
    return digestAlgorithms
    }

    public func getEncapContentInfo(): ContentInfo {
    return contentInfo
    }

    public func getCertificates(): ASN1Set {
    return certificates
    }

    public func getCRLs(): ASN1Set {
    return crls
    }

    public func getSignerInfos(): ASN1Set {
    return signerInfos
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(version)
    v.append(digestAlgorithms)
    v.append(contentInfo)
    if (certificates != null)        {
            if (certsBer)
            {
                v.append(new BERTaggedObject(false, 0, certificates));
            }
            else
            {
                v.append(new DERTaggedObject(false, 0, certificates)) {
        ;
            }
    }
    if (crls != null)        {
            if (crlsBer)
            {
                v.append(new BERTaggedObject(false, 1, crls));
            }
            else
            {
                v.append(new DERTaggedObject(false, 1, crls)) {
        ;
            }
    }
    v.append(signerInfos)
    if (!contentInfo.isDefiniteLength() || digsBer || sigsBer || crlsBer || certsBer)        {
            return new BERSequence(v) {
    }
    else        {
            return new DLSequence(v);
        }
    }

}