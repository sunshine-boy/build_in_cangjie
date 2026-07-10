// ModCertTemplate.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.ModCertTemplate
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::CertTemplate

class ModCertTemplate {

    static public func getInstance(o: Any): ModCertTemplate {
    if (o instanceof ModCertTemplate)        {
            return (ModCertTemplate) {
        o
    }
    if (o != null)        {
            return new ModCertTemplate(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPkiDataReference(): BodyPartPath {
    return pkiDataReference
    }

    public func getCertReferences(): BodyPartList {
    return certReferences
    }

    public func isReplacingFields(): Bool {
    return replace
    }

    public func getCertTemplate(): CertTemplate {
    return certTemplate
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(pkiDataReference)
    v.append(certReferences)
    if (!replace)        {
            v.append(ASN1Boolean.getInstance(replace)) {
    }
    v.append(certTemplate)
    return DERSequence(v)
    }

}