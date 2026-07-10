// PsidSsp.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.PsidSsp
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ItsUtils

class PsidSsp {

    static public func getInstance(nextElement: Any): PsidSsp {
    if (nextElement instanceof PsidSsp)        {
            return (PsidSsp) {
        nextElement
    }
    if (nextElement != null)        {
            return new PsidSsp(ASN1Sequence.getInstance(nextElement)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getPsid(): Psid {
    return psid
    }

    public func getSsp(): ServiceSpecificPermissions {
    return ssp
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(psid, OEROptional.getInstance(ssp))
    }

    public func setPsid(psid: Psid): Builder {
    this.psid = psid
    return this
    }

    public func setSsp(ssp: ServiceSpecificPermissions): Builder {
    this.ssp = ssp
    return this
    }

    public func createPsidSsp(): PsidSsp {
    return PsidSsp(psid, ssp)
    }

}