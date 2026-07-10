// EeRaCertRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2dot1.EeRaCertRequest
// 模块: bouncycastle::oer::its::ieee1609dot2dot1

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::CertificateType
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class EeRaCertRequest {

    static public func getInstance(o: Any): EeRaCertRequest {
    if (o instanceof EeRaCertRequest)        {
            return (EeRaCertRequest) {
        o
    }
    if (o != null)        {
            return new EeRaCertRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getVersion(): UINT8 {
    return version
    }

    public func getGenerationTime(): Time32 {
    return generationTime
    }

    public func getType(): CertificateType {
    return type
    }

    public func getTbsCert(): ToBeSignedCertificate {
    return tbsCert
    }

    public func getAdditionalParams(): AdditionalParams {
    return additionalParams
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(version, generationTime, type, tbsCert, OEROptional.getInstance(additionalParams))
    }

    public func setVersion(version: UINT8): Builder {
    this.version = version
    return this
    }

    public func setGenerationTime(generationTime: Time32): Builder {
    this.generationTime = generationTime
    return this
    }

    public func setType(type: CertificateType): Builder {
    this.type = type
    return this
    }

    public func setTbsCert(tbsCert: ToBeSignedCertificate): Builder {
    this.tbsCert = tbsCert
    return this
    }

    public func setAdditionalParams(additionalParams: AdditionalParams): Builder {
    this.additionalParams = additionalParams
    return this
    }

    public func createEeRaCertRequest(): EeRaCertRequest {
    return EeRaCertRequest(version, generationTime, type, tbsCert, additionalParams)
    }

}