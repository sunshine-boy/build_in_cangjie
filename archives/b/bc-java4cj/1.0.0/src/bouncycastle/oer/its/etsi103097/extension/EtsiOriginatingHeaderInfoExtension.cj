// EtsiOriginatingHeaderInfoExtension.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.EtsiOriginatingHeaderInfoExtension
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Sequence

class EtsiOriginatingHeaderInfoExtension {

    static public func getInstance(o: Any): EtsiOriginatingHeaderInfoExtension {
    if (o instanceof EtsiOriginatingHeaderInfoExtension)        {
            return (EtsiOriginatingHeaderInfoExtension) {
        o
    }
    if (o != null)        {
            return new EtsiOriginatingHeaderInfoExtension(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getEtsiTs102941CrlRequest(): EtsiTs102941CrlRequest {
    return EtsiTs102941CrlRequest.getInstance(getContent())
    }

    public func getEtsiTs102941DeltaCtlRequest(): EtsiTs102941DeltaCtlRequest {
    return EtsiTs102941DeltaCtlRequest.getInstance(getContent())
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setId(id: ExtId): Builder {
    this.id = id
    return this
    }

    public func setEncodable(encodable: ASN1Encodable): Builder {
    this.encodable = encodable
    return this
    }

    public func setEtsiTs102941CrlRequest(value: EtsiTs102941CrlRequest): Builder {
    this.id = etsiTs102941CrlRequestId
    this.encodable = value
    return this
    }

    public func setEtsiTs102941DeltaCtlRequest(value: EtsiTs102941DeltaCtlRequest): Builder {
    this.id = etsiTs102941DeltaCtlRequestId
    this.encodable = value
    return this
    }

    public func createEtsiOriginatingHeaderInfoExtension(): EtsiOriginatingHeaderInfoExtension {
    return EtsiOriginatingHeaderInfoExtension(id, encodable)
    }

}