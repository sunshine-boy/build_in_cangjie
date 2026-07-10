// Ieee1609Dot2Data.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.Ieee1609Dot2Data
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::etsi102941::InnerEcRequestSignedForPop
use bouncycastle::oer::its::etsi103097::EtsiTs103097Data
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncrypted
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncryptedUnicast
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedAndEncrypted
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedAndEncryptedUnicast
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedExternalPayload
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataUnsecured
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8
use std::collection

class Ieee1609Dot2Data {

    static public func getInstance(src: Any): Ieee1609Dot2Data {
    if (src instanceof Ieee1609Dot2Data)        {
            return (Ieee1609Dot2Data) {
        src
    }
    if (src != null)        {
            return new Ieee1609Dot2Data(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(protocolVersion, content)
    }

    public func getProtocolVersion(): UINT8 {
    return protocolVersion
    }

    public func getContent(): Ieee1609Dot2Content {
    return content
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setProtocolVersion(protocolVersion: UINT8): Builder {
    this.protocolVersion = protocolVersion
    return this
    }

    public func setContent(content: Ieee1609Dot2Content): Builder {
    this.content = content
    return this
    }

    public func createIeee1609Dot2Data(): Ieee1609Dot2Data {
    return Ieee1609Dot2Data(protocolVersion, content)
    }

    public func createCounterSignature(): CounterSignature {
    return CounterSignature(protocolVersion, content)
    }

    public func createEtsiTs103097Data(): EtsiTs103097Data {
    return EtsiTs103097Data(protocolVersion, content)
    }

    public func createEtsiTs103097DataSigned(): EtsiTs103097DataSigned {
    return EtsiTs103097DataSigned(content)
    }

    public func createEtsiTs103097DataSignedExternalPayload(): EtsiTs103097DataSignedExternalPayload {
    return EtsiTs103097DataSignedExternalPayload(content)
    }

    public func createEtsiTs103097DataEncrypted(): EtsiTs103097DataEncrypted {
    return EtsiTs103097DataEncrypted(content)
    }

    public func createEtsiTs103097DataSignedAndEncrypted(): EtsiTs103097DataSignedAndEncrypted {
    return EtsiTs103097DataSignedAndEncrypted(content)
    }

    public func createEtsiTs103097DataEncryptedUnicast(): EtsiTs103097DataEncryptedUnicast {
    return EtsiTs103097DataEncryptedUnicast(content)
    }

    public func createEtsiTs103097DataSignedAndEncryptedUnicast(): EtsiTs103097DataSignedAndEncryptedUnicast {
    return EtsiTs103097DataSignedAndEncryptedUnicast(content)
    }

    public func createEtsiTs103097DataUnsecured(): EtsiTs103097DataUnsecured {
    return EtsiTs103097DataUnsecured(content)
    }

    public func createInnerEcRequestSignedForPop(): InnerEcRequestSignedForPop {
    return InnerEcRequestSignedForPop(content)
    }

}