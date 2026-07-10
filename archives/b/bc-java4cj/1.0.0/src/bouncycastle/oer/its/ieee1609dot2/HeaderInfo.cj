// HeaderInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.HeaderInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::basetypes::EncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId3
use bouncycastle::oer::its::ieee1609dot2::basetypes::Psid
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfHashedId3
use bouncycastle::oer::its::ieee1609dot2::basetypes::ThreeDLocation
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time64
use std::collection

class HeaderInfo {

    static public func getInstance(o: Any): HeaderInfo {
    if (o instanceof HeaderInfo)        {
            return (HeaderInfo) {
        o
    }
    if (o != null)        {
            return new HeaderInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPsid(): Psid {
    return psid
    }

    public func getGenerationTime(): Time64 {
    return generationTime
    }

    public func getExpiryTime(): Time64 {
    return expiryTime
    }

    public func getGenerationLocation(): ThreeDLocation {
    return generationLocation
    }

    public func getP2pcdLearningRequest(): HashedId3 {
    return p2pcdLearningRequest
    }

    public func getMissingCrlIdentifier(): MissingCrlIdentifier {
    return missingCrlIdentifier
    }

    public func getEncryptionKey(): EncryptionKey {
    return encryptionKey
    }

    public func getInlineP2pcdRequest(): SequenceOfHashedId3 {
    return inlineP2pcdRequest
    }

    public func getRequestedCertificate(): Certificate {
    return requestedCertificate
    }

    public func getPduFunctionalType(): PduFunctionalType {
    return pduFunctionalType
    }

    public func getContributedExtensions(): ContributedExtensionBlocks {
    return contributedExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            psid,
            OEROptional.getInstance(generationTime),
            OEROptional.getInstance(expiryTime),
            OEROptional.getInstance(generationLocation),
            OEROptional.getInstance(p2pcdLearningRequest),
            OEROptional.getInstance(missingCrlIdentifier),
            OEROptional.getInstance(encryptionKey),
            OEROptional.getInstance(inlineP2pcdRequest),
            OEROptional.getInstance(requestedCertificate),
            OEROptional.getInstance(pduFunctionalType),
            OEROptional.getInstance(contributedExtensions),
        }
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setPsid(psid: Psid): Builder {
    this.psid = psid
    return this
    }

    public func setGenerationTime(generationTime: Time64): Builder {
    this.generationTime = generationTime
    return this
    }

    public func setExpiryTime(expiryTime: Time64): Builder {
    this.expiryTime = expiryTime
    return this
    }

    public func setGenerationLocation(generationLocation: ThreeDLocation): Builder {
    this.generationLocation = generationLocation
    return this
    }

    public func setP2pcdLearningRequest(p2pcdLearningRequest: HashedId3): Builder {
    this.p2pcdLearningRequest = p2pcdLearningRequest
    return this
    }

    public func setEncryptionKey(encryptionKey: EncryptionKey): Builder {
    this.encryptionKey = encryptionKey
    return this
    }

    public func setMissingCrlIdentifier(missingCrlIdentifier: MissingCrlIdentifier): Builder {
    this.missingCrlIdentifier = missingCrlIdentifier
    return this
    }

    public func setInlineP2pcdRequest(inlineP2pcdRequest: SequenceOfHashedId3): Builder {
    this.inlineP2pcdRequest = inlineP2pcdRequest
    return this
    }

    public func setRequestedCertificate(requestedCertificate: Certificate): Builder {
    this.requestedCertificate = requestedCertificate
    return this
    }

    public func setPduFunctionalType(pduFunctionalType: PduFunctionalType): Builder {
    this.pduFunctionalType = pduFunctionalType
    return this
    }

    public func setContributedExtensions(contributedExtensions: ContributedExtensionBlocks): Builder {
    this.contributedExtensions = contributedExtensions
    return this
    }

    public func createHeaderInfo(): HeaderInfo {
    return HeaderInfo(psid,                generationTime,                expiryTime,                generationLocation,                p2pcdLearningRequest,                missingCrlIdentifier,                encryptionKey,                inlineP2pcdRequest,                requestedCertificate,                pduFunctionalType,                contributedExtensions)
    }

}