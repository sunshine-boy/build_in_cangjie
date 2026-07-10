// CtlFormat.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CtlFormat
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class CtlFormat {

    static public func getInstance(o: Any): CtlFormat {
    if (o instanceof CtlFormat)        {
            return (CtlFormat) {
        o
    }
    if (o != null)        {
            return new CtlFormat(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVersion(): Version {
    return version
    }

    public func getNextUpdate(): Time32 {
    return nextUpdate
    }

    public func getIsFullCtl(): ASN1Boolean {
    return isFullCtl
    }

    public func getCtlSequence(): UINT8 {
    return ctlSequence
    }

    public func getCtlCommands(): SequenceOfCtlCommand {
    return ctlCommands
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{version, nextUpdate, isFullCtl, ctlSequence, ctlCommands}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setVersion(version: Version): Builder {
    this.version = version
    return this
    }

    public func setNextUpdate(nextUpdate: Time32): Builder {
    this.nextUpdate = nextUpdate
    return this
    }

    public func setIsFullCtl(isFullCtl: ASN1Boolean): Builder {
    this.isFullCtl = isFullCtl
    return this
    }

    public func setCtlSequence(ctlSequence: UINT8): Builder {
    this.ctlSequence = ctlSequence
    return this
    }

    public func setCtlCommands(ctlCommands: SequenceOfCtlCommand): Builder {
    this.ctlCommands = ctlCommands
    return this
    }

    public func createCtlFormat(): CtlFormat {
    return CtlFormat(version, nextUpdate, isFullCtl, ctlSequence, ctlCommands)
    }

    public func createDeltaCtl(): DeltaCtl {
    if (isFullCtl != null && ASN1Boolean.TRUE == isFullCtl)            {
                throw new IllegalArgumentException("isFullCtl must be false for DeltaCtl") {
        ;
                // exception for users, value hard coded by constructor.
    }
    return DeltaCtl(version, nextUpdate, ctlSequence, ctlCommands)
    }

    public func createFullCtl(): FullCtl {
    return FullCtl(version, nextUpdate, isFullCtl, ctlSequence, ctlCommands)
    }

    public func createToBeSignedRcaCtl(): ToBeSignedRcaCtl {
    return ToBeSignedRcaCtl(version, nextUpdate, isFullCtl, ctlSequence, ctlCommands)
    }

}