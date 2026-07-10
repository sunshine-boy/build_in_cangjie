// EtsiTs103097ExtensionModule.cj — 自动翻译
// 源: org.bouncycastle.oer.its.template.etsi103097.extension.EtsiTs103097ExtensionModule
// 模块: bouncycastle::oer::its::template::etsi103097::extension

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::oer::Element
use bouncycastle::oer::OERDefinition
use bouncycastle::oer::Switch
use bouncycastle::oer::SwitchIndexer
use bouncycastle::oer::its::template::ieee1609dot2::basetypes::Ieee1609Dot2BaseTypes

class EtsiTs103097ExtensionModule {

    public func result(indexer: SwitchIndexer): Element {
    // etsiTs102941CrlRequestId      EtsiTs103097HeaderInfoExtensionId ::= 1 --'01'H
                etsiTs102941DeltaCtlRequestId EtsiTs103097HeaderInfoExtensionId ::= 2 --'02'H
    // ASN1Integer type = ASN1Integer.getInstance(indexer.get(0).toASN1Primitive());
    if (type == etsiTs102941CrlRequestId) {
        return etsiTs102941CrlRequestIdDef
    }
    else if (type == etsiTs102941DeltaCtlRequestId)                    {
                        return etsiTs102941DeltaCtlRequestIdDef;
                    }
    throw Error("unknown extension type " + type)
    }

    public func keys(): Array<ASN1Encodable> {
    return extensionKeys
    }

}