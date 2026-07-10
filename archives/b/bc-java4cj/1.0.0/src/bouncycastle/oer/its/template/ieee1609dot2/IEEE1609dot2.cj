// IEEE1609dot2.cj — 自动翻译
// 源: org.bouncycastle.oer.its.template.ieee1609dot2.IEEE1609dot2
// 模块: bouncycastle::oer::its::template::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERBitString
use bouncycastle::oer::Element
use bouncycastle::oer::ElementSupplier
use bouncycastle::oer::OERDefinition
use bouncycastle::oer::Switch
use bouncycastle::oer::SwitchIndexer
use bouncycastle::oer::its::template::etsi103097::extension::EtsiTs103097ExtensionModule
use bouncycastle::oer::its::template::ieee1609dot2::basetypes::Ieee1609Dot2BaseTypes
use bouncycastle::util::BigIntegers
use std::math

class IEEE1609dot2 {

    public func keys(): Array<ASN1Encodable> {
    return extensionBlockSwitchKeys
    }

    public func result(indexer: SwitchIndexer): Element {
    let type: ASN1Integer = ASN1Integer.getInstance(indexer[0].toASN1Primitive())
    if (type == etsiHeaderInfoContributorId)            {
                return OERDefinition.seqof(EtsiTs103097ExtensionModule.EtsiOriginatingHeaderInfoExtension).rangeToMAXFrom(1).label("extns").build() {
    }
    //
    //
    // We got here because the header extension value is unknown.
    //
    is unknown.          //            throw new IllegalArgumentException("No forward definition for type id " + type)
    }

    public func build(): Element {
    synchronized (this)                {
                    if (built == null)
                    {
                        built = ToBeSignedData.label("tbsData").build();
                    }
                    return built;
                }
    }

}