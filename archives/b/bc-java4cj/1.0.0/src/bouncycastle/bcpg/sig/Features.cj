// Features.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.Features
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class Features {

    static public func featureToByteArray(feature: Int8): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(1)
    data[0] = feature
    return data
    }

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 1)        {
            throw new IllegalArgumentException("Truncated Features subpacket") {
    }
    return data
    }

    public func getFeatures(): Int8 {
    return data[0]
    }

    public func supportsModificationDetection(): Bool {
    return supportsFeature(FEATURE_MODIFICATION_DETECTION)
    }

    public func supportsSEIPDv2(): Bool {
    return supportsFeature(FEATURE_SEIPD_V2)
    }

    public func supportsFeature(feature: Int8): Bool {
    return (data[0] & feature) != 0
    }

}