// KMIPMessageExtension.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPMessageExtension
// 模块: bouncycastle::kmip::wire::message

use std::collection

class represents {

    public func getVendorIdentification(): String {
    return vendorIdentification
    }

    public func isCriticalityIndicator(): Bool {
    return criticalityIndicator
    }

    public func getVendorExtension(): Object> {
    return vendorExtension
    }

    public func setVendorIdentification(vendorIdentification: String) {
    this.vendorIdentification = vendorIdentification
    }

    public func setCriticalityIndicator(criticalityIndicator: Bool) {
    this.criticalityIndicator = criticalityIndicator
    }

    public func setVendorExtension(vendorExtension: Object>) {
    this.vendorExtension = vendorExtension
    }

}