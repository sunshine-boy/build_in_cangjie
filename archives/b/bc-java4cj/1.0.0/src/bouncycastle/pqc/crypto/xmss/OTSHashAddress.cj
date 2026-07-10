// OTSHashAddress.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.OTSHashAddress
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Pack

class OTSHashAddress {

    public func withOTSAddress(val: Int64): Builder {
    otsAddress = val
    return this
    }

    public func withChainAddress(val: Int64): Builder {
    chainAddress = val
    return this
    }

    public func withHashAddress(val: Int64): Builder {
    hashAddress = val
    return this
    }

    public func build(): XMSSAddress {
    return OTSHashAddress(this)
    }

    public func getThis(): Builder {
    return this
    }

    public func toByteArray(): Array<Int8> {
    let byteRepresentation: Array<Int8> = super.toByteArray()
    Pack.intToBigEndian(otsAddress, byteRepresentation,16)
    Pack.intToBigEndian(chainAddress, byteRepresentation, 20)
    Pack.intToBigEndian(hashAddress, byteRepresentation, 24)
    return byteRepresentation
    }

    public func getOTSAddress(): Int64 {
    return otsAddress
    }

    public func getChainAddress(): Int64 {
    return chainAddress
    }

    public func getHashAddress(): Int64 {
    return hashAddress
    }

}