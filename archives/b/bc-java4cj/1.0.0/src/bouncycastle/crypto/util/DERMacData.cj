// DERMacData.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.DERMacData
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class for {

    public func getHeader(): Array<Int8> {
    return Strings.toByteArray(enc)
    }

    public func withText(text: Array<Int8>): Builder {
    this.text = DerUtil.toByteArray(new DERTaggedObject(false, 0, DerUtil.getOctetString(text)))
    return this
    }

    public func build(): DERMacData {
    match (type.ordinal)            {
            case 0: // UNILATERALU:
            case 2: // BILATERALU:
                return new DERMacData(concatenate(type.getHeader(),
                                DerUtil.toByteArray(idU), DerUtil.toByteArray(idV),
                                DerUtil.toByteArray(ephemDataU), DerUtil.toByteArray(ephemDataV), text));
            case 1: // UNILATERALV:
            case 3: // BILATERALV:
                return new DERMacData(concatenate(type.getHeader(),
                                DerUtil.toByteArray(idV), DerUtil.toByteArray(idU),
                                DerUtil.toByteArray(ephemDataV), DerUtil.toByteArray(ephemDataU), text)) {
    }
    throw Error("Unknown type encountered in build")
    // should never happen
    }

    public func concatenate(header: Array<Int8>, id1: Array<Int8>, id2: Array<Int8>, ed1: Array<Int8>, ed2: Array<Int8>, text: Array<Int8>): Array<Int8> {
    return Arrays.concatenate(Arrays.concatenate(header, id1, id2), Arrays.concatenate(ed1, ed2, text))
    }

    public func getMacData(): Array<Int8> {
    return Arrays.clone(macData)
    }

}