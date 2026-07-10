// BlobType.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.BlobType
// 模块: bouncycastle::gpg::keybox

class BlobType {

    static public func fromByte(byteVal: Int64): BlobType {
    for (blobType in BlobType.values() {
        )        {
            if (blobType.byteValue == byteVal)
            {
                return blobType;
            }
    }
    throw new IllegalArgumentException("Unknown blob type " + byteVal.toHexString())
    }

    public func getByteValue(): Int64 {
    return byteValue
    }

}