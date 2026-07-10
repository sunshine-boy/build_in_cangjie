// KEKRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.KEKRecipientId
// 模块: bouncycastle::cms

use bouncycastle::util::Arrays

class KEKRecipientId {

    public func hashCode(): Int64 {
    return Arrays.hashCode(keyIdentifier)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof KEKRecipientId)) {
        return false
    }
    let id: KEKRecipientId = (o as KEKRecipientId)
    return Arrays.areEqual(keyIdentifier, id.keyIdentifier)
    }

    public func getKeyIdentifier(): Array<Int8> {
    return Arrays.clone(keyIdentifier)
    }

    public func clone(): Any {
    return KEKRecipientId(keyIdentifier)
    }

    public func match(obj: Any): Bool {
    if (obj instanceof byte[])        {
            return Arrays.areEqual(keyIdentifier, (byte[])obj) {
    }
    else if (obj instanceof KEKRecipientInformation)        {
            return ((KEKRecipientInformation)obj).getRID().equals(this);
        }
    return false
    }

}