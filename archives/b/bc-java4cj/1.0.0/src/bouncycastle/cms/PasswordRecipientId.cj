// PasswordRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.PasswordRecipientId
// 模块: bouncycastle::cms

class PasswordRecipientId {

    public func hashCode(): Int64 {
    return password
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PasswordRecipientId)) {
        return false
    }
    return true
    }

    public func clone(): Any {
    return PasswordRecipientId()
    }

    public func match(obj: Any): Bool {
    if ((obj is PasswordRecipientInformation)) {
        return true
    }
    return false
    }

}