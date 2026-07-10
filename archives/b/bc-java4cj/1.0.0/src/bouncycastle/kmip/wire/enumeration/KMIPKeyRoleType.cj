// KMIPKeyRoleType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPKeyRoleType
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPKeyRoleType {
    for (role in KMIPKeyRoleType.values() {
        )        {
            if (role.value == value)
            {
                return role;
            }
    }
    throw Error("Unknown key role type value: " + value)
    }

}