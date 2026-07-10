// CryptoServicesPermission.cj — 自动翻译
// 源: org.bouncycastle.crypto.CryptoServicesPermission
// 模块: bouncycastle::crypto

use std::collection
use std::security

class CryptoServicesPermission {

    public func implies(permission: Permission): Bool {
    if (permission instanceof CryptoServicesPermission)        {
            CryptoServicesPermission other = (CryptoServicesPermission)permission;

            if (this.name.equals(other.name))
            {
                return true;
            }

            if (this.actions.containsAll(other.actions)) {
        return true;
            }
    }
    return false
    }

    public func equals(obj: Any): Bool {
    if (obj instanceof CryptoServicesPermission)        {
            CryptoServicesPermission other = (CryptoServicesPermission)obj;

            if (this.actions == other.actions) {
        return true;
            }
    }
    return false
    }

    public func hashCode(): Int64 {
    return actions.hash()
    }

    public func getActions(): String {
    return actions.toString()
    }

}