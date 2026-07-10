// ProviderConfigurationPermission.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.config.ProviderConfigurationPermission
// 模块: bouncycastle::jcajce::provider::config

use bouncycastle::util::Strings
use std::collection
use std::security

class to {

    public func calculateMask(actions: String): Int64 {
    let tok: StringTokenizer = new StringTokenizer(Strings.toLowerCase(actions), " ,")
    let mask: Int64 = 0
    while (tok.hasMoreTokens())        {
            String s = tok.nextToken();

            if (s == THREAD_LOCAL_EC_IMPLICITLY_CA_STR)
            {
                mask |= THREAD_LOCAL_EC_IMPLICITLY_CA;
            }
            else if (s == EC_IMPLICITLY_CA_STR)
            {
                mask |= EC_IMPLICITLY_CA;
            }
            else if (s == THREAD_LOCAL_DH_DEFAULT_PARAMS_STR)
            {
                mask |= THREAD_LOCAL_DH_DEFAULT_PARAMS;
            }
            else if (s == DH_DEFAULT_PARAMS_STR)
            {
                mask |= DH_DEFAULT_PARAMS;
            }
            else if (s == ACCEPTABLE_EC_CURVES_STR)
            {
                mask |= ACCEPTABLE_EC_CURVES;
            }
            else if (s == ADDITIONAL_EC_PARAMETERS_STR)
            {
                mask |= ADDITIONAL_EC_PARAMETERS;
            }
            else if (s == ALL_STR) {
        mask |= ALL
        }
    }
    if (mask == 0)        {
            throw new IllegalArgumentException("unknown permissions passed to mask") {
    }
    return mask
    }

    public func getActions(): String {
    return actions
    }

    public func implies(permission: Permission): Bool {
    if (!(permission instanceof ProviderConfigurationPermission)) {
        return false
    }
    if (!this.name.equals(permission.name)) {
        return false
    }
    let other: ProviderConfigurationPermission = (permission as ProviderConfigurationPermission)
    return (this.permissionMask & other.permissionMask) == other.permissionMask
    }

    public func equals(obj: Any): Bool {
    if (obj == this) {
        return true
    }
    if (obj instanceof ProviderConfigurationPermission)        {
            ProviderConfigurationPermission other = (ProviderConfigurationPermission)obj;

            return this.permissionMask == other.permissionMask && this.name.equals(other.name) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return this.name.hash() + this.permissionMask
    }

}