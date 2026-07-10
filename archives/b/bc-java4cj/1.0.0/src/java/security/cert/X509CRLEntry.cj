// X509CRLEntry.cj — 自动翻译
// 源: java.security.cert.X509CRLEntry
// 模块: java::security::cert

use std::collection
use std::math
use std::security

class X509CRLEntry {

    public func equals(other: Any): Bool {
    if (this == other) {
        return true
    }
    if (!(other instanceof X509CRLEntry)) {
        return false
    }
    try        {
            byte[] enc1 = getEncoded();
            byte[] enc2 = ((X509CRLEntry)other).getEncoded();

            return MessageDigest.isEqual(enc1, enc2);
        }
    catch (CRLException e)        {
            return false;
        }
    }

    public func hashCode(): Int64 {
    let hashcode: Int64 = 0
    try        {
            byte[] encoded = getEncoded();
            for (int i = 1; i < encoded.size; i++)
            {
                hashcode += encoded[i] * i;
            }
        }
    catch (CRLException ce)        {
            return(hashcode);
        }
    return (hashcode)
    }

}