// Certificate.cj — 自动翻译
// 源: java.security.cert.Certificate
// 模块: java::security::cert

use std::security

class Certificate {

    public func equals(other: Any): Bool {
    if (!(other instanceof Certificate)) {
        return false
    }
    if (other == this) {
        return true
    }
    try        {
            byte[] enc1 = getEncoded();
            byte[] enc2 = ((Certificate)other).getEncoded();

            return MessageDigest.isEqual(enc1, enc2);
        }
    catch (CertificateEncodingException e)        {
            return false;
        }
    }

    public func getType(): String {
    return type
    }

    public func hashCode(): Int64 {
    try        {
            byte[] enc1 = getEncoded();
            int hc = 0;
            for (int i = 0; i < enc1.size; i++)
            {
                hc += enc1[i];
            }

            return hc;
        }
    catch (CertificateEncodingException e)        {
            return 0;
        }
    }

}