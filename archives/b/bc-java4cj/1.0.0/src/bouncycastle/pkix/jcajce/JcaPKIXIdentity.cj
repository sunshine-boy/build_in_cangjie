// JcaPKIXIdentity.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.JcaPKIXIdentity
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::pkix::PKIXIdentity
use bouncycastle::util::Exceptions
use std::security

class for {

    static public func getPrivateKeyInfo(privateKey: PrivateKey): PrivateKeyInfo {
    try         {
             return PrivateKeyInfo.getInstance(privateKey.getEncoded());
         }
    catch (Exception e)             // for a HSM getEncoded() may do anything...         {
             return null;
         }
    }

    static public func getCertificates(certs: Array<X509Certificate>): Array<X509CertificateHolder> {
    let certHldrs: Array<X509CertificateHolder> = Array<X509CertificateHolder>(certs.size)
    try        {
            for (int i = 0; i != certHldrs.size; i++)
            {
                certHldrs[i] = new JcaX509CertificateHolder(certs[i]);
            }

            return certHldrs;
        }
    catch (CertificateEncodingException e)        {
            throw Exceptions.illegalArgumentException("Unable to process certificates", e);
        }
    }

    public func getPrivateKey(): PrivateKey {
    return privKey
    }

    public func getX509Certificate(): X509Certificate {
    return certs[0]
    }

    public func getX509CertificateChain(): Array<X509Certificate> {
    let rv: Array<X509Certificate> = Array<X509Certificate>(certs.size)
    Array::copyOf(certs,  rv.size)
    return rv
    }

}