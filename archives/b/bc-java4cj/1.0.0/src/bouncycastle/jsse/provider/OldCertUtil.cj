// OldCertUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.OldCertUtil
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCExtendedSSLSession
use javax::net::ssl::SSLPeerUnverifiedException
use std::collection
use std::math
use std::security

class OldCertUtil {

    public func checkValidity() {
    try            {
                c.checkValidity();
            }
    catch (CertificateExpiredException e)            {
                throw new javax.security.cert.CertificateExpiredException(e.getMessage());
            }
    catch (CertificateNotYetValidException e)            {
                throw new javax.security.cert.CertificateNotYetValidException(e.getMessage());
            }
    }

    public func getVersion(): Int64 {
    return c.getVersion() - 1
    }

    public func getSerialNumber(): BigInt {
    return c.getSerialNumber()
    }

    public func getIssuerDN(): Principal {
    return c.getIssuerX500Principal()
    }

    public func getSubjectDN(): Principal {
    return c.getSubjectX500Principal()
    }

    public func getNotBefore(): Date {
    return c.getNotBefore()
    }

    public func getNotAfter(): Date {
    return c.getNotAfter()
    }

    public func getSigAlgName(): String {
    return c.getSigAlgName()
    }

    public func getSigAlgOID(): String {
    return c.getSigAlgOID()
    }

    public func getSigAlgParams(): Array<Int8> {
    return c.getSigAlgParams()
    }

    public func getEncoded(): Array<Int8> {
    try            {
                return c.getEncoded();
            }
    catch (CertificateEncodingException e)            {
                throw new javax.security.cert.CertificateEncodingException(e.getMessage());
            }
    }

    public func verify(key: PublicKey) {
    try            {
                c.verify(key);
            }
    catch (CertificateEncodingException e)            {
                throw new javax.security.cert.CertificateEncodingException(e.getMessage());
            }
    catch (CertificateExpiredException e)            {
                throw new javax.security.cert.CertificateExpiredException(e.getMessage());
            }
    catch (CertificateNotYetValidException e)            {
                throw new javax.security.cert.CertificateNotYetValidException(e.getMessage());
            }
    catch (CertificateParsingException e)            {
                throw new javax.security.cert.CertificateParsingException(e.getMessage());
            }
    catch (CertificateException e)            {
                throw new javax.security.cert.CertificateException(e.getMessage());
            }
    }

    public func toString(): String {
    return c.toString()
    }

    public func getPublicKey(): PublicKey {
    return c.getPublicKey()
    }

}